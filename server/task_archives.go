package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/archivestore"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

const taskArchivePollInterval = 5 * time.Minute

type archiveBatchRequest struct {
	TaskIDs    []string `json:"task_ids"`
	ArchiveIDs []int64  `json:"archive_ids"`
}

type archiveBatchItem struct {
	ID      string `json:"id"`
	OK      bool   `json:"ok"`
	Queued  bool   `json:"queued"`
	Error   string `json:"error,omitempty"`
	Archive int64  `json:"archive_id,omitempty"`
}

func (s *Server) archiveProgress(id int64, stage string, pct int) {
	_ = s.m.pg.UpdateTaskArchiveProgress(id, stage, pct)
}
func (s *Server) warnTaskArchive(jobID int64, taskID, msg string) {
	log.Printf("[task-archive] task %s: %s", taskID, msg)
	_ = s.m.pg.AppendTaskArchiveWarning(jobID, msg)
}

// initTaskArchiveStore captures credentials before New scrubs the process environment.
func (s *Server) initTaskArchiveStore() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	s.archiveStore, s.archiveStoreErr = archivestore.FromEnv()
	if s.archiveStoreErr != nil {
		log.Printf("[task-archive] storage configuration: %v", s.archiveStoreErr)
	} else if s.archiveStore != nil {
		log.Printf("[task-archive] new archives use S3 object storage with full SHA-256 readback verification")
	}
}

func (s *Server) startTaskArchiveWorker() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if err := s.m.pg.RecoverTaskArchiveJobs(); err != nil {
		log.Printf("[task-archive] recover jobs: %v", err)
	}
	failed := false
	for _, step := range []struct {
		name string
		fn   func(string, *pgdb.DB) error
	}{
		{"file staging", recoverTaskArchiveStages},
		{"restore staging", recoverTaskArchiveRestoreStages},
		{"delete packages", recoverTaskArchiveDeletePackages},
	} {
		if err := step.fn(s.m.dir, s.m.pg); err != nil {
			log.Printf("[task-archive] recover %s: %v", step.name, err)
			failed = true
		}
	}
	if failed {
		log.Printf("[task-archive] worker disabled because startup recovery is incomplete")
		return
	}
	ctx := s.ctx
	s.remoteJournalDirty.Store(true)
	s.archiveWG.Add(1)
	go func() {
		defer s.archiveWG.Done()
		ticker := time.NewTicker(taskArchivePollInterval)
		defer ticker.Stop()
		for ctx.Err() == nil {
			if err := s.runOneTaskArchiveJobWithContext(ctx); err != nil {
				log.Printf("[task-archive] worker: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-s.archiveWake:
			case <-ticker.C:
			}
		}
	}()
	s.notifyTaskArchiveWorker()
}

func (s *Server) notifyTaskArchiveWorker() {
	if s == nil || s.archiveWake == nil {
		return
	}
	select {
	case s.archiveWake <- struct{}{}:
	default:
	}
}

func (s *Server) runOneTaskArchiveJob() error { return s.runOneTaskArchiveJobWithContext(s.ctx) }

func (s *Server) runOneTaskArchiveJobWithContext(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if s.remoteJournalDirty.Swap(false) {
		if err := s.recoverRemoteArchiveJournals(); err != nil {
			s.remoteJournalDirty.Store(true)
			log.Printf("[task-archive] deferred object cleanup: %v", err)
		}
	}
	job, err := s.m.pg.ClaimTaskArchiveJob(ctx)
	if err != nil || job == nil {
		return err
	}
	if runErr := s.runClaimedTaskArchiveJob(job); runErr != nil {
		if failErr := s.m.pg.FailTaskArchiveJob(job.ID, job.State, runErr); failErr != nil {
			return errors.Join(runErr, failErr)
		}
		return fmt.Errorf("archive job %d (%s): %w", job.ID, job.State, runErr)
	}
	s.notifyTaskArchiveWorker()
	return nil
}

// runClaimedTaskArchiveJob executes one claimed job, turning any panic into a job failure after rollbacks run.
func (s *Server) runClaimedTaskArchiveJob(job *pgdb.TaskArchive) (runErr error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[task-archive] archive job %d (%s) panicked: %v\n%s", job.ID, job.State, r, debug.Stack())
			runErr = fmt.Errorf("archive worker panic: %v", r)
		}
	}()
	switch job.State {
	case pgdb.Archiving:
		return s.archiveTask(job)
	case pgdb.Restoring:
		return s.restoreTaskArchive(job)
	case pgdb.Deleting:
		return s.deleteTaskArchive(job)
	default:
		return fmt.Errorf("unknown claimed archive state %q", job.State)
	}
}

func (s *Server) archiveTask(job *pgdb.TaskArchive) (runErr error) {
	if s.archiveStoreErr != nil {
		return s.archiveStoreErr
	}
	taskID := strconv.FormatInt(job.TaskID, 10)
	if !s.beginTaskDelete(taskID) {
		return errors.New("task is already undergoing another archive or delete operation")
	}
	var (
		committed     bool
		removePackage bool
		archivePath   string
		fileStage     *taskArchiveFileStage
		trafficStage  *traffic.HostDeleteStage
	)
	defer func() {
		if removePackage && archivePath != "" {
			_ = os.Remove(archivePath)
		}
		if !committed {
			if trafficStage != nil {
				runErr = errors.Join(runErr, trafficStage.Rollback())
			}
			if fileStage != nil {
				runErr = errors.Join(runErr, fileStage.rollback())
			}
			s.abortTaskDelete(taskID)
		}
	}()
	s.cancelTaskChat(taskID, agent.AbortTaskDeleted)
	drainCtx, cancel := context.WithTimeout(s.ctx, taskDeleteDrainTimeout)
	defer cancel()
	if err := s.waitTaskQuiescent(drainCtx, taskID); err != nil {
		return errors.New("task still has running agents; pause it before retrying the archive")
	}
	if err := s.drainTaskSideQuestions(drainCtx, taskID); err != nil {
		return err
	}
	// Flush async usage queues before snapshotting/deleting to avoid missing rows or FK violations.
	s.engine.FlushUsageActivities()
	flushUsageLedger(s.m.pg)
	task, err := s.m.pg.GetTask(job.TaskID)
	if err != nil {
		return err
	}
	if task == nil {
		return pgdb.ErrTaskArchiveNotFound
	}
	s.archiveProgress(job.ID, "stage_files", 10)
	if fileStage, err = stageTaskArchiveFiles(s.m.dir, job.ID, taskID, task.ExplorationID); err != nil {
		return err
	}
	streamPath := filepath.Join(fileStage.payload, filepath.FromSlash(pgdb.TaskArchiveLLMRecordsPath))
	if err := os.MkdirAll(filepath.Dir(streamPath), archiveDirMode); err != nil {
		return err
	}
	streamFile, err := os.OpenFile(streamPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, archiveFileMode)
	if err != nil {
		return err
	}
	s.archiveProgress(job.ID, "snapshot_database", 20)
	snapshot, snapshotErr := s.m.pg.SnapshotTaskArchiveWithLLMRecords(job.TaskID, streamFile)
	var syncErr error
	if snapshotErr == nil {
		syncErr = streamFile.Sync()
	}
	if err := errors.Join(snapshotErr, syncErr, streamFile.Close()); err != nil {
		return err
	}
	if snapshot.ExplorationID != task.ExplorationID {
		return errors.New("the task's exploration record changed during the archive snapshot")
	}
	if s.m.traffic != nil && len(snapshot.Hosts) > 0 {
		s.archiveProgress(job.ID, "snapshot_traffic", 38)
		trafficCount, err := s.m.traffic.ExportHosts(snapshot.Hosts, filepath.Join(fileStage.payload, "traffic"))
		if err != nil {
			return err
		}
		snapshot.DataCounts["traffic"] = trafficCount
	}
	archivePath = taskArchivePath(s.m.dir, job.ID, taskID)
	evidenceSnapshots, err := pgdb.ArchiveEvidenceSnapshots(snapshot)
	if err != nil {
		return err
	}
	if err = s.evidenceStore().CopySnapshots(s.ctx, evidenceSnapshots, filepath.Join(fileStage.payload, "evidence")); err != nil {
		return err
	}
	s.archiveProgress(job.ID, "compress", 50)
	originalSize, compressedSize, checksum, err := writeTaskArchivePackage(archivePath, fileStage.payload, snapshot)
	if err != nil {
		return err
	}
	removePackage = true
	storedPath, remoteJournal := archivePath, ""
	if s.archiveStore != nil {
		storedPath = s.archiveStore.URI(job.TaskID, job.ID, checksum)
		if remoteJournal, err = s.writeRemoteArchiveJournal(remoteArchiveJournal{
			ArchiveID: job.ID, URI: storedPath, LocalPath: archivePath, Operation: "upload",
		}); err != nil {
			return err
		}
		s.archiveProgress(job.ID, "upload_and_verify", 65)
		if err := s.archiveStore.Upload(s.ctx, storedPath, archivePath, checksum); err != nil {
			return err
		}
	}
	if s.m.traffic != nil && len(snapshot.ExclusiveHosts) > 0 {
		s.archiveProgress(job.ID, "compact_traffic", 68)
		if trafficStage, err = s.m.traffic.StageDeleteHostsExactForArchive(snapshot.ExclusiveHosts, job.ID, job.TaskID); err != nil {
			return err
		}
	}
	s.archiveProgress(job.ID, "compact_database", 78)
	if err := s.m.pg.CompleteTaskArchive(job.ID, snapshot, storedPath, checksum, originalSize, compressedSize); err != nil {
		return err
	}
	committed, removePackage = true, s.archiveStore != nil
	if remoteJournal != "" && removeLocalArchivePackage(archivePath) == nil {
		_ = os.Remove(remoteJournal)
	}
	if trafficStage != nil {
		if err := trafficStage.Commit(); err != nil {
			s.warnTaskArchive(job.ID, taskID, "archive completed, but cleaning the exclusive traffic hot store failed (the archive package can still restore it): "+err.Error())
		}
	}
	if err := fileStage.commit(); err != nil {
		s.warnTaskArchive(job.ID, taskID, "archive completed, but cleaning the staging directory failed: "+err.Error())
	}
	s.engine.StopTask(taskID)
	s.taskAgentMu.Lock()
	delete(s.taskAgents, taskID)
	s.taskAgentMu.Unlock()
	s.m.forgetTask(taskID, job.TaskID)
	return nil
}

func (s *Server) finishArchiveRestore(job *pgdb.TaskArchive) error {
	if err := s.removeStoredArchive(job.ArchivePath); err != nil {
		return err
	}
	if err := s.m.pg.CompleteTaskArchiveRestore(job.ID); err != nil {
		return err
	}
	s.loadRestoredTask(job.TaskID)
	return nil
}

func (s *Server) restoreTaskArchive(job *pgdb.TaskArchive) (runErr error) {
	if err := s.validateStoredArchive(job.ArchivePath); err != nil {
		return err
	}
	if restored, err := s.m.pg.IsTaskArchiveRestored(job.ID); err != nil {
		return err
	} else if restored {
		return s.finishArchiveRestore(job)
	}
	s.archiveProgress(job.ID, "verify_package", 10)
	restoreParent := filepath.Join(taskArchiveRoot(s.m.dir), ".restore")
	if err := os.MkdirAll(restoreParent, archiveDirMode); err != nil {
		return err
	}
	extracted, err := os.MkdirTemp(restoreParent, fmt.Sprintf("%d-", job.ID))
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(extracted) }()
	packagePath := job.ArchivePath
	if strings.HasPrefix(packagePath, "s3://") {
		s.archiveProgress(job.ID, "download_and_verify", 12)
		packagePath = filepath.Join(extracted, "download.tar.zst")
		if err := s.archiveStore.Download(s.ctx, job.ArchivePath, packagePath, job.SHA256, job.CompressedSize); err != nil {
			return err
		}
	}
	if err := extractTaskArchivePackage(packagePath, job.SHA256, extracted); err != nil {
		return err
	}
	manifestRaw, err := os.ReadFile(filepath.Join(extracted, "manifest.json"))
	if err != nil {
		return err
	}
	var snapshot pgdb.TaskArchiveSnapshot
	if err := json.Unmarshal(manifestRaw, &snapshot); err != nil {
		return err
	}
	if snapshot.TaskID != job.TaskID || !pgdb.IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return pgdb.ErrTaskArchiveFormatMismatch
	}
	evidenceSnapshots, err := pgdb.ArchiveEvidenceSnapshots(&snapshot)
	if err != nil {
		return err
	}
	return s.evidenceStore().WithInstalledSnapshots(s.ctx, evidenceSnapshots, filepath.Join(extracted, "evidence"), func() error {
		return s.restoreTaskArchivePayload(job, &snapshot, extracted)
	})
}

func (s *Server) restoreTaskArchivePayload(job *pgdb.TaskArchive, snapshot *pgdb.TaskArchiveSnapshot, extracted string) (runErr error) {
	var err error
	var llmRecordsFile *os.File
	rel, hasStreamed := snapshot.StreamedTables["llm_records"]
	if len(snapshot.StreamedTables) > 0 && (snapshot.FormatVersion < 2 || !hasStreamed || len(snapshot.StreamedTables) != 1 || rel != pgdb.TaskArchiveLLMRecordsPath) {
		return pgdb.ErrTaskArchiveFormatMismatch
	}
	if hasStreamed {
		if llmRecordsFile, err = os.Open(filepath.Join(extracted, filepath.FromSlash(rel))); err != nil {
			return err
		}
		defer func() {
			if llmRecordsFile != nil {
				_ = llmRecordsFile.Close()
			}
		}()
	}
	if s.m.traffic != nil {
		s.archiveProgress(job.ID, "restore_traffic", 35)
		if _, err := s.m.traffic.ImportArchive(filepath.Join(extracted, "traffic")); err != nil {
			return err
		}
	}
	s.archiveProgress(job.ID, "restore_files", 55)
	files, err := installTaskArchiveFiles(s.m.dir, extracted, strconv.FormatInt(job.TaskID, 10), job.ID, s.execPriv)
	if err != nil {
		return err
	}
	databaseRestored := false
	defer func() {
		if !databaseRestored {
			runErr = errors.Join(runErr, files.rollback())
		}
	}()
	s.archiveProgress(job.ID, "restore_database", 70)
	var warnings []string
	if llmRecordsFile != nil {
		warnings, err = s.m.pg.RestoreTaskArchiveWithLLMRecords(job.ID, snapshot, job.RemainingTimeoutSeconds, llmRecordsFile)
		err = errors.Join(err, llmRecordsFile.Close())
		llmRecordsFile = nil
	} else {
		warnings, err = s.m.pg.RestoreTaskArchive(job.ID, snapshot, job.RemainingTimeoutSeconds)
	}
	if err != nil {
		return err
	}
	if pt, gerr := s.m.pg.GetTask(job.TaskID); gerr == nil && pt != nil {
		warnings = append(warnings, missingReferenceDirWarnings(pt.ReferenceDirs)...)
	}
	for _, w := range warnings {
		log.Printf("[task-archive] restored task %d with warning: %s", job.TaskID, w)
	}
	if len(warnings) > 0 {
		if _, err := s.m.pg.Exploration(snapshot.ExplorationID).AppendActivity(pgdb.Activity{
			Worker: "system", Kind: "system", Summary: "task restore completed, but some associations were degraded", Detail: strings.Join(warnings, "\n"),
		}); err != nil {
			log.Printf("[task-archive] persist restore warnings for task %d: %v", job.TaskID, err)
		}
	}
	databaseRestored = true
	if err := files.commit(); err != nil {
		return err
	}
	s.archiveProgress(job.ID, "consume_package", 95)
	return s.finishArchiveRestore(job)
}

func missingReferenceDirWarnings(dirs []pgdb.ReferenceDir) []string {
	var out []string
	for _, rd := range dirs {
		p := strings.TrimSpace(rd.RealPath)
		if p == "" {
			p = strings.TrimSpace(rd.HostPath)
		}
		if p == "" {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil || !fi.IsDir() {
			out = append(out, fmt.Sprintf("reference directory %q (%s) is missing or inaccessible on this host; restored without local folder access", rd.Alias, p))
		}
	}
	return out
}

func (s *Server) loadRestoredTask(taskID int64) {
	id := strconv.FormatInt(taskID, 10)
	var restored *Task
	for _, task := range s.m.LoadExisting() {
		if task.ID == id {
			restored = task
			break
		}
	}
	if restored == nil {
		restored, _ = s.m.Task(id)
	}
	if restored == nil {
		return
	}
	lc := restored.lifecycleSnapshot()
	if lc.Paused {
		s.engine.Pause(id, agent.AbortPausedOnReload)
	}
	if !isTerminalStatus(lc.Status) {
		s.engine.startDeadlineCoordinator(s.ctx, restored)
	}
}

func (s *Server) deleteTaskArchive(job *pgdb.TaskArchive) error {
	if err := s.validateStoredArchive(job.ArchivePath); err != nil {
		return err
	}
	if strings.HasPrefix(job.ArchivePath, "s3://") {
		return s.deleteRemoteTaskArchive(job)
	}
	s.archiveProgress(job.ID, "stage_package_delete", 35)
	staged, moved, err := stageTaskArchivePackageDelete(job.ArchivePath, job.ID)
	if err != nil {
		return err
	}
	s.archiveProgress(job.ID, "delete_metadata", 70)
	if err := s.m.pg.DeleteTaskArchiveStub(job.ID); err != nil {
		if moved {
			_ = os.Rename(staged, job.ArchivePath)
		}
		return err
	}
	if moved {
		if err := os.Remove(staged); err != nil && !os.IsNotExist(err) {
			log.Printf("[task-archive] archived task %d metadata deleted; stale package cleanup failed: %v", job.TaskID, err)
		}
	}
	return nil
}

func validateArchivePath(dataDir, candidate string) error {
	if strings.TrimSpace(candidate) == "" {
		return errors.New("archive package path is empty")
	}
	root, err := filepath.Abs(taskArchiveRoot(dataDir))
	if err != nil {
		return err
	}
	path, err := filepath.Abs(candidate)
	if err != nil {
		return err
	}
	if rel, err := filepath.Rel(root, path); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("archive package path is outside the managed directory")
	}
	return nil
}

func (s *Server) listTaskArchives(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	size, _ := strconv.Atoi(q.Get("size"))
	result, err := s.m.pg.ListTaskArchives(q.Get("q"), q.Get("state"), page, size)
	writeJSONOrErr(w, http.StatusOK, result, err)
}
func (s *Server) getTaskArchive(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid archive id")
		return
	}
	item, err := s.m.pg.GetTaskArchive(id)
	if checkErr(w, err) {
		return
	}
	if item == nil {
		writeErr(w, 404, "archive not found")
		return
	}
	writeJSON(w, 200, item)
}
func (s *Server) queueArchiveItem(w http.ResponseWriter, item *pgdb.TaskArchive, err error) {
	if err != nil {
		writeArchiveError(w, err)
		return
	}
	s.notifyTaskArchiveWorker()
	writeJSON(w, http.StatusAccepted, item)
}
func (s *Server) queueTaskArchive(w http.ResponseWriter, r *http.Request) {
	id, ok := canonicalTaskID(r.PathValue("id"))
	if !ok {
		writeErr(w, 400, "invalid task id")
		return
	}
	numeric, _ := strconv.ParseInt(id, 10, 64)
	item, err := s.m.pg.QueueTaskArchive(numeric)
	s.queueArchiveItem(w, item, err)
}
func (s *Server) queueArchiveByID(w http.ResponseWriter, r *http.Request, fn func(int64) (*pgdb.TaskArchive, error)) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid archive id")
		return
	}
	item, err := fn(id)
	s.queueArchiveItem(w, item, err)
}
func (s *Server) queueTaskArchiveRestore(w http.ResponseWriter, r *http.Request) {
	s.queueArchiveByID(w, r, s.m.pg.QueueTaskArchiveRestore)
}
func (s *Server) queueTaskArchiveDelete(w http.ResponseWriter, r *http.Request) {
	s.queueArchiveByID(w, r, s.m.pg.QueueTaskArchiveDelete)
}
func makeBatchItem(id string, fallbackArchive int64, archive *pgdb.TaskArchive, err error) archiveBatchItem {
	item := archiveBatchItem{ID: id, Archive: fallbackArchive, OK: err == nil, Queued: err == nil}
	if err != nil {
		item.Error = err.Error()
	} else if archive != nil {
		item.Archive = archive.ID
	}
	return item
}
func (s *Server) writeArchiveBatch(w http.ResponseWriter, items []archiveBatchItem) {
	s.notifyTaskArchiveWorker()
	writeJSON(w, http.StatusAccepted, map[string]any{"items": items})
}
func (s *Server) queueTaskArchivesBatch(w http.ResponseWriter, r *http.Request) {
	request, ok := decodeJSON[archiveBatchRequest](w, r, 0)
	if !ok {
		return
	}
	parsed := normalizeBatchTaskIDs(request.TaskIDs)
	if len(parsed) == 0 {
		writeErr(w, 400, "task_ids cannot be empty")
		return
	}
	if len(parsed) > 100 {
		writeErr(w, 400, "at most 100 tasks can be processed at once")
		return
	}
	ids, items := make([]string, 0, len(parsed)), make([]archiveBatchItem, 0, len(parsed))
	for _, it := range parsed {
		if !it.valid {
			items = append(items, archiveBatchItem{ID: it.id, Error: "invalid task id"})
		} else {
			ids = append(ids, it.id)
		}
	}
	for _, id := range s.orderLiveTaskArchiveBatch(ids) {
		n, _ := strconv.ParseInt(id, 10, 64)
		archive, err := s.m.pg.QueueTaskArchive(n)
		items = append(items, makeBatchItem(id, 0, archive, err))
	}
	s.writeArchiveBatch(w, items)
}
func (s *Server) queueTaskArchiveActionBatch(w http.ResponseWriter, r *http.Request, action string) {
	request, ok := decodeJSON[archiveBatchRequest](w, r, 0)
	if !ok {
		return
	}
	ids, err := normalizeArchiveIDs(request.ArchiveIDs)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	fn := s.m.pg.QueueTaskArchiveDelete
	if action == "restore" {
		fn = s.m.pg.QueueTaskArchiveRestore
	}
	ordered := s.orderColdTaskArchiveBatch(ids, action == "restore")
	items := make([]archiveBatchItem, 0, len(ordered))
	for _, id := range ordered {
		archive, err := fn(id)
		items = append(items, makeBatchItem(strconv.FormatInt(id, 10), id, archive, err))
	}
	s.writeArchiveBatch(w, items)
}
func (s *Server) restoreTaskArchivesBatch(w http.ResponseWriter, r *http.Request) {
	s.queueTaskArchiveActionBatch(w, r, "restore")
}
func (s *Server) deleteTaskArchivesBatch(w http.ResponseWriter, r *http.Request) {
	s.queueTaskArchiveActionBatch(w, r, "delete")
}

func normalizeArchiveIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, errors.New("archive_ids cannot be empty")
	}
	if len(ids) > 100 {
		return nil, errors.New("at most 100 archives can be processed at once")
	}
	seen, out := map[int64]bool{}, make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("invalid archive id %d", id)
		}
		if !seen[id] {
			seen[id], out = true, append(out, id)
		}
	}
	return out, nil
}

func (s *Server) orderLiveTaskArchiveBatch(ids []string) []string {
	sources := map[string][]string{}
	for _, id := range ids {
		if task, ok := s.m.Task(id); ok {
			for _, src := range task.lifecycleSnapshot().SourceTaskIDs {
				sources[id] = append(sources[id], strconv.FormatInt(src, 10))
			}
		}
	}
	return topoTaskIDs(ids, sources, false)
}

func (s *Server) orderColdTaskArchiveBatch(ids []int64, restore bool) []int64 {
	taskToArchive, sources := map[string]int64{}, map[string][]string{}
	var taskIDs []string
	for _, id := range ids {
		if a, err := s.m.pg.GetTaskArchive(id); err == nil && a != nil {
			tid := strconv.FormatInt(a.TaskID, 10)
			taskToArchive[tid], taskIDs = id, append(taskIDs, tid)
			for _, src := range a.SourceTaskIDs {
				sources[tid] = append(sources[tid], strconv.FormatInt(src, 10))
			}
		}
	}
	ordered, seen := make([]int64, 0, len(ids)), map[int64]bool{}
	for _, tid := range topoTaskIDs(taskIDs, sources, restore) {
		id := taskToArchive[tid]
		ordered, seen[id] = append(ordered, id), true
	}
	for _, id := range ids {
		if !seen[id] {
			ordered = append(ordered, id)
		}
	}
	return ordered
}

// topoTaskIDs orders source->dependent for restore and dependent->source for archive/delete.
func topoTaskIDs(ids []string, sources map[string][]string, restore bool) []string {
	set, adj, indeg := map[string]bool{}, map[string][]string{}, map[string]int{}
	for _, id := range ids {
		set[id] = true
	}
	for dep, srcIDs := range sources {
		for _, src := range srcIDs {
			if !set[dep] || !set[src] {
				continue
			}
			from, to := dep, src
			if restore {
				from, to = src, dep
			}
			adj[from] = append(adj[from], to)
			indeg[to]++
		}
	}
	var queue []string
	for _, id := range ids {
		if indeg[id] == 0 {
			queue = append(queue, id)
		}
	}
	ordered := make([]string, 0, len(ids))
	for len(queue) > 0 {
		id := queue[0]
		queue, ordered = queue[1:], append(ordered, id)
		for _, next := range adj[id] {
			if indeg[next]--; indeg[next] == 0 {
				queue = append(queue, next)
			}
		}
	}
	if len(ordered) != len(ids) {
		seen := map[string]bool{}
		for _, id := range ordered {
			seen[id] = true
		}
		for _, id := range ids {
			if !seen[id] {
				ordered = append(ordered, id)
			}
		}
	}
	return ordered
}

func writeArchiveError(w http.ResponseWriter, err error) {
	status := http.StatusConflict
	if errors.Is(err, pgdb.ErrTaskArchiveNotFound) {
		status = http.StatusNotFound
	} else if !errors.Is(err, pgdb.ErrTaskArchiveIneligible) && !errors.Is(err, pgdb.ErrTaskArchiveQueued) &&
		!errors.Is(err, pgdb.ErrTaskArchiveDependent) && !errors.Is(err, pgdb.ErrTaskArchiveState) &&
		!errors.Is(err, pgdb.ErrTaskArchiveDeleteBlocked) {
		status = http.StatusInternalServerError
	}
	writeErr(w, status, err.Error())
}
