package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/toolbox"
	"github.com/Autumn-27/norma/transcript"
)

const (
	defaultStorageGCInterval = 6 * time.Hour
	defaultDoneTaskGrace     = 24 * time.Hour
	defaultTranscriptMinAge  = time.Hour
	defaultSpillMaxAge       = 7 * 24 * time.Hour
	defaultTrafficMaxAge     = 14 * 24 * time.Hour
	defaultTrafficMaxBytes   = 2 << 30
	defaultToolboxExtractAge = time.Hour
)

// StorageGCOptions controls automated and on-demand storage garbage collection.
type StorageGCOptions struct {
	DoneTaskGrace      time.Duration
	Force              bool
	IncludeAllInactive bool // ONLY when explicitly requested; never set in background GC.
	TranscriptMinAge   time.Duration
	SpillMaxAge        time.Duration
	TrafficMaxAge      time.Duration
	TrafficMaxBytes    int64
	ToolboxExtractAge  time.Duration
	Now                func() time.Time
}

// StorageGCResult reports the items removed or compacted by RunStorageGC.
type StorageGCResult struct {
	Removed                 int64 `json:"removed"`
	TaskScratchDirsRemoved  int64 `json:"task_scratch_dirs_removed"`
	RescuedArtifacts        int64 `json:"rescued_artifacts"`
	TranscriptsCompressed   int64 `json:"transcripts_compressed"`
	TranscriptBytesSaved    int64 `json:"transcript_bytes_saved"`
	SpillDirsRemoved        int64 `json:"spill_dirs_removed"`
	SpillFilesRemoved       int64 `json:"spill_files_removed"`
	TrafficExchangesRemoved int64 `json:"traffic_exchanges_removed"`
	ToolboxExtractsRemoved  int64 `json:"toolbox_extracts_removed"`
}

func isTranscriptFileName(name string) bool {
	return strings.HasSuffix(name, ".jsonl") || strings.HasSuffix(name, ".jsonl.zst")
}

func matchesTranscriptEntry(entry os.DirEntry, prefix string) bool {
	name := entry.Name()
	return strings.HasPrefix(name, prefix) && (entry.IsDir() || isTranscriptFileName(name))
}

func isWorkerScratchDirName(name string) bool {
	digits, ok := strings.CutPrefix(name, "i")
	if !ok || digits == "" {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	return true
}

func isProtectedTaskSubdir(name string) bool {
	switch name {
	case "uploads", "artifacts", "evidence", "main":
		return true
	default:
		return false
	}
}

func (o StorageGCOptions) normalize() (StorageGCOptions, time.Time) {
	now := time.Now()
	if o.Now != nil {
		now = o.Now()
	}
	if o.Force {
		o.DoneTaskGrace = 0
		o.TranscriptMinAge = 0
	} else {
		if o.DoneTaskGrace <= 0 {
			o.DoneTaskGrace = defaultDoneTaskGrace
		}
		if o.TranscriptMinAge <= 0 {
			o.TranscriptMinAge = defaultTranscriptMinAge
		}
	}
	if o.SpillMaxAge <= 0 {
		o.SpillMaxAge = defaultSpillMaxAge
	}
	if o.TrafficMaxAge <= 0 {
		o.TrafficMaxAge = defaultTrafficMaxAge
	}
	if o.TrafficMaxBytes <= 0 {
		o.TrafficMaxBytes = defaultTrafficMaxBytes
	}
	if o.ToolboxExtractAge <= 0 {
		o.ToolboxExtractAge = defaultToolboxExtractAge
	}
	return o, now
}

func (s *Server) runStorageGCLoop(ctx context.Context) {
	if ctx == nil {
		return
	}
	timer := time.NewTicker(defaultStorageGCInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if _, err := s.RunStorageGC(ctx, StorageGCOptions{DoneTaskGrace: defaultDoneTaskGrace}); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("[storage-gc] background run failed: %v", err)
			}
		}
	}
}

type gcTaskMeta struct {
	id          string
	expID       int64
	status      string
	queued      bool
	paused      bool
	completedAt time.Time
	hasCompAt   bool
}

func (s *Server) snapshotTasksForGC() ([]gcTaskMeta, bool, error) {
	if s == nil || s.m == nil {
		return nil, false, nil
	}
	if s.m.pg != nil {
		pgTasks, err := s.m.pg.ListTasks()
		if err != nil {
			return nil, true, err
		}
		out := make([]gcTaskMeta, 0, len(pgTasks))
		for _, pt := range pgTasks {
			meta := gcTaskMeta{
				id:     strconv.FormatInt(pt.ID, 10),
				expID:  pt.ExplorationID,
				status: pt.Status,
				queued: pt.Queued,
				paused: pt.Paused,
			}
			if pt.CompletedAt != nil {
				meta.completedAt = *pt.CompletedAt
				meta.hasCompAt = true
			}
			out = append(out, meta)
		}
		return out, true, nil
	}
	memTasks := s.m.List()
	out := make([]gcTaskMeta, 0, len(memTasks))
	for _, t := range memTasks {
		lc := t.lifecycleSnapshot()
		meta := gcTaskMeta{
			id:     t.ID,
			expID:  t.ExpID,
			status: lc.Status,
			queued: lc.Queued,
			paused: lc.Paused,
		}
		if lc.CompletedAt > 0 {
			meta.completedAt = time.Unix(lc.CompletedAt, 0)
			meta.hasCompAt = true
		}
		out = append(out, meta)
	}
	return out, false, nil
}

func (s *Server) isTaskActiveInEngine(taskID string, meta gcTaskMeta) bool {
	if s.engine == nil {
		return meta.status == "running" && !meta.paused
	}
	if s.engine.IsDeleting(taskID) {
		return true
	}
	if !isTerminalStatus(meta.status) && !meta.paused && !meta.queued && s.engine.Started(taskID) && !s.engine.IsPaused(taskID) {
		return true
	}
	return false
}

// RunStorageGC performs automated or on-demand storage hygiene across task
// scratch dirs, idle transcripts, spill files, traffic DB/blobs, and toolbox
// extraction temp dirs.
func (s *Server) RunStorageGC(ctx context.Context, opts StorageGCOptions) (StorageGCResult, error) {
	var res StorageGCResult
	if s == nil || s.m == nil || s.m.dir == "" {
		return res, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}

	opts, now := opts.normalize()
	dataDir := s.m.dir

	tasks, hasPG, err := s.snapshotTasksForGC()
	if err != nil {
		return res, err
	}
	knownTaskIDs := make(map[string]struct{}, len(tasks))
	for _, tm := range tasks {
		knownTaskIDs[tm.id] = struct{}{}
	}

	var errs []error

	// (a) Clean i<id>/ worker scratch for eligible done (or explicitly requested inactive) tasks.
	for _, tm := range tasks {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if s.isTaskActiveInEngine(tm.id, tm) {
			continue
		}
		if !opts.IncludeAllInactive {
			if tm.status != "done" || !tm.hasCompAt || now.Sub(tm.completedAt) < opts.DoneTaskGrace {
				continue
			}
		} else {
			if tm.queued || tm.status == "running" {
				continue
			}
		}
		pruned, rescued, cerr := cleanTaskScratchDirs(filepath.Join(dataDir, "tasks", tm.id))
		res.TaskScratchDirsRemoved += pruned
		res.RescuedArtifacts += rescued
		if cerr != nil {
			errs = append(errs, fmt.Errorf("task %s scratch cleanup: %w", tm.id, cerr))
		}
	}

	if err := ctx.Err(); err != nil {
		return res, err
	}

	// (b) Compress idle closed transcripts, skipping active tasks and busy conversations.
	tx := s.sharedTranscriptStore()
	if tx != nil {
		activePaths := s.collectActiveTranscriptPaths(dataDir, tasks)
		files, saved, cerr := tx.CompactIdle(activePaths, opts.TranscriptMinAge)
		res.TranscriptsCompressed = int64(files)
		res.TranscriptBytesSaved = saved
		if cerr != nil {
			errs = append(errs, fmt.Errorf("compact idle transcripts: %w", cerr))
		}
	}

	if err := ctx.Err(); err != nil {
		return res, err
	}

	// (c) Prune orphaned data/spill/tasks/<id> and stale spill files >7 days.
	spillDirs, spillFiles, cerr := pruneSpillStorage(dataDir, knownTaskIDs, hasPG, s.engine, now, opts.SpillMaxAge)
	res.SpillDirsRemoved = spillDirs
	res.SpillFilesRemoved = spillFiles
	if cerr != nil {
		errs = append(errs, fmt.Errorf("prune spill storage: %w", cerr))
	}

	if err := ctx.Err(); err != nil {
		return res, err
	}

	// (d) Prune expired/excess traffic exchanges and trigger reclaim.
	if tr := s.m.Traffic(); tr != nil {
		n, perr := tr.PruneExpired(opts.TrafficMaxAge, opts.TrafficMaxBytes)
		res.TrafficExchangesRemoved = n
		if perr != nil {
			errs = append(errs, fmt.Errorf("prune traffic: %w", perr))
		}
	}

	if err := ctx.Err(); err != nil {
		return res, err
	}

	// (e) Prune stale toolbox .extract-* dirs.
	tbRemoved, tbErr := toolbox.PruneStaleExtracts(dataDir, opts.ToolboxExtractAge)
	res.ToolboxExtractsRemoved = int64(tbRemoved)
	if tbErr != nil {
		errs = append(errs, fmt.Errorf("prune toolbox extracts: %w", tbErr))
	}

	res.Removed = res.TaskScratchDirsRemoved + res.SpillDirsRemoved + res.SpillFilesRemoved +
		res.TrafficExchangesRemoved + res.ToolboxExtractsRemoved

	return res, errors.Join(errs...)
}

func cleanTaskScratchDirs(taskDir string) (removedDirs, rescuedFiles int64, err error) {
	entries, err := os.ReadDir(taskDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	var errs []error
	for _, entry := range entries {
		name := entry.Name()
		if isProtectedTaskSubdir(name) || !isWorkerScratchDirName(name) {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.IsDir() {
			continue
		}
		workerDir := filepath.Join(taskDir, name)
		var rescueErrs []error
		for _, sub := range []string{"artifacts", "evidence"} {
			srcSub := filepath.Join(workerDir, sub)
			info, lerr := os.Lstat(srcSub)
			if lerr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			hasFiles, emptyErr := dirHasFiles(srcSub)
			if emptyErr != nil {
				rescueErrs = append(rescueErrs, emptyErr)
				continue
			}
			if !hasFiles {
				continue
			}
			dstDir := filepath.Join(taskDir, "artifacts", name)
			if sub == "evidence" {
				dstDir = filepath.Join(dstDir, "evidence")
			}
			moved, merr := rescueDirContents(srcSub, dstDir)
			rescuedFiles += moved
			if merr != nil {
				rescueErrs = append(rescueErrs, merr)
			}
		}
		if len(rescueErrs) > 0 {
			errs = append(errs, rescueErrs...)
			continue
		}
		if rerr := os.RemoveAll(workerDir); rerr != nil {
			errs = append(errs, rerr)
			continue
		}
		removedDirs++
	}
	return removedDirs, rescuedFiles, errors.Join(errs...)
}

func dirHasFiles(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	for _, e := range entries {
		if e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			subHas, err := dirHasFiles(filepath.Join(dir, e.Name()))
			if err != nil {
				return false, err
			}
			if subHas {
				return true, nil
			}
			continue
		}
		return true, nil
	}
	return false, nil
}

func rescueDirContents(srcDir, dstDir string) (int64, error) {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return 0, err
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return 0, err
	}
	var moved int64
	for _, e := range entries {
		name := e.Name()
		src := filepath.Join(srcDir, name)
		dst := filepath.Join(dstDir, name)
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if e.IsDir() {
			if _, statErr := os.Lstat(dst); errors.Is(statErr, os.ErrNotExist) {
				if err := os.Rename(src, dst); err == nil {
					cnt, _ := countFilesInDir(dst)
					moved += cnt
					continue
				}
			}
			subMoved, err := rescueDirContents(src, dst)
			moved += subMoved
			if err != nil {
				return moved, err
			}
			continue
		}
		if _, statErr := os.Lstat(dst); statErr == nil {
			dst = uniqueRescueDestPath(dst)
		}
		if err := os.Rename(src, dst); err != nil {
			if err := copyFileAtomic(src, dst); err != nil {
				return moved, err
			}
			_ = os.Remove(src)
		}
		moved++
	}
	return moved, nil
}

func uniqueRescueDestPath(dst string) string {
	ext := filepath.Ext(dst)
	base := strings.TrimSuffix(dst, ext)
	for i := 1; i < 1000; i++ {
		cand := fmt.Sprintf("%s.%d%s", base, i, ext)
		if _, err := os.Lstat(cand); errors.Is(err, os.ErrNotExist) {
			return cand
		}
	}
	return fmt.Sprintf("%s.%d%s", base, time.Now().UnixNano(), ext)
}

func countFilesInDir(dir string) (int64, error) {
	var count int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d != nil && !d.IsDir() {
			count++
		}
		return err
	})
	return count, err
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".rescue.tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	syncErr := out.Sync()
	closeErr := out.Close()
	if err := errors.Join(copyErr, syncErr, closeErr); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (s *Server) collectActiveTranscriptPaths(dataDir string, tasks []gcTaskMeta) map[string]struct{} {
	active := make(map[string]struct{})
	txDir := filepath.Join(dataDir, "transcripts")
	activePrefixes := make([]string, 0)
	for _, tm := range tasks {
		if !isTerminalStatus(tm.status) || s.isTaskActiveInEngine(tm.id, tm) {
			activePrefixes = append(activePrefixes, fmt.Sprintf("exp%d-", tm.expID))
		}
	}
	withLock(&s.chatMu, func() {
		for k, busy := range s.chatBusy {
			if busy {
				activePrefixes = append(activePrefixes, k)
			}
		}
	})
	if len(activePrefixes) == 0 {
		return active
	}
	entries, err := os.ReadDir(txDir)
	if err != nil {
		return active
	}
	for _, e := range entries {
		name := e.Name()
		for _, pfx := range activePrefixes {
			if strings.HasPrefix(name, pfx) {
				active[filepath.Join(txDir, name)] = struct{}{}
				break
			}
		}
	}
	return active
}

func pruneSpillStorage(dataDir string, knownTaskIDs map[string]struct{}, hasPG bool, engine *Engine, now time.Time, maxAge time.Duration) (removedDirs, removedFiles int64, err error) {
	spillRoot := filepath.Join(dataDir, "spill")
	spillTasksDir := filepath.Join(spillRoot, "tasks")
	var errs []error

	if hasPG {
		entries, rerr := os.ReadDir(spillTasksDir)
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			errs = append(errs, rerr)
		} else {
			for _, e := range entries {
				if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
					continue
				}
				id := e.Name()
				if _, ok := knownTaskIDs[id]; ok {
					continue
				}
				if engine != nil && engine.IsDeleting(id) {
					continue
				}
				if rmErr := os.RemoveAll(filepath.Join(spillTasksDir, id)); rmErr != nil {
					errs = append(errs, rmErr)
					continue
				}
				removedDirs++
			}
		}
	}

	if maxAge > 0 {
		var candidateDirs []string
		walkErr := filepath.WalkDir(spillRoot, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				if errors.Is(werr, os.ErrNotExist) {
					return nil
				}
				return werr
			}
			if d.IsDir() {
				if p != spillRoot && p != spillTasksDir && p != filepath.Join(spillRoot, "sessions") {
					candidateDirs = append(candidateDirs, p)
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			info, ierr := d.Info()
			if ierr != nil {
				if !errors.Is(ierr, os.ErrNotExist) {
					errs = append(errs, ierr)
				}
				return nil
			}
			if now.Sub(info.ModTime()) > maxAge {
				if rmErr := os.Remove(p); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
					errs = append(errs, rmErr)
					return nil
				}
				removedFiles++
			}
			return nil
		})
		if walkErr != nil && !errors.Is(walkErr, os.ErrNotExist) {
			errs = append(errs, walkErr)
		}
		// Clean up any empty subdirectories left after removing expired spill files.
		for i := len(candidateDirs) - 1; i >= 0; i-- {
			_ = os.Remove(candidateDirs[i])
		}
	}

	return removedDirs, removedFiles, errors.Join(errs...)
}

func compressTaskTranscripts(dataDir string, tx *transcript.Store, expID int64) {
	if dataDir == "" || tx == nil || expID <= 0 {
		return
	}
	txDir := filepath.Join(dataDir, "transcripts")
	prefix := fmt.Sprintf("exp%d-", expID)
	entries, err := os.ReadDir(txDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		full := filepath.Join(txDir, name)
		if !entry.IsDir() {
			if strings.HasSuffix(name, ".jsonl") {
				if _, cerr := tx.CompactPath(full); cerr != nil {
					log.Printf("[transcript] compact %s: %v", full, cerr)
				}
			}
			continue
		}
		_ = filepath.WalkDir(full, func(p string, d fs.DirEntry, werr error) error {
			if werr == nil && d != nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".jsonl") {
				if _, cerr := tx.CompactPath(p); cerr != nil {
					log.Printf("[transcript] compact %s: %v", p, cerr)
				}
			}
			return nil
		})
	}
}
