package db

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type archiveJSONTestRows struct {
	values [][]byte
	next   int
}

func (r *archiveJSONTestRows) Next() bool {
	if r.next >= len(r.values) {
		return false
	}
	r.next++
	return true
}

func (r *archiveJSONTestRows) Scan(dest ...any) error {
	if len(dest) != 1 || r.next == 0 || r.next > len(r.values) {
		return fmt.Errorf("invalid archive test row scan")
	}
	target, ok := dest[0].(*[]byte)
	if !ok {
		return fmt.Errorf("archive test row destination is %T", dest[0])
	}
	*target = append((*target)[:0], r.values[r.next-1]...)
	return nil
}

func (r *archiveJSONTestRows) Err() error { return nil }

func TestQueryArchiveRowsStreamsJSON(t *testing.T) {
	payload := strings.Repeat("large request/response payload ", 64*1024)
	values := make([][]byte, 2)
	var err error
	values[0], err = json.Marshal(map[string]any{"id": int64(1), "body": payload})
	if err != nil {
		t.Fatal(err)
	}
	values[1], err = json.Marshal(map[string]any{"id": int64(2), "body": "quoted: \"value\"\nline"})
	if err != nil {
		t.Fatal(err)
	}
	raw, count, err := encodeArchiveRows(&archiveJSONTestRows{values: values})
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("row count=%d, want 2", count)
	}
	var rows []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("decoded row count=%d, want 2", len(rows))
	}
	if rows[0].ID != 1 || rows[0].Body != payload || rows[1].ID != 2 || rows[1].Body != "quoted: \"value\"\nline" {
		t.Fatal("streamed rows were reordered or truncated")
	}
}

func TestWriteArchiveRowsProducesJSONSequence(t *testing.T) {
	values := [][]byte{
		json.RawMessage(`{"id":1,"body":"first"}`),
		json.RawMessage(`{"id":2,"body":"second\\nline"}`),
	}
	var output bytes.Buffer
	count, err := writeArchiveRows(&archiveJSONTestRows{values: values}, &output)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("streamed row count=%d, want 2", count)
	}
	decoder := json.NewDecoder(&output)
	for wantID := int64(1); wantID <= 2; wantID++ {
		var row struct {
			ID int64 `json:"id"`
		}
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if row.ID != wantID {
			t.Fatalf("streamed row id=%d, want %d", row.ID, wantID)
		}
	}
}

func TestTaskArchiveFormatCompatibility(t *testing.T) {
	for _, version := range []int{TaskArchiveLegacyFormatVersion, TaskArchiveFormatVersion} {
		if !IsTaskArchiveFormatSupported(version) {
			t.Fatalf("archive format %d should be supported", version)
		}
	}
	for _, version := range []int{0, TaskArchiveFormatVersion + 1} {
		if IsTaskArchiveFormatSupported(version) {
			t.Fatalf("archive format %d should be rejected", version)
		}
	}
	invalidSnapshots := []*TaskArchiveSnapshot{
		{FormatVersion: TaskArchiveLegacyFormatVersion, StreamedTables: map[string]string{"llm_records": TaskArchiveLLMRecordsPath}},
		{FormatVersion: TaskArchiveFormatVersion, StreamedTables: map[string]string{"unknown": "database/unknown.ndjson"}},
	}
	for _, snapshot := range invalidSnapshots {
		if _, err := (&DB{}).RestoreTaskArchive(1, snapshot, 0); !errors.Is(err, ErrTaskArchiveFormatMismatch) {
			t.Fatalf("invalid streamed table metadata returned %v", err)
		}
	}
}

func TestTaskArchiveDatabaseRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("archive database roundtrip", "restore exact graph", TaskCreateOptions{Name: "cold task"})
	if err != nil {
		t.Fatal(err)
	}
	var companyID, llmProfileID int64
	if err := d.QueryRow(`INSERT INTO companies(name,nkey) VALUES($1,$2) RETURNING id`,
		fmt.Sprintf("archive-company-%d", task.ID), fmt.Sprintf("archive-company-%d", task.ID)).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO llm_profiles(name,format,model) VALUES($1,'openai','archive-model') RETURNING id`,
		fmt.Sprintf("archive-chain-%d", task.ID)).Scan(&llmProfileID); err != nil {
		t.Fatal(err)
	}
	exhaustedAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	chainCreatedAt := exhaustedAt.Add(-time.Hour)
	if _, err := d.Exec(`UPDATE tasks SET company_id=$2,llm_profile_id=$3,active_llm_profile_id=$3 WHERE id=$1`, task.ID, companyID, llmProfileID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
VALUES($1,$2,0,'quota_exhausted','balance exhausted',$3,$4,$3)`, task.ID, llmProfileID, exhaustedAt, chainCreatedAt); err != nil {
		t.Fatal(err)
	}
	var assetID, findingID int64
	defer func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1 OR exploration_id=$2`, fmt.Sprint(task.ID), task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, fmt.Sprint(task.ID))
		_, _ = d.Exec(`DELETE FROM skill_usage WHERE task_id=$1 OR exploration_id=$2`, task.ID, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM tool_usage WHERE task_id=$1 OR exploration_id=$2`, task.ID, task.ExplorationID)
		_, _ = d.DeleteFindingsByTask(task.ID)
		if findingID != 0 {
			_, _ = d.DeleteFinding(findingID)
		}
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
		if assetID != 0 {
			_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
		}
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, llmProfileID)
		_, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, companyID)
	}()
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	assetID, err = d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("archive-%d.example", task.ID), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	nodeID, err := store.AddNode(KindFact, map[string]any{"summary": "archived fact", "asset_ids": []int64{assetID}}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Anchor(nodeID, assetID); err != nil {
		t.Fatal(err)
	}
	profileName := fmt.Sprintf("archive-profile-%d", task.ID)
	skillName := fmt.Sprintf("archive-skill-%d", task.ID)
	toolName := fmt.Sprintf("archive-tool-%d", task.ID)
	vulnclass := fmt.Sprintf("archive-vuln-%d", task.ID)
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: fmt.Sprint(task.ID), ExplorationID: task.ExplorationID, Worker: "worker", Model: "test", ProfileName: profileName, InputTokens: 11, OutputTokens: 7}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertSkillUsage(&SkillUsage{Skill: skillName, AgentKey: "worker", TaskID: task.ID, ExplorationID: task.ExplorationID, Found: true}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertToolUsage(&ToolUsage{ToolKey: toolName, AgentKey: "worker", TaskID: task.ID, ExplorationID: task.ExplorationID}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertLLMRecord(&LLMRecord{
		TaskID: fmt.Sprint(task.ID), Model: "archive-model", SessionID: "archive-session",
		Status: "ok", RawRequest: strings.Repeat("request", 1024), RawResponse: strings.Repeat("response", 1024),
	}); err != nil {
		t.Fatal(err)
	}
	if findingID, err = d.AddFinding(task.ID, nodeID, vulnclass, "archive finding", SeverityCritical, "summary", "evidence", "worker", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if archive.Storage != "" {
		t.Fatalf("queued archive without a location has storage %q", archive.Storage)
	}
	encoded, err := json.Marshal(archive)
	if err != nil || bytes.Contains(encoded, []byte(`"storage"`)) {
		t.Fatalf("unknown storage must be omitted from JSON: %s, %v", encoded, err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID || claimed.State != Archiving {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	var llmRecords bytes.Buffer
	snapshot, err := d.SnapshotTaskArchiveWithLLMRecords(task.ID, &llmRecords)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.StreamedTables["llm_records"] != TaskArchiveLLMRecordsPath || snapshot.DataCounts["llm_records"] != 1 {
		t.Fatalf("unexpected streamed LLM metadata: paths=%v counts=%v", snapshot.StreamedTables, snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["llm_records"]) != 0 {
		t.Fatal("streamed LLM records were also retained in manifest memory")
	}
	if snapshot.DataCounts["assets"] != 1 || snapshot.DataCounts["exploration_nodes"] < 2 {
		t.Fatalf("unexpected snapshot counts: %#v", snapshot.DataCounts)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/test-task.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	if live, err := d.GetTask(task.ID); err != nil || live != nil {
		t.Fatalf("archived task must be hidden, got %+v, %v", live, err)
	}
	var nodes, assets, usage int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, assetID).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if nodes != 0 || assets != 0 || usage != 0 {
		t.Fatalf("hot compaction left nodes=%d assets=%d usage=%d", nodes, assets, usage)
	}
	ready, err := d.GetTaskArchive(archive.ID)
	if err != nil || ready == nil || ready.State != ArchiveReady || ready.Storage != "local" {
		t.Fatalf("ready archive = %+v, %v", ready, err)
	}
	var stats map[string]any
	if err := json.Unmarshal(ready.AggregateStats, &stats); err != nil {
		t.Fatal(err)
	}
	if _, ok := stats["tokens"]; !ok {
		t.Fatalf("archive token summary missing: %#v", stats)
	}
	assertArchiveGlobalStats(t, d, profileName, skillName, toolName, vulnclass)
	if _, err := d.Exec(`DELETE FROM companies WHERE id=$1`, companyID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim = %+v, %v", claimed, err)
	}
	warnings, err := d.RestoreTaskArchiveWithLLMRecords(
		archive.ID, snapshot, int64((10 * time.Minute).Seconds()), bytes.NewReader(llmRecords.Bytes()),
	)
	if err != nil {
		t.Fatal(err)
	}
	warningFound := false
	for _, warning := range warnings {
		if strings.Contains(warning, fmt.Sprintf("task company %d has been deleted", companyID)) {
			warningFound = true
		}
	}
	if !warningFound {
		t.Fatalf("missing deleted company warning: %v", warnings)
	}
	live, err := d.GetTask(task.ID)
	if err != nil || live == nil {
		t.Fatalf("restored task = %+v, %v", live, err)
	}
	if live.Name != "cold task" || !live.Paused {
		t.Fatalf("restored task metadata mismatch: %+v", live)
	}
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1 AND $2=ANY(task_ids)`, assetID, task.ID).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if nodes < 2 || assets != 1 || usage != 1 {
		t.Fatalf("restore incomplete nodes=%d assets=%d usage=%d", nodes, assets, usage)
	}
	var restoredRawRequest, restoredRawResponse string
	if err := d.QueryRow(`SELECT COALESCE(raw_request,''),COALESCE(raw_response,'') FROM llm_records WHERE task_id=$1`, fmt.Sprint(task.ID)).
		Scan(&restoredRawRequest, &restoredRawResponse); err != nil {
		t.Fatal(err)
	}
	if restoredRawRequest != strings.Repeat("request", 1024) || restoredRawResponse != strings.Repeat("response", 1024) {
		t.Fatal("restored streamed LLM record body was truncated")
	}
	var restoredCompanyID *int64
	var restoredStatus, restoredError string
	var restoredExhaustedAt, restoredCreatedAt time.Time
	if err := d.QueryRow(`SELECT company_id FROM tasks WHERE id=$1`, task.ID).Scan(&restoredCompanyID); err != nil {
		t.Fatal(err)
	}
	if restoredCompanyID != nil {
		t.Fatalf("deleted legacy company restored as %v", *restoredCompanyID)
	}
	if err := d.QueryRow(`SELECT status,COALESCE(last_error,''),exhausted_at,created_at FROM task_llm_profiles WHERE task_id=$1 AND profile_id=$2`,
		task.ID, llmProfileID).Scan(&restoredStatus, &restoredError, &restoredExhaustedAt, &restoredCreatedAt); err != nil {
		t.Fatal(err)
	}
	if restoredStatus != "quota_exhausted" || restoredError != "balance exhausted" ||
		!restoredExhaustedAt.Equal(exhaustedAt) || !restoredCreatedAt.Equal(chainCreatedAt) {
		t.Fatalf("LLM chain state/time mismatch: status=%s error=%q exhausted=%s created=%s",
			restoredStatus, restoredError, restoredExhaustedAt, restoredCreatedAt)
	}
	assertArchiveGlobalStats(t, d, profileName, skillName, toolName, vulnclass)
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if item, err := d.GetTaskArchive(archive.ID); err != nil || item != nil {
		t.Fatalf("archive metadata must be consumed: %+v, %v", item, err)
	}
}

func TestTaskArchiveBlockersIgnoreQueuedDependents(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	source, err := d.CreateTaskWithOptions("archive blocker source", "source", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dependent, err := d.CreateTaskWithOptions("archive blocker dependent", "dependent", TaskCreateOptions{
		SourceTaskIDs: []int64{source.ID},
	})
	if err != nil {
		_ = d.DeleteTask(source.ID)
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id IN ($1,$2)`, source.ID, dependent.ID)
		_ = d.DeleteTask(dependent.ID)
		_ = d.DeleteTask(source.ID)
	}()

	blockers, err := d.TaskArchiveBlockers()
	if err != nil {
		t.Fatal(err)
	}
	if blockers[source.ID] != dependent.ID {
		t.Fatalf("source blocker=%d, want dependent %d", blockers[source.ID], dependent.ID)
	}
	assertPerTaskBlockers(t, d, blockers, map[int64]int64{source.ID: dependent.ID, dependent.ID: 0})
	if err := d.SetPaused(dependent.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchive(dependent.ID); err != nil {
		t.Fatal(err)
	}
	blockers, err = d.TaskArchiveBlockers()
	if err != nil {
		t.Fatal(err)
	}
	if blocker := blockers[source.ID]; blocker != 0 {
		t.Fatalf("queued dependent must not block source, got %d", blocker)
	}
	assertPerTaskBlockers(t, d, blockers, map[int64]int64{source.ID: 0, dependent.ID: 0})
}

// assertPerTaskBlockers checks TaskArchiveBlocker against the expected blocker
// of each task and against the global TaskArchiveBlockers map.
func assertPerTaskBlockers(t *testing.T, d *DB, global map[int64]int64, want map[int64]int64) {
	t.Helper()
	for taskID, wantBlocker := range want {
		got, err := d.TaskArchiveBlocker(taskID)
		if err != nil {
			t.Fatal(err)
		}
		if got != wantBlocker {
			t.Fatalf("TaskArchiveBlocker(%d)=%d, want %d", taskID, got, wantBlocker)
		}
		if got != global[taskID] {
			t.Fatalf("TaskArchiveBlocker(%d)=%d, TaskArchiveBlockers()[%d]=%d", taskID, got, taskID, global[taskID])
		}
	}
}

func TestRecoverInterruptedArchiveRequiresManualRetry(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("interrupted archive", "must not restart automatically", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	queued, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state=$2,phase='snapshot_database',progress=10 WHERE id=$1`, queued.ID, Archiving); err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverTaskArchiveJobs(); err != nil {
		t.Fatal(err)
	}
	recovered, err := d.GetTaskArchive(queued.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered == nil || recovered.State != ArchiveFailed || recovered.Phase != "interrupted" || recovered.Error == "" {
		t.Fatalf("recovered archive=%+v, want explicit-retry failure", recovered)
	}
}

func assertArchiveGlobalStats(t *testing.T, d *DB, profileName, skillName, toolName, vulnclass string) {
	t.Helper()
	profiles, err := d.UsageByProfile()
	if err != nil {
		t.Fatal(err)
	}
	matchedProfile := false
	for _, profile := range profiles {
		if profile.ProfileName != profileName {
			continue
		}
		matchedProfile = true
		if profile.Calls != 1 || profile.Tasks != 1 || profile.InputTokens != 11 || profile.OutputTokens != 7 {
			t.Fatalf("archive profile aggregate double-counted or missing: %+v", profile)
		}
	}
	if !matchedProfile {
		t.Fatalf("archive profile aggregate %q missing", profileName)
	}
	skills, err := d.SkillStats()
	if err != nil {
		t.Fatal(err)
	}
	matchedSkill := false
	for _, skill := range skills {
		if skill.Skill == skillName {
			matchedSkill = skill.Calls == 1 && skill.Tasks == 1
		}
	}
	if !matchedSkill {
		t.Fatalf("archive skill aggregate %q missing or double-counted: %+v", skillName, skills)
	}
	tools, err := d.ToolUsageCounts()
	if err != nil {
		t.Fatal(err)
	}
	if tools[toolName] != 1 {
		t.Fatalf("archive tool aggregate %q=%d, want 1", toolName, tools[toolName])
	}
	findings, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	foundClass := false
	for _, item := range findings.VulnClasses {
		if item == vulnclass {
			foundClass = true
		}
	}
	if !foundClass {
		t.Fatalf("archive finding class %q missing", vulnclass)
	}
}

// An archive written before report_state existed restores with the column's
// default instead of failing on the NOT NULL constraint.
func TestFillArchiveDefaults(t *testing.T) {
	raw := json.RawMessage(`[{"id":1,"summary":"old"},{"id":2,"report_state":null},{"id":3,"report_state":"submitted"}]`)
	out, err := fillArchiveDefaults("findings", raw)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(out, &rows); err != nil {
		t.Fatal(err)
	}
	want := []string{`"none"`, `"none"`, `"submitted"`}
	for i, row := range rows {
		if string(row["report_state"]) != want[i] {
			t.Fatalf("row %d report_state=%s, want %s", i, row["report_state"], want[i])
		}
	}

	// Side memory keeps its own default, and other tables pass through.
	out, err = fillArchiveDefaults("side_question_sessions", json.RawMessage(`[{"id":1}]`))
	if err != nil || !strings.Contains(string(out), `"memory":{}`) {
		t.Fatalf("side memory default missing: %s err=%v", out, err)
	}
	in := json.RawMessage(`[{"id":1}]`)
	out, err = fillArchiveDefaults("activity", in)
	if err != nil || string(out) != string(in) {
		t.Fatalf("activity changed: %s err=%v", out, err)
	}
}

// FailTaskArchiveJob fails a job that is still running. A failure reported after
// the archive committed (the worker recovers a panic in the cleanup that follows
// the commit) must not turn a ready archive into archive_failed: it could then
// be neither restored nor deleted.
func TestFailTaskArchiveJobKeepsCommittedState(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("late archive failure", "must stay ready", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	queued, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ state, want string }{{Archiving, ArchiveFailed}, {ArchiveReady, ArchiveReady}} {
		if _, err := d.Exec(`UPDATE task_archives SET state=$2,error='' WHERE id=$1`, queued.ID, c.state); err != nil {
			t.Fatal(err)
		}
		if err := d.FailTaskArchiveJob(queued.ID, Archiving, errors.New("late failure")); err != nil {
			t.Fatal(err)
		}
		item, err := d.GetTaskArchive(queued.ID)
		if err != nil || item == nil {
			t.Fatalf("archive %d: %v", queued.ID, err)
		}
		if item.State != c.want || (c.want == ArchiveFailed) != (item.Error == "late failure") {
			t.Fatalf("failing a job in state %s: state=%s error=%q, want state %s", c.state, item.State, item.Error, c.want)
		}
	}
}

// TestRestoreTaskArchiveBackfillsPostArchiveNotNullDefaults verifies DB-003:
// archives predating exploration_nodes.content_version and findings' poe_level,
// verification_status, verification_note, counterevidence, and
// confidence_rationale restore cleanly with schema defaults instead of failing
// NOT NULL checks under json_populate_recordset.
func TestRestoreTaskArchiveBackfillsPostArchiveNotNullDefaults(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTaskWithOptions("legacy archive defaults", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})

	es := d.Exploration(task.ExplorationID)
	intentID, err := es.AddIntent(map[string]any{"summary": "legacy intent"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, 0, "sqli", "legacy finding", "high", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/legacy-defaults.tar.zst", "fixture", 1, 1); err != nil {
		t.Fatal(err)
	}

	// Strip all post-archive NOT NULL columns from exploration_nodes and findings.
	nodeRows, err := decodeArchiveRows(snapshot.Tables["exploration_nodes"])
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range nodeRows {
		delete(row, "content_version")
	}
	snapshot.Tables["exploration_nodes"], _ = json.Marshal(nodeRows)

	findingRows, err := decodeArchiveRows(snapshot.Tables["findings"])
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range findingRows {
		for _, col := range []string{"report_state", "poe_level", "verification_status", "verification_note", "counterevidence", "confidence_rationale"} {
			delete(row, col)
		}
	}
	snapshot.Tables["findings"], _ = json.Marshal(findingRows)

	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatalf("RestoreTaskArchive missing post-archive NOT NULL cols failed: %v", err)
	}

	var contentVersion int
	if err := d.QueryRow(`SELECT content_version FROM exploration_nodes WHERE id=$1`, intentID).Scan(&contentVersion); err != nil || contentVersion != 0 {
		t.Fatalf("exploration_nodes.content_version=%d err=%v, want 0", contentVersion, err)
	}
	var poeLevel int
	var verificationStatus, verificationNote, counterevidence, confidenceRationale, reportState string
	if err := d.QueryRow(`SELECT poe_level, verification_status, verification_note, counterevidence, confidence_rationale, report_state FROM findings WHERE id=$1`, findingID).
		Scan(&poeLevel, &verificationStatus, &verificationNote, &counterevidence, &confidenceRationale, &reportState); err != nil {
		t.Fatal(err)
	}
	if poeLevel != 0 || verificationStatus != "unverified" || verificationNote != "" || counterevidence != "" || confidenceRationale != "" || reportState != "none" {
		t.Fatalf("unexpected finding defaults: poe=%d status=%q note=%q counter=%q rationale=%q report_state=%q",
			poeLevel, verificationStatus, verificationNote, counterevidence, confidenceRationale, reportState)
	}
}

// TestRestoreTaskArchiveDeletedActiveLLMProfileCursor verifies DB2-01:
// when a task's active LLM profile is deleted while the task is archived,
// restoreTaskArchive reconciles the chain using DeleteProfile's cursor rule
// (advancing to the first surviving ready successor after the deleted cursor,
// or clearing the chain to fall back cleanly to default), while leaving
// already-legitimately chain_exhausted tasks untouched.
func TestRestoreTaskArchiveDeletedActiveLLMProfileCursor(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	newProfile := func(label string) int64 {
		id, err := d.SaveProfile(&LLMProfile{
			Name: fmt.Sprintf("db2-01-%s-%d", label, time.Now().UnixNano()), Format: "openai", Model: "m", APIKey: "k",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
		return id
	}
	archiveAndRestore := func(taskID int64, whileArchived func()) ([]string, *Task) {
		if err := d.SetPaused(taskID, true); err != nil {
			t.Fatal(err)
		}
		archive, err := d.QueueTaskArchive(taskID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
			t.Fatal(err)
		}
		snapshot, err := d.SnapshotTaskArchive(taskID)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/db2-01.tar.zst", "sha", 1, 1); err != nil {
			t.Fatal(err)
		}
		whileArchived()
		if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
			t.Fatal(err)
		}
		warnings, err := d.RestoreTaskArchive(archive.ID, snapshot, 0)
		if err != nil {
			t.Fatalf("RestoreTaskArchive: %v", err)
		}
		got, err := d.GetTask(taskID)
		if err != nil || got == nil {
			t.Fatalf("GetTask after restore: got=%+v err=%v", got, err)
		}
		return warnings, got
	}

	t.Run("advances_to_ready_successor_after_deleted_cursor", func(t *testing.T) {
		p0, p1, p2, p3 := newProfile("a0"), newProfile("a1"), newProfile("a2"), newProfile("a3")
		task, err := d.CreateTaskWithOptions("db2-01 advance", "goal", TaskCreateOptions{
			LLMProfileIDs: []int64{p0, p1, p2, p3},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
			_ = d.DeleteTask(task.ID)
		})
		// Start cursor at p1 (leaving p0 ready before cursor) and exhaust p2.
		if err := d.ReplaceTaskLLMProfiles(task.ID, []int64{p0, p1, p2, p3}, p1); err != nil {
			t.Fatal(err)
		}
		if _, err := d.MarkTaskLLMProfileQuotaExhausted(task.ID, p2, "status 429: rate_limit_error"); err != nil {
			t.Fatal(err)
		}
		before, err := d.GetTask(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		_, got := archiveAndRestore(task.ID, func() {
			if err := d.DeleteProfile(p1); err != nil {
				t.Fatal(err)
			}
		})
		if got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != p3 {
			t.Fatalf("active=%v, want %d (must skip pre-cursor %d and exhausted %d)", got.ActiveLLMProfileID, p3, p0, p2)
		}
		if got.LLMProfileID == nil || *got.LLMProfileID != p3 {
			t.Fatalf("llm_profile_id=%v, want %d", got.LLMProfileID, p3)
		}
		if got.LLMFailoverState != "ready" {
			t.Fatalf("failover state=%q, want ready", got.LLMFailoverState)
		}
		if got.LLMChainRevision <= before.LLMChainRevision {
			t.Fatalf("llm_chain_revision=%d, want > %d", got.LLMChainRevision, before.LLMChainRevision)
		}
		if len(got.LLMProfileIDs) != 3 || got.LLMProfileIDs[0] != p0 || got.LLMProfileIDs[1] != p2 || got.LLMProfileIDs[2] != p3 {
			t.Fatalf("chain=%v, want [%d %d %d]", got.LLMProfileIDs, p0, p2, p3)
		}
	})

	t.Run("clears_chain_when_no_ready_successor_exists", func(t *testing.T) {
		p0, p1 := newProfile("b0"), newProfile("b1")
		task, err := d.CreateTaskWithOptions("db2-01 clear", "goal", TaskCreateOptions{
			LLMProfileIDs: []int64{p0, p1},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
			_ = d.DeleteTask(task.ID)
		})
		// Start cursor at p1 so p0 is ready before the cursor and there is no successor.
		if err := d.ReplaceTaskLLMProfiles(task.ID, []int64{p0, p1}, p1); err != nil {
			t.Fatal(err)
		}
		before, err := d.GetTask(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		_, got := archiveAndRestore(task.ID, func() {
			if err := d.DeleteProfile(p1); err != nil {
				t.Fatal(err)
			}
		})
		if got.ActiveLLMProfileID != nil || got.LLMProfileID != nil {
			t.Fatalf("expected nil active/legacy profile, got active=%v legacy=%v", got.ActiveLLMProfileID, got.LLMProfileID)
		}
		if len(got.LLMProfileIDs) != 0 {
			t.Fatalf("expected cleared chain so pre-cursor %d is not revived or stranded, got %v", p0, got.LLMProfileIDs)
		}
		if got.LLMFailoverState != "default" {
			t.Fatalf("failover state=%q, want default (must not wedge in chain_exhausted)", got.LLMFailoverState)
		}
		if got.LLMChainRevision <= before.LLMChainRevision {
			t.Fatalf("llm_chain_revision=%d, want > %d", got.LLMChainRevision, before.LLMChainRevision)
		}
	})

	t.Run("preserves_legitimately_chain_exhausted_archive", func(t *testing.T) {
		p0, p1 := newProfile("c0"), newProfile("c1")
		task, err := d.CreateTaskWithOptions("db2-01 exhausted", "goal", TaskCreateOptions{
			LLMProfileIDs: []int64{p0, p1},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
			_ = d.DeleteTask(task.ID)
		})
		if _, err := d.MarkTaskLLMProfileQuotaExhausted(task.ID, p0, "status 429: rate_limit_error"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.MarkTaskLLMProfileQuotaExhausted(task.ID, p1, "status 429: rate_limit_error"); err != nil {
			t.Fatal(err)
		}
		_, got := archiveAndRestore(task.ID, func() {
			if err := d.DeleteProfile(p0); err != nil {
				t.Fatal(err)
			}
		})
		if got.ActiveLLMProfileID != nil {
			t.Fatalf("expected nil active profile for legitimately exhausted archive, got %v", *got.ActiveLLMProfileID)
		}
		if got.LLMFailoverState != "chain_exhausted" {
			t.Fatalf("failover state=%q, want chain_exhausted", got.LLMFailoverState)
		}
		if len(got.LLMProfileIDs) != 1 || got.LLMProfileIDs[0] != p1 {
			t.Fatalf("surviving exhausted entry lost: chain=%v, want [%d]", got.LLMProfileIDs, p1)
		}
	})
}

func TestTaskArchiveScrubsPendingTurnsAndRoundTripsFullColumns(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	newProfile := func(label string) int64 {
		id, err := d.SaveProfile(&LLMProfile{
			Name: fmt.Sprintf("db3-05-%s-%d", label, time.Now().UnixNano()), Format: "openai", Model: "m", APIKey: "k",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
		return id
	}

	t.Run("scrub_and_full_round_trip_with_role_profile_pruning", func(t *testing.T) {
		pChain := newProfile("chain")
		pKeep := newProfile("keep")
		pDelete := newProfile("delete")
		quietOff := false
		rotateOn := true
		gateOn := true

		task, err := d.CreateTaskWithOptions("db3-05 full cols", "goal", TaskCreateOptions{
			Name:            "db3-05",
			LLMProfileIDs:   []int64{pChain},
			PlanQuietMode:   &quietOff,
			LLMRotate:       &rotateOn,
			TargetGate:      &gateOn,
			MaxWorkers:      7,
			RoleLLMProfiles: map[string]int64{"planner": pKeep, "worker": pDelete},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM pending_chat_turns WHERE task_id=$1`, task.ID)
			_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
			_ = d.DeleteTask(task.ID)
		})

		charter := EngagementCharter{
			Program:            "Acme Confidential",
			AuthorizationBasis: "Signed RoE #42",
			InScope:            []string{"api.acme.test"},
			OutOfScope:         []string{"prod-billing.acme.test"},
			TestingBounds:      []string{"no DoS"},
			Objectives:         []string{"verify authz"},
		}
		if err := d.UpdateTaskEngagementCharter(task.ID, charter); err != nil {
			t.Fatal(err)
		}
		pausedAt := time.Now().UTC().Add(-15 * time.Minute).Truncate(time.Microsecond)
		if _, err := d.Exec(`UPDATE tasks SET paused=true, paused_at=$2, end_reason='operator_paused' WHERE id=$1`, task.ID, pausedAt); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE explorations SET round_no=42 WHERE id=$1`, task.ExplorationID); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO pending_chat_turns(scope_key, task_id, main_seg, agent_msg) VALUES ($1,$2,0,'in-flight')`,
			fmt.Sprintf("db3-05-turn-%d", task.ID), task.ID); err != nil {
			t.Fatal(err)
		}

		archive, err := d.QueueTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
			t.Fatal(err)
		}
		snapshot, err := d.SnapshotTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/db3-05.tar.zst", "sha", 1, 1); err != nil {
			t.Fatal(err)
		}

		// Verify stub scrubbing and pending_chat_turns cleanup.
		var pendingCount int
		if err := d.QueryRow(`SELECT count(*) FROM pending_chat_turns WHERE task_id=$1`, task.ID).Scan(&pendingCount); err != nil || pendingCount != 0 {
			t.Fatalf("pending_chat_turns after CompleteTaskArchive = %d err=%v, want 0", pendingCount, err)
		}
		var (
			stubRoles, stubCharter, stubEndReason          string
			stubMaxWorkers                                 int
			stubRotate, stubTargetGate, stubPlanQuietMode  bool
			stubPausedAt                                   *time.Time
			stubRoundNo                                    int64
		)
		if err := d.QueryRow(`SELECT role_llm_profiles::text, engagement_charter::text, max_workers, llm_rotate, target_gate, plan_quiet_mode, paused_at, end_reason FROM tasks WHERE id=$1`, task.ID).
			Scan(&stubRoles, &stubCharter, &stubMaxWorkers, &stubRotate, &stubTargetGate, &stubPlanQuietMode, &stubPausedAt, &stubEndReason); err != nil {
			t.Fatal(err)
		}
		if stubRoles != "{}" || stubCharter != "{}" || stubMaxWorkers != 0 || stubRotate || !stubTargetGate || !stubPlanQuietMode || stubPausedAt != nil || stubEndReason != "" {
			t.Fatalf("archived stub not scrubbed (target_gate must remain kept): roles=%s charter=%s max_workers=%d rotate=%v gate=%v quiet=%v paused_at=%v end_reason=%q",
				stubRoles, stubCharter, stubMaxWorkers, stubRotate, stubTargetGate, stubPlanQuietMode, stubPausedAt, stubEndReason)
		}
		if err := d.QueryRow(`SELECT round_no FROM explorations WHERE id=$1`, task.ExplorationID).Scan(&stubRoundNo); err != nil || stubRoundNo != 0 {
			t.Fatalf("archived exploration round_no=%d err=%v, want 0", stubRoundNo, err)
		}

		// Deleting pDelete while archived must succeed cleanly without touching the scrubbed stub.
		if err := d.DeleteProfile(pDelete); err != nil {
			t.Fatalf("DeleteProfile while archived: %v", err)
		}

		if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
			t.Fatal(err)
		}
		warnings, err := d.RestoreTaskArchive(archive.ID, snapshot, 0)
		if err != nil {
			t.Fatalf("RestoreTaskArchive: %v", err)
		}
		foundRoleWarning := false
		for _, w := range warnings {
			if strings.Contains(w, fmt.Sprintf("LLM profile %d for role worker has been deleted", pDelete)) {
				foundRoleWarning = true
			}
		}
		if !foundRoleWarning {
			t.Fatalf("expected deleted role profile warning for %d, got %v", pDelete, warnings)
		}

		got, err := d.GetTask(task.ID)
		if err != nil || got == nil {
			t.Fatalf("GetTask after restore: got=%+v err=%v", got, err)
		}
		if got.PlanQuietMode != false || !got.TargetGate || !got.LLMRotate || got.MaxWorkers != 7 {
			t.Fatalf("restored task config mismatch: quiet=%v gate=%v rotate=%v workers=%d",
				got.PlanQuietMode, got.TargetGate, got.LLMRotate, got.MaxWorkers)
		}
		if got.EngagementCharter == nil || got.EngagementCharter.Program != charter.Program || got.EngagementCharter.AuthorizationBasis != charter.AuthorizationBasis {
			t.Fatalf("restored engagement_charter=%+v, want %+v", got.EngagementCharter, charter)
		}
		if len(got.RoleLLMProfiles) != 1 || got.RoleLLMProfiles["planner"] != pKeep {
			t.Fatalf("restored role_llm_profiles=%v, want map[planner:%d]", got.RoleLLMProfiles, pKeep)
		}
		var restoredPausedAt *time.Time
		var restoredEndReason string
		var restoredRoundNo int64
		if err := d.QueryRow(`SELECT paused_at, end_reason FROM tasks WHERE id=$1`, task.ID).Scan(&restoredPausedAt, &restoredEndReason); err != nil {
			t.Fatal(err)
		}
		if restoredPausedAt == nil || !restoredPausedAt.UTC().Equal(pausedAt) || restoredEndReason != "operator_paused" {
			t.Fatalf("restored paused_at=%v end_reason=%q, want %v / operator_paused", restoredPausedAt, restoredEndReason, pausedAt)
		}
		if err := d.QueryRow(`SELECT round_no FROM explorations WHERE id=$1`, task.ExplorationID).Scan(&restoredRoundNo); err != nil || restoredRoundNo != 42 {
			t.Fatalf("restored round_no=%d err=%v, want 42", restoredRoundNo, err)
		}
	})

	t.Run("delete_archive_stub_cleans_pending_chat_turns", func(t *testing.T) {
		task, err := d.CreateTaskWithOptions("db3-05 delete stub", "goal", TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM pending_chat_turns WHERE task_id=$1`, task.ID)
			_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
			_ = d.DeleteTask(task.ID)
		})
		if err := d.SetPaused(task.ID, true); err != nil {
			t.Fatal(err)
		}
		archive, err := d.QueueTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
			t.Fatal(err)
		}
		snapshot, err := d.SnapshotTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/db3-05-del.tar.zst", "sha", 1, 1); err != nil {
			t.Fatal(err)
		}
		// Simulate an orphaned pending_chat_turns row present before archive stub deletion.
		if _, err := d.Exec(`INSERT INTO pending_chat_turns(scope_key, task_id, main_seg, agent_msg) VALUES ($1,$2,0,'orphan')`,
			fmt.Sprintf("db3-05-del-turn-%d", task.ID), task.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := d.QueueTaskArchiveDelete(archive.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := d.DeleteTaskArchiveStub(archive.ID); err != nil {
			t.Fatal(err)
		}
		var pendingCount int
		if err := d.QueryRow(`SELECT count(*) FROM pending_chat_turns WHERE task_id=$1`, task.ID).Scan(&pendingCount); err != nil || pendingCount != 0 {
			t.Fatalf("pending_chat_turns after DeleteTaskArchiveStub = %d err=%v, want 0", pendingCount, err)
		}
	})

	t.Run("legacy_archive_missing_new_task_and_exploration_columns", func(t *testing.T) {
		task, err := d.CreateTaskWithOptions("db3-05 legacy", "goal", TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
			_ = d.DeleteTask(task.ID)
		})
		if err := d.SetPaused(task.ID, true); err != nil {
			t.Fatal(err)
		}
		archive, err := d.QueueTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
			t.Fatal(err)
		}
		snapshot, err := d.SnapshotTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/db3-05-legacy.tar.zst", "sha", 1, 1); err != nil {
			t.Fatal(err)
		}
		// Strip all newer columns from tasks and explorations to simulate an older archive.
		taskRows, err := decodeArchiveRows(snapshot.Tables["tasks"])
		if err != nil || len(taskRows) != 1 {
			t.Fatalf("decode tasks: len=%d err=%v", len(taskRows), err)
		}
		for _, col := range []string{"plan_quiet_mode", "target_gate", "llm_rotate", "max_workers", "role_llm_profiles", "engagement_charter", "paused_at", "end_reason"} {
			delete(taskRows[0], col)
		}
		snapshot.Tables["tasks"], _ = json.Marshal(taskRows)

		expRows, err := decodeArchiveRows(snapshot.Tables["explorations"])
		if err != nil || len(expRows) != 1 {
			t.Fatalf("decode explorations: len=%d err=%v", len(expRows), err)
		}
		delete(expRows[0], "round_no")
		snapshot.Tables["explorations"], _ = json.Marshal(expRows)

		if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
			t.Fatalf("RestoreTaskArchive legacy columns failed: %v", err)
		}
		got, err := d.GetTask(task.ID)
		if err != nil || got == nil {
			t.Fatalf("GetTask: got=%+v err=%v", got, err)
		}
		if !got.PlanQuietMode || got.TargetGate || got.LLMRotate || got.MaxWorkers != 0 || len(got.RoleLLMProfiles) != 0 || (got.EngagementCharter != nil && !got.EngagementCharter.IsEmpty()) {
			t.Fatalf("unexpected legacy defaults: %+v", got)
		}
		var roundNo int64
		var endReason string
		if err := d.QueryRow(`SELECT round_no FROM explorations WHERE id=$1`, task.ExplorationID).Scan(&roundNo); err != nil || roundNo != 0 {
			t.Fatalf("legacy round_no=%d err=%v, want 0", roundNo, err)
		}
		if err := d.QueryRow(`SELECT end_reason FROM tasks WHERE id=$1`, task.ID).Scan(&endReason); err != nil || endReason != "" {
			t.Fatalf("legacy end_reason=%q err=%v, want empty", endReason, err)
		}
	})
}
