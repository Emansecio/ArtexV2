package db

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestTaskReferenceDirsNormalizeAndPersist(t *testing.T) {
	norm := NormalizeReferenceDirs([]ReferenceDir{
		{Alias: "", HostPath: "/tmp/proj-a", RealPath: "/private/tmp/proj-a", ReadOnly: false},
		{Alias: "dup", HostPath: "/tmp/proj-a-link", RealPath: "/private/tmp/proj-a", ReadOnly: false},
		{Alias: "empty-real", HostPath: "/tmp/proj-b", RealPath: "", ReadOnly: false},
		{Alias: "", HostPath: "", RealPath: "", ReadOnly: false},
	})
	if len(norm) != 2 {
		t.Fatalf("NormalizeReferenceDirs len=%d, want 2: %+v", len(norm), norm)
	}
	if norm[0].Alias != "proj-a" || norm[0].RealPath != "/private/tmp/proj-a" || !norm[0].ReadOnly {
		t.Fatalf("unexpected first normalized dir: %+v", norm[0])
	}
	if norm[1].Alias != "empty-real" || norm[1].RealPath != "/tmp/proj-b" || !norm[1].ReadOnly {
		t.Fatalf("unexpected second normalized dir: %+v", norm[1])
	}

	var many []ReferenceDir
	for i := 0; i < MaxTaskReferenceDirs+5; i++ {
		many = append(many, ReferenceDir{
			Alias:    fmt.Sprintf("dir-%d", i),
			HostPath: fmt.Sprintf("/opt/src/dir-%d", i),
			RealPath: fmt.Sprintf("/opt/src/dir-%d", i),
			ReadOnly: false,
		})
	}
	capped := NormalizeReferenceDirs(many)
	if len(capped) != MaxTaskReferenceDirs {
		t.Fatalf("capped len=%d, want %d", len(capped), MaxTaskReferenceDirs)
	}

	dsn := scratchDSN(t, "refdirs")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("Audit local repo", "Check auth boundaries", TaskCreateOptions{
		ReferenceDirs: []ReferenceDir{
			{Alias: "api", HostPath: "/Users/dev/api", RealPath: "/Users/dev/api", ReadOnly: false},
			{Alias: "api-dup", HostPath: "/Users/dev/api-link", RealPath: "/Users/dev/api", ReadOnly: false},
			{Alias: "web", HostPath: "/Users/dev/web", RealPath: "/Users/dev/web", ReadOnly: false},
		},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	if len(task.ReferenceDirs) != 2 || !task.ReferenceDirs[0].ReadOnly || !task.ReferenceDirs[1].ReadOnly {
		t.Fatalf("created task ReferenceDirs = %+v, want 2 read-only entries", task.ReferenceDirs)
	}

	got, err := d.GetTask(task.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask: got=%+v err=%v", got, err)
	}
	if len(got.ReferenceDirs) != 2 || got.ReferenceDirs[0].Alias != "api" || got.ReferenceDirs[1].RealPath != "/Users/dev/web" {
		t.Fatalf("GetTask ReferenceDirs = %+v", got.ReferenceDirs)
	}

	list, err := d.ListTasks()
	if err != nil || len(list) != 1 {
		t.Fatalf("ListTasks: len=%d err=%v", len(list), err)
	}
	if len(list[0].ReferenceDirs) != 2 || !list[0].ReferenceDirs[0].ReadOnly {
		t.Fatalf("ListTasks ReferenceDirs = %+v", list[0].ReferenceDirs)
	}

	// Verify archive snapshot, stub scrub, and restore preserve reference_dirs.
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
	snap, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(snap.Tables["tasks"]), "/Users/dev/web") {
		t.Fatalf("snapshot tasks missing reference_dirs: %s", snap.Tables["tasks"])
	}
	if err := d.CompleteTaskArchive(archive.ID, snap, "/tmp/a.tar.zst", "sha", 10, 5); err != nil {
		t.Fatal(err)
	}
	var stubRefDirs string
	if err := d.QueryRow(`SELECT reference_dirs::text FROM tasks WHERE id=$1`, task.ID).Scan(&stubRefDirs); err != nil {
		t.Fatal(err)
	}
	if stubRefDirs != "[]" {
		t.Fatalf("archived stub reference_dirs = %s, want []", stubRefDirs)
	}

	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snap, 0); err != nil {
		t.Fatal(err)
	}
	restored, err := d.GetTask(task.ID)
	if err != nil || restored == nil {
		t.Fatalf("GetTask after restore: got=%+v err=%v", restored, err)
	}
	if len(restored.ReferenceDirs) != 2 || restored.ReferenceDirs[0].RealPath != "/Users/dev/api" || restored.ReferenceDirs[1].RealPath != "/Users/dev/web" {
		t.Fatalf("restored ReferenceDirs = %+v", restored.ReferenceDirs)
	}

	// Verify fillArchiveDefaults backfills reference_dirs for pre-0028 snapshots.
	legacyFilled, err := fillArchiveDefaults("tasks", json.RawMessage(`[{"id":1}]`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(legacyFilled), `"reference_dirs":[]`) {
		t.Fatalf("fillArchiveDefaults missing reference_dirs default: %s", legacyFilled)
	}
}
