package transcript

import (
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestRecordAndLoadRoundTrip(t *testing.T) {
	s := NewStore(t.TempDir())
	w := s.NewWriter("sess", "")
	w.RecordMessage(llm.UserText("hi"), llm.Usage{})
	w.RecordMessage(llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("yo")}}, llm.Usage{InputTokens: 10, OutputTokens: 5})
	if err := w.Err(); err != nil {
		t.Fatalf("write err: %v", err)
	}
	recs, err := s.Load(s.MainPath("sess"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("want 2 records, got %d", len(recs))
	}
	msgs, total := Messages(recs)
	if len(msgs) != 2 || msgs[0].Text() != "hi" || msgs[1].Text() != "yo" {
		t.Fatalf("reconstructed messages wrong: %+v", msgs)
	}
	if total != (llm.Usage{InputTokens: 10, OutputTokens: 5}) {
		t.Fatalf("usage accumulation wrong: %+v", total)
	}
}

// A boundary record is persisted for observability but skipped when
// reconstructing the conversation (compaction rebuilds the working set itself).
func TestBoundaryRecordSkippedInReconstruction(t *testing.T) {
	s := NewStore(t.TempDir())
	w := s.NewWriter("sess", "")
	w.RecordMessage(llm.UserText("before"), llm.Usage{})
	w.RecordBoundary(llm.BoundaryMeta{Trigger: "auto", PreTokens: 1234, MessagesSummarized: 3})
	w.RecordMessage(llm.UserText("after"), llm.Usage{})

	recs, _ := s.Load(s.MainPath("sess"))
	if len(recs) != 3 {
		t.Fatalf("want 3 records on disk (incl. boundary), got %d", len(recs))
	}
	// The boundary record is present and typed.
	var sawBoundary bool
	for _, r := range recs {
		if r.Type == "boundary" {
			sawBoundary = true
			if r.Boundary == nil || r.Boundary.PreTokens != 1234 {
				t.Fatalf("boundary meta not persisted: %+v", r.Boundary)
			}
		}
	}
	if !sawBoundary {
		t.Fatal("boundary record not written")
	}
	// But reconstruction skips it.
	msgs, _ := Messages(recs)
	if len(msgs) != 2 || msgs[0].Text() != "before" || msgs[1].Text() != "after" {
		t.Fatalf("boundary should be skipped in Messages: %+v", msgs)
	}
}

func TestParentChainAndLastUUID(t *testing.T) {
	s := NewStore(t.TempDir())
	w := s.NewWriter("sess", "")
	w.RecordMessage(llm.UserText("a"), llm.Usage{})
	w.RecordMessage(llm.UserText("b"), llm.Usage{})
	recs, _ := s.Load(s.MainPath("sess"))
	if recs[0].ParentUUID != "" {
		t.Fatalf("first record should have no parent, got %q", recs[0].ParentUUID)
	}
	if recs[1].ParentUUID != recs[0].UUID {
		t.Fatalf("chain broken: rec1.parent=%q, rec0.uuid=%q", recs[1].ParentUUID, recs[0].UUID)
	}
	if LastUUID(recs) != recs[1].UUID {
		t.Fatalf("LastUUID mismatch")
	}
	if LastUUID(nil) != "" {
		t.Fatal("LastUUID(nil) should be empty")
	}
}

func TestResumeWriterContinuesChain(t *testing.T) {
	s := NewStore(t.TempDir())
	w := s.NewWriter("sess", "")
	w.RecordMessage(llm.UserText("first"), llm.Usage{})
	recs, _ := s.Load(s.MainPath("sess"))
	last := LastUUID(recs)

	rw := s.ResumeWriter("sess", last)
	rw.RecordMessage(llm.UserText("second"), llm.Usage{})

	recs2, _ := s.Load(s.MainPath("sess"))
	if len(recs2) != 2 {
		t.Fatalf("want 2 records after resume, got %d", len(recs2))
	}
	if recs2[1].ParentUUID != last {
		t.Fatalf("resumed record should chain to %q, got %q", last, recs2[1].ParentUUID)
	}
}

func TestSubagentSidechainPath(t *testing.T) {
	s := NewStore(t.TempDir())
	w := s.NewWriter("sess", "agent1")
	w.RecordMessage(llm.UserText("sub"), llm.Usage{})
	// Written to the sidechain path, not the main file.
	if recs, _ := s.Load(s.AgentPath("sess", "agent1")); len(recs) != 1 || !recs[0].IsSidechain {
		t.Fatalf("subagent record not on sidechain: %+v", recs)
	}
	if recs, _ := s.Load(s.MainPath("sess")); len(recs) != 0 {
		t.Fatalf("main file should be empty, got %d", len(recs))
	}
}

func TestLoadMissingFileIsFreshSession(t *testing.T) {
	s := NewStore(t.TempDir())
	recs, err := s.Load(s.MainPath("does-not-exist"))
	if err != nil || recs != nil {
		t.Fatalf("missing file should yield (nil, nil), got (%v, %v)", recs, err)
	}
}

func TestMessagesFiltersNilAndBoundary(t *testing.T) {
	recs := []Record{
		{Type: "message", Message: &llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock("x")}}, Usage: &llm.Usage{InputTokens: 3}},
		{Type: "boundary", Boundary: &llm.BoundaryMeta{}},
		{Type: "message", Message: nil}, // defensive: nil message skipped
	}
	msgs, total := Messages(recs)
	if len(msgs) != 1 || total.InputTokens != 3 {
		t.Fatalf("Messages should keep only the real message: msgs=%d usage=%+v", len(msgs), total)
	}
}

func TestSessionIDContextRoundTrip(t *testing.T) {
	ctx := WithSessionID(context.Background(), "abc123")
	if got := SessionIDFrom(ctx); got != "abc123" {
		t.Fatalf("SessionIDFrom=%q, want abc123", got)
	}
	if got := SessionIDFrom(context.Background()); got != "" {
		t.Fatalf("empty context should yield \"\", got %q", got)
	}
}

func TestNewIDsAreDistinctAndNonEmpty(t *testing.T) {
	a, b := NewSessionID(), NewSessionID()
	if a == "" || b == "" || a == b {
		t.Fatalf("session ids should be non-empty and distinct: %q %q", a, b)
	}
	if id := NewAgentID(); id == "" || len(id) != 32 { // 16 random bytes hex-encoded
		t.Fatalf("agent id malformed: %q", id)
	}
}

func TestLoadCorruptLineErrors(t *testing.T) {
	s := NewStore(t.TempDir())
	path := s.MainPath("sess")
	// Write a valid record, then a corrupt (non-JSON) line.
	w := s.NewWriter("sess", "")
	w.RecordMessage(llm.UserText("ok"), llm.Usage{})
	if err := appendRaw(path, "{not valid json\n"); err != nil {
		t.Fatalf("setup append: %v", err)
	}
	if _, err := s.Load(path); err == nil {
		t.Fatal("Load should error on a corrupt line")
	}
}

// appendRaw appends a raw line to a transcript file for corruption testing.
func appendRaw(path, line string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line)
	return err
}

type gzipTestCodec struct{}

func (gzipTestCodec) Ext() string { return ".gz" }

func (gzipTestCodec) NewReader(r io.Reader) (io.ReadCloser, error) {
	return gzip.NewReader(r)
}

func (gzipTestCodec) NewWriter(w io.Writer) (io.WriteCloser, error) {
	return gzip.NewWriter(w), nil
}

func TestTranscriptCodecCompactLoadResumeRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	s.SetCodec(gzipTestCodec{})
	defer func() { _ = s.Close() }()

	w := s.NewWriter("sess-rt", "")
	w.RecordMessage(llm.UserText(strings.Repeat("alpha ", 64)), llm.Usage{InputTokens: 7})
	w.RecordMessage(llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(strings.Repeat("beta ", 64))}}, llm.Usage{OutputTokens: 11})
	if err := w.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if err := w.Err(); err != nil {
		t.Fatalf("write err: %v", err)
	}

	rawPath := s.MainPath("sess-rt")
	saved, err := s.CompactPath(rawPath)
	if err != nil {
		t.Fatalf("CompactPath: %v", err)
	}
	if saved <= 0 {
		t.Fatalf("expected positive savedBytes, got %d", saved)
	}
	if _, err := os.Stat(rawPath); !os.IsNotExist(err) {
		t.Fatalf("expected raw %s to be removed after CompactPath, err=%v", rawPath, err)
	}
	if _, err := os.Stat(rawPath + ".gz"); err != nil {
		t.Fatalf("expected compressed file %s.gz: %v", rawPath, err)
	}

	recs, err := s.Load(rawPath)
	if err != nil {
		t.Fatalf("Load compressed: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("Load compressed records=%d, want 2", len(recs))
	}
	last := LastUUID(recs)

	rw := s.ResumeWriter("sess-rt", last)
	if err := rw.Err(); err != nil {
		t.Fatalf("ResumeWriter err: %v", err)
	}
	// ResumeWriter should have atomically decompressed back to .jsonl and removed .gz.
	if _, err := os.Stat(rawPath); err != nil {
		t.Fatalf("expected decompressed %s after ResumeWriter: %v", rawPath, err)
	}
	if _, err := os.Stat(rawPath + ".gz"); !os.IsNotExist(err) {
		t.Fatalf("expected compressed %s.gz removed after ResumeWriter, err=%v", rawPath, err)
	}

	rw.RecordMessage(llm.UserText("gamma"), llm.Usage{InputTokens: 3})
	if err := rw.Flush(); err != nil {
		t.Fatalf("resume flush: %v", err)
	}
	if err := rw.Err(); err != nil {
		t.Fatalf("resume err: %v", err)
	}

	recs2, err := s.Load(rawPath)
	if err != nil {
		t.Fatalf("Load after resume append: %v", err)
	}
	if len(recs2) != 3 {
		t.Fatalf("records after append=%d, want 3", len(recs2))
	}
	if recs2[2].ParentUUID != last {
		t.Fatalf("parent chain broken after resume: got %q want %q", recs2[2].ParentUUID, last)
	}
	msgs, total := Messages(recs2)
	if len(msgs) != 3 || msgs[2].Text() != "gamma" {
		t.Fatalf("messages mismatch: %+v", msgs)
	}
	if total != (llm.Usage{InputTokens: 10, OutputTokens: 11}) {
		t.Fatalf("usage mismatch: %+v", total)
	}
}

func TestCompactIdleSkipsActiveAndOpenWriters(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	s.SetCodec(gzipTestCodec{})
	defer func() { _ = s.Close() }()

	// Open writer (handle stays open in runWriter for 15s) -> must be skipped by CompactIdle.
	wOpen := s.NewWriter("open-sess", "")
	wOpen.RecordMessage(llm.UserText(strings.Repeat("open ", 40)), llm.Usage{})
	if err := wOpen.Flush(); err != nil {
		t.Fatalf("flush open: %v", err)
	}

	// Closed files on disk (written by separate store and closed).
	seed := NewStore(dir)
	for _, id := range []string{"idle-old", "active-sess", "too-young"} {
		w := seed.NewWriter(id, "")
		w.RecordMessage(llm.UserText(strings.Repeat("payload ", 50)), llm.Usage{})
	}
	if err := seed.Close(); err != nil {
		t.Fatalf("close seed: %v", err)
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	for _, p := range []string{s.MainPath("idle-old"), s.MainPath("active-sess")} {
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatalf("chtimes %s: %v", p, err)
		}
	}

	active := map[string]struct{}{
		s.MainPath("active-sess"): {},
	}
	files, saved, err := s.CompactIdle(active, time.Hour)
	if err != nil {
		t.Fatalf("CompactIdle: %v", err)
	}
	if files != 1 || saved <= 0 {
		t.Fatalf("CompactIdle=(%d,%d), want (1, >0)", files, saved)
	}
	if _, err := os.Stat(s.MainPath("idle-old") + ".gz"); err != nil {
		t.Fatalf("expected idle-old.jsonl.gz: %v", err)
	}
	if _, err := os.Stat(s.MainPath("idle-old")); !os.IsNotExist(err) {
		t.Fatalf("expected idle-old.jsonl removed")
	}
	for _, kept := range []string{s.MainPath("open-sess"), s.MainPath("active-sess"), s.MainPath("too-young")} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("expected %s untouched: %v", filepath.Base(kept), err)
		}
		if _, err := os.Stat(kept + ".gz"); !os.IsNotExist(err) {
			t.Fatalf("expected %s not compressed", filepath.Base(kept))
		}
	}
}

func TestTranscriptOwnerOnlyPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "transcripts")
	s := NewStore(dir)
	s.SetCodec(gzipTestCodec{})
	defer func() { _ = s.Close() }()

	wMain := s.NewWriter("sess-perm", "")
	wMain.RecordMessage(llm.UserText(strings.Repeat("payload ", 32)), llm.Usage{})
	if err := wMain.Flush(); err != nil {
		t.Fatalf("flush main: %v", err)
	}
	wSub := s.NewWriter("sess-perm", "agent1")
	wSub.RecordMessage(llm.UserText("subagent secret"), llm.Usage{})
	if err := wSub.Flush(); err != nil {
		t.Fatalf("flush sub: %v", err)
	}

	assertOwnerOnly := func(path string) {
		t.Helper()
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if perm := fi.Mode().Perm(); perm&0o077 != 0 {
			t.Fatalf("%s has non-owner-only mode %04o", path, perm)
		}
	}

	mainPath := s.MainPath("sess-perm")
	subPath := s.AgentPath("sess-perm", "agent1")
	assertOwnerOnly(dir)
	assertOwnerOnly(filepath.Dir(subPath))
	assertOwnerOnly(filepath.Join(dir, "sess-perm"))
	assertOwnerOnly(mainPath)
	assertOwnerOnly(subPath)

	if _, err := s.CompactPath(mainPath); err != nil {
		t.Fatalf("CompactPath: %v", err)
	}
	assertOwnerOnly(mainPath + ".gz")

	rw := s.ResumeWriter("sess-perm", "")
	if err := rw.Err(); err != nil {
		t.Fatalf("ResumeWriter: %v", err)
	}
	assertOwnerOnly(mainPath)
}
