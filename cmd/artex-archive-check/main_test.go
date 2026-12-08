package main

import (
	"context"
	"errors"
	"testing"
)

type fakeArchiveStore struct {
	uploadErr   error
	downloadErr error
	deleteErr   error
	deleteCalls int
}

func (f *fakeArchiveStore) URI(_, _ int64, sha256Hex string) string {
	return "s3://bucket/" + sha256Hex
}
func (f *fakeArchiveStore) Upload(context.Context, string, string, string) error {
	return f.uploadErr
}
func (f *fakeArchiveStore) Download(context.Context, string, string, string, int64) error {
	return f.downloadErr
}
func (f *fakeArchiveStore) Delete(context.Context, string) error {
	f.deleteCalls++
	return f.deleteErr
}

func TestRunCheckCleanupBehavior(t *testing.T) {
	t.Run("success_deletes_once", func(t *testing.T) {
		st := &fakeArchiveStore{}
		if err := runCheck(context.Background(), st); err != nil {
			t.Fatalf("runCheck: %v", err)
		}
		if st.deleteCalls != 1 {
			t.Fatalf("deleteCalls = %d, want 1", st.deleteCalls)
		}
	})

	t.Run("upload_failure_skips_delete", func(t *testing.T) {
		st := &fakeArchiveStore{uploadErr: errors.New("upload boom")}
		if err := runCheck(context.Background(), st); err == nil {
			t.Fatal("expected upload error")
		}
		if st.deleteCalls != 0 {
			t.Fatalf("deleteCalls = %d, want 0 when upload failed", st.deleteCalls)
		}
	})

	t.Run("download_failure_cleans_up_uploaded_object", func(t *testing.T) {
		st := &fakeArchiveStore{downloadErr: errors.New("download boom")}
		if err := runCheck(context.Background(), st); err == nil {
			t.Fatal("expected download error")
		}
		if st.deleteCalls != 1 {
			t.Fatalf("deleteCalls = %d, want 1 cleanup delete", st.deleteCalls)
		}
	})
}
