// artex-archive-check tests the configured object store without touching tasks.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/Autumn-27/artex/archivestore"
)

type archiveChecker interface {
	URI(taskID, runID int64, sha256Hex string) string
	Upload(ctx context.Context, uri, srcPath, expectedSHA256 string) error
	Download(ctx context.Context, uri, dstPath, expectedSHA256 string, expectedSize int64) error
	Delete(ctx context.Context, uri string) error
}

func main() {
	flag.Parse()
	if err := check(); err != nil {
		log.Fatal(err)
	}
}

func check() error {
	s, err := archivestore.FromEnv()
	if err != nil {
		return err
	}
	if s == nil {
		return fmt.Errorf("S3 archive storage is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := runCheck(ctx, s); err != nil {
		return err
	}
	fmt.Println("S3 upload, full SHA-256 verification, download and delete passed")
	return nil
}

func runCheck(ctx context.Context, s archiveChecker) error {
	dir, err := os.MkdirTemp("", "artex-archive-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	data := []byte("ARTEX object storage connectivity check " + time.Now().UTC().Format(time.RFC3339Nano))
	h := sha256.Sum256(data)
	checksum := hex.EncodeToString(h[:])
	uri := s.URI(0, time.Now().UnixNano(), checksum)
	file := filepath.Join(dir, "check")
	if err := os.WriteFile(file, data, 0600); err != nil {
		return err
	}
	var uploaded, deleted bool
	defer func() {
		if !uploaded || deleted {
			return
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := s.Delete(cleanup, uri); err != nil {
			log.Printf("test object cleanup failed for %s: %v", uri, err)
		}
	}()
	if err := s.Upload(ctx, uri, file, checksum); err != nil {
		return err
	}
	uploaded = true
	if err := s.Download(ctx, uri, filepath.Join(dir, "download"), checksum, int64(len(data))); err != nil {
		return err
	}
	if err := s.Delete(ctx, uri); err != nil {
		return err
	}
	deleted = true
	return nil
}
