package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
)

const (
	sealFDEnv      = "ARTEX_SEALED_FD"
	sealMaxPayload = 16 << 10
)

var errSealUnsupported = errors.New("replacing the process environment is not supported on this platform")

// SealProcessEnv re-executes without secrets in /proc/<pid>/environ (Linux), restoring via inherited pipe.
func SealProcessEnv() {
	if raw, ok := os.LookupEnv(sealFDEnv); ok {
		os.Unsetenv(sealFDEnv)
		if err := restoreSealedEnv(raw); err != nil {
			log.Fatalf("[env] sealed environment handoff failed: %v", err)
		}
		return
	}
	var kvs []string
	for _, k := range secretEnv {
		if v, ok := os.LookupEnv(k); ok {
			kvs = append(kvs, k+"="+v)
		}
	}
	if len(kvs) == 0 {
		return
	}
	payload := encodeSealedEnv(kvs)
	if len(payload) > sealMaxPayload {
		log.Printf("[env] server environment not sealed: the secrets are too large for the handoff; they remain readable from /proc/<pid>/environ")
		return
	}
	if err := reexecSealed(withoutSecretEnv(os.Environ()), payload); errors.Is(err, errSealUnsupported) {
		log.Printf("[env] server environment not sealed on this platform: secrets remain in the process environment")
	} else {
		log.Printf("[env] server environment not sealed (%v): secrets remain readable from /proc/<pid>/environ", err)
	}
}

func restoreSealedEnv(raw string) error {
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 0 {
		return fmt.Errorf("bad descriptor %q", raw)
	}
	f := os.NewFile(uintptr(fd), "artex-sealed-env")
	data, err := io.ReadAll(f)
	f.Close()
	if err != nil {
		return err
	}
	kvs, err := decodeSealedEnv(data)
	if err != nil {
		return err
	}
	for _, kv := range kvs {
		k, v, _ := strings.Cut(kv, "=")
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	return nil
}

func encodeSealedEnv(kvs []string) []byte {
	var b []byte
	for _, kv := range kvs {
		b = append(append(b, kv...), 0)
	}
	return b
}

func decodeSealedEnv(b []byte) ([]string, error) {
	var kvs []string
	for len(b) > 0 {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			return nil, errors.New("sealed environment is not terminated")
		}
		entry := string(b[:i])
		b = b[i+1:]
		name, _, ok := strings.Cut(entry, "=")
		if !ok || !isSecretName(name) {
			return nil, fmt.Errorf("unexpected entry in the sealed environment")
		}
		kvs = append(kvs, entry)
	}
	return kvs, nil
}

func isSecretName(name string) bool {
	for _, k := range secretEnv {
		if k == name {
			return true
		}
	}
	return false
}

func withoutSecretEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if name, _, _ := strings.Cut(kv, "="); !isSecretName(name) {
			out = append(out, kv)
		}
	}
	return out
}
