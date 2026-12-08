package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/compaction"
	actool "github.com/Autumn-27/norma/tool"
)

type readDedupKey struct {
	path   string
	offset int
	limit  int
}

type readDedupEntry struct {
	modNano int64
	size    int64
}

type readDedup struct {
	mu   sync.Mutex
	seen map[readDedupKey]readDedupEntry
}

func newReadDedup() *readDedup {
	return &readDedup{seen: map[readDedupKey]readDedupEntry{}}
}

func (d *readDedup) Reset() {
	if d == nil {
		return
	}
	d.mu.Lock()
	clear(d.seen)
	d.mu.Unlock()
}

func (d *readDedup) invalidatePath(path string) {
	if d == nil || path == "" {
		return
	}
	d.mu.Lock()
	for k := range d.seen {
		if k.path == path {
			delete(d.seen, k)
		}
	}
	d.mu.Unlock()
}

func (d *readDedup) matches(k readDedupKey, modNano, size int64) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	ent, ok := d.seen[k]
	d.mu.Unlock()
	return ok && ent.modNano == modNano && ent.size == size
}

func (d *readDedup) record(k readDedupKey, modNano, size int64) {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.seen == nil {
		d.seen = map[readDedupKey]readDedupEntry{}
	}
	d.seen[k] = readDedupEntry{modNano: modNano, size: size}
	d.mu.Unlock()
}

func attachReadCompactionReset(cfg *compaction.Config, d *readDedup) {
	if cfg == nil || d == nil {
		return
	}
	prev := cfg.OnCompact
	cfg.OnCompact = func(kind string) {
		d.Reset()
		if prev != nil {
			prev(kind)
		}
	}
}

func readDedupEnabled() bool { return !isFalsy(os.Getenv("ARTEX_READ_DEDUP")) }

func wrapReadDedup(tools []actool.CoreTool, dedup *readDedup, workDir string) []actool.CoreTool {
	if dedup == nil || !readDedupEnabled() {
		return tools
	}
	out := slices.Clone(tools)
	for i, t := range out {
		switch t.Name() {
		case "Read":
			out[i] = &readGuardTool{CoreTool: t, dedup: dedup, workDir: workDir}
		case "Write", "Edit", "MultiEdit":
			out[i] = &writeInvalidateTool{CoreTool: t, dedup: dedup, workDir: workDir}
		}
	}
	return out
}

func resolveDedupPath(ctx context.Context, tc *actool.ToolContext, workDir, rawPath string) string {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" || strings.ContainsRune(rawPath, 0) {
		return ""
	}
	if strings.HasPrefix(rawPath, "@ref/") {
		mounts, _ := referenceMountsFromContext(ctx)
		if rest, ok := strings.CutPrefix(rawPath, "@ref/"); ok {
			alias, sub, hasSub := strings.Cut(rest, "/")
			for _, m := range mounts {
				a := strings.TrimSpace(m.Alias)
				if a == "" {
					a = filepath.Base(m.RealPath)
				}
				if a == alias && m.RealPath != "" {
					if hasSub {
						return filepath.Clean(filepath.Join(m.RealPath, filepath.FromSlash(sub)))
					}
					return filepath.Clean(m.RealPath)
				}
			}
		}
		return ""
	}
	if filepath.IsAbs(rawPath) {
		return filepath.Clean(rawPath)
	}
	base := workDir
	if tc != nil && strings.TrimSpace(tc.WorkingDir) != "" {
		base = tc.WorkingDir
	}
	if strings.TrimSpace(base) == "" {
		return ""
	}
	return filepath.Clean(filepath.Join(base, rawPath))
}

type readGuardTool struct {
	actool.CoreTool
	dedup   *readDedup
	workDir string
}

func (r *readGuardTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		FilePath string `json:"file_path"`
		Offset   int    `json:"offset"`
		Limit    int    `json:"limit"`
	}
	if json.Unmarshal(input, &in) == nil && in.FilePath != "" {
		resolved := resolveDedupPath(ctx, tc, r.workDir, in.FilePath)
		if resolved != "" {
			if info, err := os.Stat(resolved); err == nil && info.Mode().IsRegular() {
				key := readDedupKey{path: resolved, offset: in.Offset, limit: in.Limit}
				if r.dedup.matches(key, info.ModTime().UnixNano(), info.Size()) {
					return actool.Text("[Already read in active context above (unchanged); no need to re-read]"), nil
				}
				res, callErr := r.CoreTool.Call(ctx, input, tc)
				if callErr == nil && !res.IsError {
					if fresh, ferr := os.Stat(resolved); ferr == nil && fresh.Mode().IsRegular() {
						r.dedup.record(key, fresh.ModTime().UnixNano(), fresh.Size())
					}
				}
				return res, callErr
			}
		}
	}
	return r.CoreTool.Call(ctx, input, tc)
}

type writeInvalidateTool struct {
	actool.CoreTool
	dedup   *readDedup
	workDir string
}

func (w *writeInvalidateTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	res, err := w.CoreTool.Call(ctx, input, tc)
	var in struct {
		FilePath string `json:"file_path"`
		Path     string `json:"path"`
	}
	if json.Unmarshal(input, &in) == nil {
		p := in.FilePath
		if p == "" {
			p = in.Path
		}
		if resolved := resolveDedupPath(ctx, tc, w.workDir, p); resolved != "" {
			w.dedup.invalidatePath(resolved)
		}
	}
	return res, err
}
