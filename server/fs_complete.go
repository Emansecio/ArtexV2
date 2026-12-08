package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type fsCompleteItem struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	IsDir bool   `json:"is_dir"`
}

type fsCompleteResp struct {
	Enabled bool             `json:"enabled"`
	Items   []fsCompleteItem `json:"items"`
}

func (s *Server) fsComplete(w http.ResponseWriter, r *http.Request) {
	rootsConfigured := strings.TrimSpace(os.Getenv("ARTEX_REFERENCE_DIR_ROOTS")) != ""
	isLocal := s.isDirectLoopbackRequest(r)
	requireRoots := os.Geteuid() == 0 || !isLocal
	if requireRoots && !rootsConfigured {
		writeErr(w, 403, "Directory autocomplete requires a direct loopback request or ARTEX_REFERENCE_DIR_ROOTS")
		return
	}

	rawQ := r.URL.Query().Get("q")
	if strings.ContainsRune(rawQ, 0) {
		writeErr(w, 400, "invalid query")
		return
	}
	limit := 30
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 {
			limit = min(n, 100)
		}
	}

	pol := s.referenceDirAdmissionPolicy()
	items := make([]fsCompleteItem, 0, min(limit, 16))
	q := strings.TrimLeft(rawQ, " \t")

	if strings.TrimSpace(q) == "" {
		if len(pol.allowedRoots) > 0 {
			for _, root := range pol.allowedRoots {
				realRoot, err := filepath.EvalSymlinks(root)
				if err != nil {
					continue
				}
				fi, err := os.Stat(realRoot)
				if err != nil || !fi.IsDir() {
					continue
				}
				if pol.check(realRoot, requireRoots) != nil {
					continue
				}
				items = append(items, fsCompleteItem{
					Name:  filepath.Base(realRoot),
					Path:  realRoot,
					IsDir: true,
				})
				if len(items) >= limit {
					break
				}
			}
			writeJSON(w, 200, fsCompleteResp{Enabled: true, Items: items})
			return
		}
		if pol.homeDir != "" {
			items = listAdmittedSubdirs(pol.homeDir, "", pol, requireRoots, limit)
		}
		writeJSON(w, 200, fsCompleteResp{Enabled: true, Items: items})
		return
	}

	if q == "~" || q == "~/" {
		if pol.homeDir != "" {
			items = listAdmittedSubdirs(pol.homeDir, "", pol, requireRoots, limit)
		}
		writeJSON(w, 200, fsCompleteResp{Enabled: true, Items: items})
		return
	}

	trailingSlash := strings.HasSuffix(q, "/") || strings.HasSuffix(q, string(filepath.Separator))
	expanded, err := expandHomePrefix(q, pol.homeDir)
	if err != nil || !filepath.IsAbs(expanded) {
		writeJSON(w, 200, fsCompleteResp{Enabled: true, Items: items})
		return
	}

	cleaned := filepath.Clean(expanded)
	var searchDir, prefix string
	if trailingSlash {
		searchDir = cleaned
	} else {
		searchDir = filepath.Dir(cleaned)
		prefix = filepath.Base(cleaned)
	}

	realSearchDir, err := filepath.EvalSymlinks(searchDir)
	if err != nil {
		writeJSON(w, 200, fsCompleteResp{Enabled: true, Items: items})
		return
	}
	fi, err := os.Stat(realSearchDir)
	if err != nil || !fi.IsDir() {
		writeJSON(w, 200, fsCompleteResp{Enabled: true, Items: items})
		return
	}

	items = listAdmittedSubdirs(realSearchDir, prefix, pol, requireRoots, limit)
	writeJSON(w, 200, fsCompleteResp{Enabled: true, Items: items})
}

func listAdmittedSubdirs(searchDir, prefix string, pol referenceDirAdmissionPolicy, requireRoots bool, limit int) []fsCompleteItem {
	entries, err := os.ReadDir(searchDir)
	if err != nil {
		return []fsCompleteItem{}
	}
	items := make([]fsCompleteItem, 0, min(limit, len(entries)))
	lowerPrefix := strings.ToLower(prefix)
	for _, de := range entries {
		name := de.Name()
		if lowerPrefix == "" {
			if strings.HasPrefix(name, ".") {
				continue
			}
		} else if !strings.HasPrefix(strings.ToLower(name), lowerPrefix) {
			continue
		}
		if !de.IsDir() && de.Type()&os.ModeSymlink == 0 {
			continue
		}
		candPath := filepath.Join(searchDir, name)
		candReal, err := filepath.EvalSymlinks(candPath)
		if err != nil {
			continue
		}
		candReal = filepath.Clean(candReal)
		fi, err := os.Stat(candReal)
		if err != nil || !fi.IsDir() {
			continue
		}
		if pol.check(candReal, requireRoots) != nil {
			continue
		}
		items = append(items, fsCompleteItem{
			Name:  name,
			Path:  candReal,
			IsDir: true,
		})
		if len(items) >= limit {
			break
		}
	}
	return items
}
