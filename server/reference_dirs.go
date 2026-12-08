package server

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

type referenceDirAdmissionPolicy struct {
	deniedDirs        []string
	exactDeniedDirs   []string
	allowedRoots      []string
	homeDir           string
	darwinUserTempDir string
}

func (s *Server) isDirectLoopbackRequest(r *http.Request) bool {
	if s == nil || r == nil {
		return false
	}
	return s.localAuthDenyReason(r) == ""
}

func (s *Server) referenceDirAdmissionPolicy() referenceDirAdmissionPolicy {
	keyDir := ""
	if s != nil {
		keyDir = s.keyDir
	}
	return referenceDirPolicy(s.effectiveDataDir(), keyDir, config.Path())
}

func referenceDirPolicy(dataDir, keyDir, configPath string) referenceDirAdmissionPolicy {
	var pol referenceDirAdmissionPolicy
	deniedSeen := make(map[string]struct{})
	exactSeen := make(map[string]struct{})

	addDenied := func(p string) {
		for _, v := range pathForms(p) {
			if _, ok := deniedSeen[v]; !ok {
				deniedSeen[v] = struct{}{}
				pol.deniedDirs = append(pol.deniedDirs, v)
			}
		}
	}
	addExact := func(p string) {
		for _, v := range pathForms(p) {
			if _, ok := exactSeen[v]; !ok {
				exactSeen[v] = struct{}{}
				pol.exactDeniedDirs = append(pol.exactDeniedDirs, v)
			}
		}
	}

	systemRoots := []string{
		"/", "/etc", "/proc", "/sys", "/dev", "/boot", "/root",
		"/var", "/usr", "/System", "/Library", "/private/etc", "/private/var",
	}
	for _, r := range systemRoots {
		addDenied(r)
	}

	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		pol.homeDir = canonicalPathOrPrefix(home)
		addExact(home)
		for _, sub := range []string{
			".ssh", ".aws", ".gnupg", ".kube", ".docker",
			filepath.Join(".config", "gcloud"), ".azure",
			filepath.Join("Library", "Keychains"),
		} {
			addDenied(filepath.Join(home, sub))
		}
	}

	if strings.TrimSpace(dataDir) != "" {
		addDenied(dataDir)
	}
	if tmp := strings.TrimSpace(os.TempDir()); tmp != "" {
		addDenied(filepath.Join(tmp, "norma"))
		realTmp := canonicalPathOrPrefix(tmp)
		if isWithinRoot("/private/var/folders", realTmp) || isWithinRoot("/var/folders", realTmp) {
			pol.darwinUserTempDir = realTmp
			addExact(realTmp)
		}
	}
	addDenied("/tmp/norma")

	if envKeyDir := strings.TrimSpace(os.Getenv("ARTEX_JWT_KEY_DIR")); envKeyDir != "" {
		addDenied(envKeyDir)
	}
	_ = keyDir
	_ = configPath

	if rawRoots := strings.TrimSpace(os.Getenv("ARTEX_REFERENCE_DIR_ROOTS")); rawRoots != "" {
		rootSeen := make(map[string]struct{})
		for _, entry := range filepath.SplitList(rawRoots) {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			expanded, err := expandHomePrefix(entry, pol.homeDir)
			if err != nil || !filepath.IsAbs(expanded) {
				continue
			}
			canon := canonicalPathOrPrefix(expanded)
			if canon == "" {
				continue
			}
			if _, ok := rootSeen[canon]; !ok {
				rootSeen[canon] = struct{}{}
				pol.allowedRoots = append(pol.allowedRoots, canon)
			}
		}
	}

	return pol
}

func (p referenceDirAdmissionPolicy) check(realPath string, requireRoots bool) error {
	realPath = filepath.Clean(realPath)
	if realPath == "" || !filepath.IsAbs(realPath) {
		return errors.New("reference directory must be an absolute path")
	}
	if realPath == "/" {
		return errors.New("reference directory path \"/\" is not allowed")
	}
	for _, ex := range p.exactDeniedDirs {
		if realPath == ex {
			return fmt.Errorf("reference directory %q is restricted", realPath)
		}
	}
	for _, d := range p.deniedDirs {
		if d == "/" {
			continue
		}
		if (d == "/var" || d == "/private/var") && p.darwinUserTempDir != "" &&
			isWithinRoot(p.darwinUserTempDir, realPath) && realPath != p.darwinUserTempDir {
			continue
		}
		if isWithinRoot(d, realPath) || isWithinRoot(realPath, d) {
			return fmt.Errorf("reference directory %q overlaps restricted path %q", realPath, d)
		}
	}
	if requireRoots && len(p.allowedRoots) == 0 {
		return errors.New("ARTEX_REFERENCE_DIR_ROOTS must be configured when running as root or from a non-loopback request")
	}
	if len(p.allowedRoots) > 0 {
		allowed := false
		for _, root := range p.allowedRoots {
			if isWithinRoot(root, realPath) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("reference directory %q is outside ARTEX_REFERENCE_DIR_ROOTS", realPath)
		}
	}
	return nil
}

func (s *Server) validateReferenceDirs(rawPaths []string, isLocalReq bool) ([]db.ReferenceDir, error) {
	if len(rawPaths) == 0 {
		return nil, nil
	}
	if len(rawPaths) > db.MaxTaskReferenceDirs {
		return nil, fmt.Errorf("at most %d reference directories may be attached", db.MaxTaskReferenceDirs)
	}
	pol := s.referenceDirAdmissionPolicy()
	requireRoots := os.Geteuid() == 0 || !isLocalReq

	seenReal := make(map[string]struct{}, len(rawPaths))
	usedAliases := make(map[string]int, len(rawPaths))
	out := make([]db.ReferenceDir, 0, len(rawPaths))

	for _, raw := range rawPaths {
		if strings.ContainsRune(raw, 0) {
			return nil, errors.New("reference directory contains invalid NUL byte")
		}
		p := strings.TrimSpace(raw)
		if p == "" {
			return nil, errors.New("reference directory path cannot be empty")
		}
		expanded, err := expandHomePrefix(p, pol.homeDir)
		if err != nil {
			return nil, err
		}
		if !filepath.IsAbs(expanded) {
			return nil, fmt.Errorf("reference directory %q must be an absolute path", raw)
		}
		abs := filepath.Clean(expanded)
		realPath, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, fmt.Errorf("reference directory %q cannot be resolved: %w", raw, err)
		}
		realPath = filepath.Clean(realPath)
		fi, err := os.Stat(realPath)
		if err != nil {
			return nil, fmt.Errorf("reference directory %q cannot be accessed: %w", raw, err)
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("reference directory %q is not a directory", raw)
		}
		if err := pol.check(realPath, requireRoots); err != nil {
			return nil, err
		}
		if _, dup := seenReal[realPath]; dup {
			continue
		}
		seenReal[realPath] = struct{}{}
		alias := uniqueReferenceAlias(realPath, usedAliases)
		out = append(out, db.ReferenceDir{
			Alias:    alias,
			HostPath: abs,
			RealPath: realPath,
			ReadOnly: true,
		})
	}
	return db.NormalizeReferenceDirs(out), nil
}

func sensitiveArtexSecretFiles(keyDir, configPath string) []string {
	kd := strings.TrimSpace(keyDir)
	if kd == "" {
		kd = config.KeyDir()
	}
	cp := strings.TrimSpace(configPath)
	if cp == "" {
		cp = config.Path()
	}
	var candidates []string
	if kd != "" {
		candidates = append(candidates,
			filepath.Join(kd, jwtKeyFilename),
			filepath.Join(kd, "secret.key"),
		)
	}
	if cp != "" {
		candidates = append(candidates, cp)
	}
	seen := make(map[string]struct{}, len(candidates)*2)
	out := make([]string, 0, len(candidates)*2)
	for _, c := range candidates {
		for _, v := range pathForms(c) {
			if _, ok := seen[v]; !ok {
				seen[v] = struct{}{}
				out = append(out, v)
			}
		}
	}
	return out
}

func expandHomePrefix(p, cachedHome string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, "~\\") {
		return p, nil
	}
	home := strings.TrimSpace(cachedHome)
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(h) == "" {
			return "", errors.New("cannot resolve home directory for '~' path")
		}
		home = h
	}
	if p == "~" {
		return home, nil
	}
	return filepath.Join(home, p[2:]), nil
}

func pathForms(p string) []string {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	p = filepath.Clean(p)
	canon := canonicalPathOrPrefix(p)
	if canon != "" && canon != p {
		return []string{p, canon}
	}
	return []string{p}
}

func canonicalPathOrPrefix(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	p = filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(resolved)
	}
	cur := p
	var suffix []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		suffix = append(suffix, filepath.Base(cur))
		if resolved, err := filepath.EvalSymlinks(parent); err == nil {
			parts := make([]string, 0, 1+len(suffix))
			parts = append(parts, resolved)
			for i := len(suffix) - 1; i >= 0; i-- {
				parts = append(parts, suffix[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
		cur = parent
	}
	return p
}

func sanitizeReferenceAlias(base string) string {
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" || s == "." || s == ".." {
		return "ref"
	}
	return s
}

func uniqueReferenceAlias(realPath string, used map[string]int) string {
	base := sanitizeReferenceAlias(filepath.Base(realPath))
	key := strings.ToLower(base)
	if used[key] == 0 {
		used[key] = 1
		return base
	}
	for n := used[key] + 1; ; n++ {
		cand := fmt.Sprintf("%s-%d", base, n)
		ck := strings.ToLower(cand)
		if used[ck] == 0 {
			used[key] = n
			used[ck] = 1
			return cand
		}
	}
}

// referenceDirDataDir returns the effective data dir for server policy checks.
func (s *Server) effectiveDataDir() string {
	if s == nil {
		return ""
	}
	if s.dataDir != "" {
		return s.dataDir
	}
	if s.m != nil {
		return s.m.dir
	}
	return ""
}
