//go:build unix

package server

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/agent"
)

const (
	envExecBash    = "ARTEX_EXEC_BASH"
	envExecUID     = "ARTEX_EXEC_UID"
	envExecGID     = "ARTEX_EXEC_GID"
	envExecHome    = "ARTEX_EXEC_HOME"
	envExecDataDir = "ARTEX_EXEC_DATA_DIR"
	execHomeDir    = "exec-home"
	execScriptDir  = "exec-scripts"
	runDirMode     = 0o775 | os.ModeSetgid
	spillDirMode   = 0o750
)

func execPrivilegeSupported() bool { return true }
func serverIsRoot() bool           { return os.Geteuid() == 0 }

func applyExecCredential(c *exec.Cmd, p ExecPrivilege) {
	if !p.Enabled {
		return
	}
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.Credential = &syscall.Credential{Uid: p.UID, Gid: p.GID, Groups: []uint32{p.GID}}
	if home := execHomeEnvForDir(c.Dir, int(p.UID), int(p.GID)); home != nil {
		if c.Env == nil {
			c.Env = os.Environ()
		}
		c.Env = append(c.Env, home...)
	}
}
func execHomeEnv() []string {
	if home := os.Getenv(envExecHome); home != "" {
		return []string{"HOME=" + home, "XDG_CACHE_HOME=" + filepath.Join(home, ".cache")}
	}
	return nil
}
func execHomeEnvForDir(workDir string, uid, gid int) []string {
	if strings.TrimSpace(workDir) != "" {
		if home, err := prepareScopedExecHome(workDir, uid, gid); err == nil {
			return []string{"HOME=" + home, "XDG_CACHE_HOME=" + filepath.Join(home, ".cache")}
		}
	}
	return execHomeEnv()
}
func prepareScopedExecHome(workDir string, uid, gid int) (string, error) {
	abs, err := filepath.Abs(strings.TrimSpace(workDir))
	if err != nil {
		return "", err
	}
	if abs == string(filepath.Separator) {
		return "", fmt.Errorf("refusing root directory %q as scoped home parent", abs)
	}
	wdInfo, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if !wdInfo.IsDir() {
		return "", fmt.Errorf("%s is not a directory", abs)
	}
	home := filepath.Join(abs, ".home")
	if err := mkdirEnsure(home, 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(home, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if os.Geteuid() == 0 {
		if err := f.Chown(uid, gid); err != nil {
			return "", err
		}
	}
	if err := f.Chmod(0o700); err != nil {
		return "", err
	}
	return home, nil
}
func shouldScopeWorkDirHome(wd string, requireDataDirScope bool) bool {
	cleanWD := filepath.Clean(strings.TrimSpace(wd))
	if cleanWD == "" || cleanWD == string(filepath.Separator) {
		return false
	}
	if !requireDataDirScope {
		return true
	}
	dataDir := strings.TrimSpace(os.Getenv(envExecDataDir))
	if dataDir == "" {
		return false
	}
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return false
	}
	if realWD, err := filepath.EvalSymlinks(cleanWD); err == nil {
		cleanWD = realWD
	}
	if realData, err := filepath.EvalSymlinks(absData); err == nil {
		absData = realData
	}
	for _, sub := range []string{"tasks", "sessions"} {
		base := filepath.Join(absData, sub)
		if rel, err := filepath.Rel(base, cleanWD); err == nil && rel != "." && filepath.IsLocal(rel) {
			return true
		}
	}
	return false
}
func mkdirEnsure(dir string, mode os.FileMode) error {
	if err := os.Mkdir(dir, mode); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}

func prepareOwnedDir(dataDir, sub string, uid, gid int, mode os.FileMode, mkdirAll bool) (string, error) {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(abs, sub)
	if mkdirAll {
		err = os.MkdirAll(dir, mode)
	} else {
		err = mkdirEnsure(dir, mode)
	}
	if err != nil {
		return "", err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s is not a directory", dir)
	}
	if err := os.Lchown(dir, uid, gid); err != nil {
		return "", err
	}
	return dir, os.Chmod(dir, mode)
}
func prepareExecHome(p ExecPrivilege, dataDir string) error {
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	if err := os.Setenv(envExecDataDir, absData); err != nil {
		return err
	}
	home, err := prepareOwnedDir(absData, execHomeDir, int(p.UID), int(p.GID), 0o700, true)
	if err != nil {
		return err
	}
	return os.Setenv(envExecHome, home)
}
func prepareExecScriptDir(p ExecPrivilege, dataDir string) (string, error) {
	return prepareOwnedDir(dataDir, execScriptDir, 0, int(p.GID), 0o750, false)
}

// prepareNormaTaskDir creates <temp>/norma (root:root 0755) and refuses symlink/executor-writable/replaceable dirs.
func prepareNormaTaskDir(dir string, p ExecPrivilege) error {
	if !p.Enabled {
		return nil
	}
	if err := mkdirEnsure(dir, 0o755); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	parent, err := os.Stat(filepath.Dir(dir))
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	pst, pok := parent.Sys().(*syscall.Stat_t)
	if !ok || !pok {
		return fmt.Errorf("%s: no owner in its file information", dir)
	}
	warning, err := checkNormaTaskDir(dir, normaTaskDirFacts{
		mode: fi.Mode(), uid: st.Uid, gid: st.Gid,
		parentMode: parent.Mode(), parentUID: pst.Uid, parentGID: pst.Gid,
	}, p.UID, p.GID)
	if err != nil {
		return err
	}
	if warning != "" {
		log.Printf("[exec] %s (uid %d, mode %v) %s", dir, st.Uid, fi.Mode().Perm(), warning)
	}
	return nil
}

type normaTaskDirFacts struct {
	mode, parentMode               fs.FileMode
	uid, gid, parentUID, parentGID uint32
}

// checkNormaTaskDir rejects symlinks, non-dirs, executor-writable dirs, and executor-replaceable parents.
func checkNormaTaskDir(dir string, f normaTaskDirFacts, execUID, execGID uint32) (string, error) {
	refuse := func(why string) error {
		return fmt.Errorf("%s (owner %d:%d, mode %v) cannot hold background-task output while agent processes run as uid %d gid %d: %s; remove the directory or set TMPDIR to a directory the executor cannot write",
			dir, f.uid, f.gid, f.mode, execUID, execGID, why)
	}
	if f.mode&fs.ModeSymlink != 0 {
		return "", refuse("it is a symbolic link")
	}
	if !f.mode.IsDir() {
		return "", refuse("it is not a directory")
	}
	if why := normaTaskDirExecWrite(f.mode.Perm(), f.uid, f.gid, execUID, execGID); why != "" {
		return "", refuse(why)
	}
	parent := fmt.Sprintf("its parent directory (owner %d:%d, mode %v)", f.parentUID, f.parentGID, f.parentMode)
	if f.parentUID == execUID {
		return "", refuse(parent + " is owned by the executor, which can rename the directory and put another in its place")
	}
	if f.parentMode&fs.ModeSticky == 0 && normaTaskDirExecWrite(f.parentMode.Perm(), f.parentUID, f.parentGID, execUID, execGID) != "" {
		return "", refuse(parent + " is writable by the executor and not sticky: the executor can rename the directory and put another in its place")
	}
	if f.uid != 0 || f.mode.Perm()&0o022 != 0 {
		return "is not a root-owned directory only root can write in: background-task output written there is not protected from its owner", nil
	}
	return "", nil
}
func normaTaskDirExecWrite(perm fs.FileMode, uid, gid, execUID, execGID uint32) string {
	switch {
	case uid == execUID:
		return fmt.Sprintf("it is owned by the executor uid %d", execUID)
	case gid == execGID && perm&0o020 != 0:
		return fmt.Sprintf("its group is the executor gid %d and it is group-writable", execGID)
	case perm&0o002 != 0:
		return "it is writable by others"
	}
	return ""
}
func prepareExecScript(p ExecPrivilege, path string) error {
	if !p.Enabled {
		return nil
	}
	if err := os.Chown(path, -1, int(p.GID)); err != nil {
		return err
	}
	return os.Chmod(path, 0o640)
}
func restrictFileRootOnly(path string, onlyIfShared bool) (bool, error) {
	fi, err := os.Stat(path)
	if err != nil || (onlyIfShared && fi.Mode().Perm()&0o077 == 0) {
		return false, nil
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return false, fmt.Errorf("restrict %s to root: %w", path, err)
	}
	return true, nil
}

// PrepareExecPrivilege configures run/spill/script/home/norma-temp dirs, restricts keys/config to 0600, and sets umask 002.
func PrepareExecPrivilege(p *ExecPrivilege, dataDir, keyDir, configPath string) error {
	if !p.Enabled {
		return nil
	}
	gid := int(p.GID)
	if err := shareRunDirs(dataDir, gid); err != nil {
		return fmt.Errorf("share the run directories with the executor group: %w", err)
	}
	agent.SetRunDirMaker(func(base, leaf string) error { return makeRunDir(base, leaf, gid) })
	agent.SetSpillDirMaker(
		func(base, dir string) error { return makeSpillDir(base, dir, gid) },
		func(dir string) error { return shareSpillFiles(dir, gid) },
	)
	if err := prepareExecHome(*p, dataDir); err != nil {
		return fmt.Errorf("prepare the executor home: %w", err)
	}
	scriptDir, err := prepareExecScriptDir(*p, dataDir)
	if err != nil {
		return fmt.Errorf("prepare the executor script directory: %w", err)
	}
	p.ScriptDir = scriptDir
	if err := prepareNormaTaskDir(filepath.Join(os.TempDir(), "norma"), *p); err != nil {
		return fmt.Errorf("prepare the background-task output directory: %w", err)
	}
	if keyDir != "" {
		for _, name := range []string{"jwt.key", "secret.key"} {
			if _, err := restrictFileRootOnly(filepath.Join(keyDir, name), false); err != nil {
				return err
			}
		}
	}
	if configPath != "" {
		if changed, err := restrictFileRootOnly(configPath, true); err != nil {
			return err
		} else if changed {
			log.Printf("[exec] %s set to 0600: it can hold the database DSN", configPath)
		}
	}
	syscall.Umask(0o002)
	log.Printf("[exec] agent processes run as uid %d gid %d; the run directories under %s are shared with that group", p.UID, p.GID, filepath.Join(dataDir, "tasks"))
	return nil
}

// setDirOwner sets dir to root:gid with mode via O_DIRECTORY|O_NOFOLLOW fd to reject symlinks.
func setDirOwner(dir string, gid int, mode os.FileMode) error {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Chown(0, gid); err != nil {
		return err
	}
	return f.Chmod(mode)
}
func makeRunDir(base, leaf string, gid int) error  { return makeLeafDir(base, leaf, gid, runDirMode) }
func makeSpillDir(base, dir string, gid int) error { return makeLeafDir(base, dir, gid, spillDirMode) }

// shareSpillFiles makes regular spill files in dir root:gid 0640 without following symlinks.
func shareSpillFiles(dir string, gid int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		f, err := os.OpenFile(filepath.Join(dir, e.Name()), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		if err = f.Chown(0, gid); err == nil {
			err = f.Chmod(0o640)
		}
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
func shareRestoredSpillDir(p ExecPrivilege, dir string) error {
	if !p.Enabled {
		return nil
	}
	if err := setDirOwner(dir, int(p.GID), spillDirMode); err != nil {
		return err
	}
	return shareSpillFiles(dir, int(p.GID))
}
func makeLeafDir(base, leaf string, gid int, leafMode os.FileMode) error {
	rel, err := filepath.Rel(base, leaf)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return fmt.Errorf("%s is not below %s", leaf, base)
	}
	parts, dir := strings.Split(rel, string(filepath.Separator)), base
	for i, part := range parts {
		dir = filepath.Join(dir, part)
		group, mode := 0, os.FileMode(0o755)
		if i == len(parts)-1 {
			group, mode = gid, leafMode
		}
		if err := mkdirEnsure(dir, mode.Perm()); err != nil {
			return err
		}
		if err := setDirOwner(dir, group, mode); err != nil {
			return err
		}
	}
	return nil
}

func shareRunDirs(dataDir string, gid int) error {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return err
	}
	for _, sub := range []string{"tasks", "sessions"} {
		root := filepath.Join(dataDir, sub)
		if err := mkdirEnsure(root, 0o755); err != nil {
			return err
		}
		if err := setDirOwner(root, 0, 0o755); err != nil {
			return err
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			dir := filepath.Join(root, e.Name())
			if sub == "tasks" {
				err = shareTaskDir(dir, gid)
			} else {
				err = shareRunDir(dir, gid)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}
func shareTaskDir(taskDir string, gid int) error {
	if err := setDirOwner(taskDir, 0, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(taskDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		path := filepath.Join(taskDir, e.Name())
		if !agent.IsRunDirName(e.Name()) {
			err = shareWithExecGroup(path, gid)
		} else if e.IsDir() {
			err = shareRunDir(path, gid)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
func shareRunDir(leaf string, gid int) error {
	if err := setDirOwner(leaf, gid, runDirMode); err != nil {
		return err
	}
	return shareWithExecGroup(leaf, gid)
}
func shareRestoredTaskDir(p ExecPrivilege, taskDir string) error {
	if !p.Enabled {
		return nil
	}
	return shareTaskDir(taskDir, int(p.GID))
}
func shareWithExecGroup(root string, gid int) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := os.Lchown(path, -1, gid); err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode().Perm() | 0o060
		if d.IsDir() {
			mode = (info.Mode().Perm() | 0o070) | os.ModeSetgid
		}
		return os.Chmod(path, mode)
	})
}

func InstallBashShim(p ExecPrivilege) error {
	if !p.Enabled {
		return nil
	}
	realBash, err := exec.LookPath("bash")
	if err != nil {
		return fmt.Errorf("bash is needed for the agent shell: %w", err)
	}
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate the server binary: %w", err)
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return fmt.Errorf("resolve the server binary: %w", err)
	}
	dir, err := os.MkdirTemp("", "artex-exec-")
	if err != nil {
		return fmt.Errorf("create the shim directory: %w", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	if err := os.Symlink(self, filepath.Join(dir, "bash")); err != nil {
		return fmt.Errorf("create the bash shim: %w", err)
	}
	for _, kv := range [][2]string{
		{envExecBash, realBash}, {envExecUID, execIDString(p.UID)},
		{envExecGID, execIDString(p.GID)}, {"PATH", dir + string(os.PathListSeparator) + os.Getenv("PATH")},
	} {
		if err := os.Setenv(kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

func RunExecShimIfRequested(argv []string) {
	if len(argv) == 0 {
		return
	}
	if filepath.Base(argv[0]) == "bash" && os.Getenv(envExecBash) != "" {
		runBashShim(argv)
	}
	if len(argv) >= 2 && argv[1] == execDropArg {
		runDropShim(argv[2:])
	}
}
func runBashShim(argv []string) {
	uid, gid, err := execIDsFromEnv()
	if err != nil {
		shimFail(err)
	}
	if err := enterExecutor(uid, gid, false); err != nil {
		shimFail(err)
	}
	shimExec(os.Getenv(envExecBash), argv)
}
func enterExecutor(uid, gid int, requireDataDirScope bool) error {
	if os.Getuid() != uid || os.Getgid() != gid {
		var homeEnv []string
		if wd, err := os.Getwd(); err == nil && shouldScopeWorkDirHome(wd, requireDataDirScope) {
			homeEnv = execHomeEnvForDir(wd, uid, gid)
		} else {
			homeEnv = execHomeEnv()
		}
		for _, kv := range homeEnv {
			k, v, _ := strings.Cut(kv, "=")
			if err := os.Setenv(k, v); err != nil {
				return err
			}
		}
	}
	return dropTo(uid, gid)
}
func runDropShim(args []string) {
	if len(args) < 3 || args[2] != "--" {
		shimFail(errors.New("drop shim needs <uid> <gid> -- <command> [args]"))
	}
	uid, errU := strconv.Atoi(args[0])
	gid, errG := strconv.Atoi(args[1])
	if errU != nil || errG != nil || len(args) < 4 {
		shimFail(errors.New("drop shim: malformed identity or command"))
	}
	target := args[3]
	if !strings.Contains(target, "/") {
		resolved, err := exec.LookPath(target)
		if err != nil {
			shimFail(fmt.Errorf("command %q: %w", target, err))
		}
		target = resolved
	}
	if err := enterExecutor(uid, gid, true); err != nil {
		shimFail(err)
	}
	shimExec(target, args[3:])
}
func execIDsFromEnv() (int, int, error) {
	uid, errU := strconv.Atoi(os.Getenv(envExecUID))
	gid, errG := strconv.Atoi(os.Getenv(envExecGID))
	if errU != nil || errG != nil {
		return 0, 0, errors.New("executor identity missing from the environment")
	}
	return uid, gid, nil
}

// dropTo permanently drops supplementary groups, GID, and UID and verifies the switch took effect.
func dropTo(uid, gid int) error {
	if os.Getuid() == uid && os.Getgid() == gid {
		return nil
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("cannot switch to uid %d: the process is not root", uid)
	}
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("setgid %d: %w", gid, err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid %d: %w", uid, err)
	}
	if os.Getuid() != uid || os.Geteuid() != uid || os.Getgid() != gid {
		return fmt.Errorf("privilege drop to %d:%d did not take effect", uid, gid)
	}
	return nil
}
func shimExec(target string, argv []string) {
	shimFail(fmt.Errorf("exec %s: %w", target, syscall.Exec(target, argv, os.Environ())))
}
func shimFail(err error) {
	fmt.Fprintf(os.Stderr, "artex: agent process not started: %v\n", err)
	os.Exit(126)
}
