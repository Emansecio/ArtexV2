package server

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"sync"
)

const (
	DefaultExecUID = 10001
	DefaultExecGID = 10001
	execDropArg    = "__artex-exec-drop"
)

type ExecPrivilege struct {
	Enabled   bool
	UID       uint32
	GID       uint32
	ScriptDir string
}

func ResolveExecPrivilege(uid, gid int, explicit bool) (ExecPrivilege, error) {
	if uid < 0 {
		logExecOnce("[exec] agent processes keep the server's identity (-exec-uid=%d): no privilege drop", uid)
		return ExecPrivilege{}, nil
	}
	if uid == 0 || gid <= 0 || uid > 1<<31-1 || gid > 1<<31-1 {
		return ExecPrivilege{}, fmt.Errorf("-exec-uid and -exec-gid must name an unprivileged id (got uid %d, gid %d; 0 is root)", uid, gid)
	}
	p := ExecPrivilege{Enabled: true, UID: uint32(uid), GID: uint32(gid)}
	if !execPrivilegeSupported() {
		return p.unavailable(explicit, "the privilege drop is not supported on this platform")
	}
	if !serverIsRoot() {
		return p.unavailable(explicit, "the server is not root, so it cannot start agent processes as another user")
	}
	return p, nil
}

func (p ExecPrivilege) unavailable(explicit bool, why string) (ExecPrivilege, error) {
	if explicit {
		return ExecPrivilege{}, fmt.Errorf("agent process isolation cannot be applied: %s", why)
	}
	logExecOnce("[exec] same-uid isolation unavailable: %s; agent processes run with the server's identity", why)
	return ExecPrivilege{}, nil
}

var execLogOnce sync.Map

func logExecOnce(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if _, loaded := execLogOnce.LoadOrStore(msg, true); !loaded {
		log.Print(msg)
	}
}

func execIDString(id uint32) string            { return strconv.FormatUint(uint64(id), 10) }
func WithExecPrivilege(p ExecPrivilege) Option { return func(s *Server) { s.execPriv = p } }

func execDropCommand(p ExecPrivilege, command string, args []string) (string, []string, error) {
	if !p.Enabled {
		return command, args, nil
	}
	self, err := os.Executable()
	if err != nil {
		return "", nil, fmt.Errorf("locate the server binary for the privilege drop: %w", err)
	}
	return self, append([]string{execDropArg, execIDString(p.UID), execIDString(p.GID), "--", command}, args...), nil
}
