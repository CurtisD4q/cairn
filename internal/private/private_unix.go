//go:build unix

package private

import (
	"os"
	"syscall"
)

// Lock makes every file cairn creates from now on, and every file a
// program it starts creates, readable by the user alone unless the
// program itself says otherwise.
func Lock() { syscall.Umask(0o077) }

// ownPrivateDir reports whether path is a real folder (not a link) that
// belongs to this user and that no one else can enter.
func ownPrivateDir(path string) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0o077 != 0 {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(sys.Uid) == os.Geteuid()
}

func alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
