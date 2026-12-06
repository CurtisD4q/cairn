// Package private keeps what cairn and the programs it runs write away
// from other users of the machine. Nothing here is specific to a screen or
// a case: main calls it once, and everything started afterwards inherits
// it.
package private

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Temp makes a folder for this run's temporary files and points TMPDIR at
// it, so cairn and every program it starts put their scratch files there
// rather than in the shared /tmp. The folder is in the user's runtime
// directory when there is one (in memory, private to the user, cleared at
// logout), else under dataDir. cleanup removes it.
func Temp(dataDir string) (dir string, cleanup func(), err error) {
	base := filepath.Join(dataDir, "tmp")
	if rt := os.Getenv("XDG_RUNTIME_DIR"); rt != "" && ownPrivateDir(rt) {
		base = filepath.Join(rt, "cairn")
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", func() {}, err
	}
	if !ownPrivateDir(base) {
		// Someone else's folder, or one others can read: not used.
		return "", func() {}, os.ErrPermission
	}
	sweep(base)
	dir, err = os.MkdirTemp(base, "run-"+strconv.Itoa(os.Getpid())+"-")
	if err != nil {
		return "", func() {}, err
	}
	old, had := os.LookupEnv("TMPDIR")
	os.Setenv("TMPDIR", dir)
	return dir, func() {
		os.RemoveAll(dir)
		if had {
			os.Setenv("TMPDIR", old)
		} else {
			os.Unsetenv("TMPDIR")
		}
	}, nil
}

// sweep removes the folders left by runs of cairn that ended without
// cleaning up (a crash, a kill).
func sweep(base string) {
	ents, _ := os.ReadDir(base)
	for _, e := range ents {
		rest, ok := strings.CutPrefix(e.Name(), "run-")
		if !ok || !e.IsDir() {
			continue
		}
		pid, _, _ := strings.Cut(rest, "-")
		if n, err := strconv.Atoi(pid); err == nil && !alive(n) {
			os.RemoveAll(filepath.Join(base, e.Name()))
		}
	}
}
