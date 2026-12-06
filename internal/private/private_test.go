//go:build unix

package private

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTempIsPrivateAndCleanedUp(t *testing.T) {
	data := t.TempDir()
	rt := filepath.Join(t.TempDir(), "runtime")
	os.Mkdir(rt, 0o700)
	t.Setenv("XDG_RUNTIME_DIR", rt)
	t.Setenv("TMPDIR", "/tmp")
	// A folder left by a run that is gone (no process has this number).
	stale := filepath.Join(rt, "cairn", "run-2147483646-x")
	os.MkdirAll(stale, 0o700)

	dir, cleanup, err := Temp(data)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dir, filepath.Join(rt, "cairn")) || os.Getenv("TMPDIR") != dir || os.TempDir() != dir {
		t.Errorf("dir %q TMPDIR %q", dir, os.Getenv("TMPDIR"))
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	if _, err := os.Stat(stale); err == nil {
		t.Error("a dead run's folder was left")
	}
	cleanup()
	if _, err := os.Stat(dir); err == nil || os.Getenv("TMPDIR") != "/tmp" {
		t.Error("not cleaned up")
	}

	// A runtime directory others can read is not trusted.
	os.Chmod(rt, 0o755)
	dir, cleanup, err = Temp(data)
	if err != nil || !strings.HasPrefix(dir, filepath.Join(data, "tmp")) {
		t.Errorf("fell back to %q: %v", dir, err)
	}
	cleanup()
}
