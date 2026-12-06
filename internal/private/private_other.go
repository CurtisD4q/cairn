//go:build !unix

package private

import "os"

// Lock does nothing here: cairn is written for Linux.
func Lock() {}

func ownPrivateDir(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.IsDir()
}

func alive(int) bool { return true }
