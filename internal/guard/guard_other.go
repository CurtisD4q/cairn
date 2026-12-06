//go:build !linux || !(amd64 || arm64)

package guard

// Supported reports whether the guard can run on this machine.
func Supported() (bool, string) {
	return false, "the guard needs Linux on a 64-bit Intel or ARM processor"
}

func privileged(string) bool { return false }

func superviseWith(Policy, []string) int { return 2 }

// Main is the guard's own modes; there are none here.
func Main([]string) int { return 2 }
