package guard

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Shims put the guard around commands that cairn does not start itself:
// the screens of a program opened inside cairn start it by name. For such
// a program a stand-in of the same name is placed first on the PATH. The
// stand-in is cairn; started as, say, "nmap", it finds the real nmap,
// puts the guard on, and runs it. With no fresh policy waiting for that
// name it simply becomes the real program, so nothing else that runs it
// is changed.
type Shims struct {
	dir  string // holds bin/ (the stand-ins) and policy/
	self string
}

// shimEnv tells a stand-in where its policies are. It is set only in the
// cairn that made the stand-ins, and taken out again before the real
// program runs.
const shimEnv = "CAIRN_GUARD_SHIMS"

// fresh is how long a policy waits for the command it was written for.
// The screens start a command at once; anything later is something else.
const fresh = 15 * time.Second

type shimPolicy struct {
	Policy
	Until time.Time `json:"until"`
}

// NewShims makes the stand-in folder in cairn's private scratch folder
// and puts it first on this process's PATH. self is cairn's executable.
func NewShims(self string) (*Shims, error) {
	if ok, why := Supported(); !ok {
		return nil, errors.New(why)
	}
	dir, err := os.MkdirTemp("", "shims-")
	if err != nil {
		return nil, err
	}
	for _, d := range []string{"bin", "policy"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	os.Setenv(shimEnv, dir)
	os.Setenv("PATH", filepath.Join(dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	return &Shims{dir: dir, self: self}, nil
}

// Allow gets ready for the command that is about to be started by name:
// its stand-in is in place and its policy is waiting. When the command
// cannot be put under the guard, ok is false and why says so; it then
// runs as it would have.
func (s *Shims) Allow(name string, p Policy) (ok bool, why string) {
	if name != filepath.Base(name) {
		return false, "it is started by its full path"
	}
	if name == filepath.Base(s.self) {
		return false, "it is cairn itself"
	}
	real, err := lookReal(name)
	if err != nil {
		return false, name + " was not found"
	}
	if privileged(real) {
		return false, name + " is installed with privileges of its own, which the guard would take away"
	}
	link := filepath.Join(s.dir, "bin", name)
	if _, err := os.Lstat(link); err != nil {
		if err := os.Symlink(s.self, link); err != nil {
			return false, "its stand-in could not be made"
		}
	}
	b, _ := json.Marshal(shimPolicy{Policy: p, Until: time.Now().Add(fresh)})
	if err := os.WriteFile(s.policyFile(name), b, 0o600); err != nil {
		return false, "its policy could not be written"
	}
	return true, ""
}

func (s *Shims) policyFile(name string) string {
	return filepath.Join(s.dir, "policy", name+".json")
}

// Collect gathers what the guard reported for the runs of name that have
// ended since it was last asked. got is false when there is nothing.
func (s *Shims) Collect(name string) (rep Report, got bool) {
	files, _ := filepath.Glob(filepath.Join(s.dir, "policy", name+".*.report.json"))
	seen := map[string]bool{}
	for _, f := range files {
		var r Report
		b, err := os.ReadFile(f)
		os.Remove(f)
		if err != nil || json.Unmarshal(b, &r) != nil {
			continue
		}
		if !got {
			rep, got = Report{On: r.On, Why: r.Why}, true
		}
		rep.On = rep.On && r.On
		rep.Raw = rep.Raw || r.Raw
		rep.Allowed += r.Allowed
		for _, d := range r.Blocked {
			if !seen[d] {
				seen[d] = true
				rep.Blocked = append(rep.Blocked, d)
			}
		}
	}
	return rep, got
}

// IsShim reports whether this process was started as a stand-in: by a
// name that is not cairn's, from the stand-in folder.
func IsShim(arg0 string) bool {
	dir := os.Getenv(shimEnv)
	if dir == "" || arg0 == "" {
		return false
	}
	st, err := os.Lstat(filepath.Join(dir, "bin", filepath.Base(arg0)))
	return err == nil && st.Mode()&os.ModeSymlink != 0
}

// ShimMain is a stand-in running: args are the process's own, from the
// name on. It does not return if the real program takes its place.
func ShimMain(args []string) int {
	dir := os.Getenv(shimEnv)
	name := filepath.Base(args[0])
	// The real program, and anything it starts, sees the PATH without
	// the stand-ins.
	os.Setenv("PATH", pathWithout(filepath.Join(dir, "bin")))
	os.Unsetenv(shimEnv)
	real, err := exec.LookPath(name)
	if err != nil {
		os.Stderr.WriteString("cairn: " + name + " was not found.\n")
		return 127
	}
	var p shimPolicy
	b, err := os.ReadFile(filepath.Join(dir, "policy", name+".json"))
	if err == nil && json.Unmarshal(b, &p) == nil && time.Now().Before(p.Until) {
		p.Report = filepath.Join(dir, "policy", name+"."+strconv.Itoa(os.Getpid())+".report.json")
		return superviseWith(p.Policy, append([]string{name}, args[1:]...))
	}
	// No policy waiting: be the real program, as if cairn were not here.
	err = syscall.Exec(real, append([]string{name}, args[1:]...), os.Environ())
	os.Stderr.WriteString("cairn: " + name + " could not be run: " + err.Error() + "\n")
	return 127
}

// lookReal finds a program on the PATH, passing over cairn's stand-ins.
func lookReal(name string) (string, error) {
	dir := os.Getenv(shimEnv)
	if dir == "" || strings.ContainsRune(name, filepath.Separator) {
		return exec.LookPath(name)
	}
	bin := filepath.Join(dir, "bin")
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d == bin || d == "" {
			continue
		}
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

func pathWithout(dir string) string {
	var keep []string
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d != dir {
			keep = append(keep, d)
		}
	}
	return strings.Join(keep, string(os.PathListSeparator))
}
