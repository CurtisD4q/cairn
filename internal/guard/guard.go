// Package guard confines a command's network traffic to a case's scope
// while it runs, whatever its command line says. The gate reads what a
// command names; the guard watches where it actually connects, so a
// redirect, a proxy from a config file or a target inside a script is
// stopped at the connection.
//
// It needs no root and no other program. On Linux the command is started
// with a seccomp filter that pauses each connect and each addressed send;
// a supervisor (cairn itself, run again as `cairn guarded`) reads the
// destination and lets it go or fails it with "operation not permitted".
//
// Callers see only this file: a Policy in, a wrapped command line out,
// and a Report afterwards. Where the guard cannot run, Wrap says why and
// the caller runs the command as it would have.
package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Policy is what a run may reach.
type Policy struct {
	// Rules are the case's scope rules. Networks and addresses are used
	// as they are.
	Rules []string `json:"rules"`
	// Hosts are the names the command was let through for (already
	// judged in scope). They are resolved once, when the run starts, and
	// those addresses are allowed.
	Hosts []string `json:"hosts,omitempty"`
	// Report is where the supervisor writes what happened.
	Report string `json:"report"`
}

// Report is what the guard did during one run.
type Report struct {
	// On says the guard was in force. When false, Why says why not, and
	// the command ran without it.
	On  bool   `json:"on"`
	Why string `json:"why,omitempty"`
	// Blocked are the destinations that were refused, each once.
	Blocked []string `json:"blocked,omitempty"`
	// Allowed counts the connections and addressed sends let through.
	Allowed int `json:"allowed"`
	// Raw says link-layer frames were sent (a scanner run as root on its
	// own network). They carry no address, so the guard let them through
	// unjudged.
	Raw bool `json:"raw,omitempty"`
}

// Text is the report as one phrase for the log.
func (r Report) Text() string {
	switch {
	case !r.On && r.Why != "":
		return "off: " + r.Why
	case !r.On:
		return "off"
	}
	if r.Raw {
		return "on, but link-layer frames were sent, which it cannot judge"
	}
	return "on"
}

// Words that select the guard's own modes when cairn is run again.
const (
	superviseWord = "guarded"
	childWord     = "guard-child"
)

// Wrap returns the command line that runs argv under the guard, and a
// function that reads the report once the command has ended (and removes
// the guard's scratch files). self is cairn's own executable. When the
// guard cannot run here, ok is false and why says so in plain words.
func Wrap(self string, argv []string, p Policy) (wrapped []string, report func() Report, ok bool, why string) {
	if ok, why := Supported(); !ok {
		return nil, nil, false, why
	}
	if path, err := lookReal(argv[0]); err == nil && privileged(path) {
		return nil, nil, false, argv[0] + " is installed with privileges of its own, which the guard would take away"
	}
	// The scratch files go in cairn's private temporary folder.
	dir, err := os.MkdirTemp("", "guard-")
	if err != nil {
		return nil, nil, false, "its scratch folder could not be made"
	}
	p.Report = filepath.Join(dir, "report.json")
	policy := filepath.Join(dir, "policy.json")
	b, _ := json.Marshal(p)
	if err := os.WriteFile(policy, b, 0o600); err != nil {
		os.RemoveAll(dir)
		return nil, nil, false, "its policy could not be written"
	}
	wrapped = append([]string{self, superviseWord, policy, "--"}, argv...)
	report = func() Report {
		defer os.RemoveAll(dir)
		var r Report
		b, err := os.ReadFile(p.Report)
		if err != nil || json.Unmarshal(b, &r) != nil {
			return Report{Why: "the guard left no report"}
		}
		return r
	}
	return wrapped, report, true, ""
}

// IsCall reports whether cairn was run again as one of the guard's own
// modes. Main must then be called, before anything else is set up.
func IsCall(args []string) bool {
	return len(args) > 0 && (args[0] == superviseWord || args[0] == childWord)
}
