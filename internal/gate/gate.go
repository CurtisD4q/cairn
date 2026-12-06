// Package gate is the one way a command leaves cairn. Whatever starts a
// run (a Workbench tool, a program opened inside cairn, `cairn run`), it
// goes through here, in this order:
//
//	check the scope → write the line that says it is about to run →
//	(the caller runs it) → write the line with how it ended
//
// A command that is outside the scope, or that the log cannot take, is not
// started. The gate knows nothing about screens or files: it is given the
// case's rules and somewhere to write.
package gate

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/CurtisD4q/min-base/values"
	"github.com/CurtisD4q/min-tools/action"
	"github.com/CurtisD4q/min-tools/scope"

	"github.com/CurtisD4q/cairn/internal/store"
)

// Gate checks and records runs for one case.
type Gate struct {
	// Rules is the case's scope, as it is now.
	Rules func() []string
	// Record writes one line to the case's audit log. An error means the
	// line is not on disk.
	Record func(store.Entry) error
}

// Request is one command that wants to run.
type Request struct {
	// Tool names the run in the log.
	Tool string
	// Argv is the command as it will be run; Argv[0] is the program.
	Argv []string
	// Shown is what the log keeps in place of Argv, when the two differ
	// (secrets masked, or one quoted line). Empty: Argv, masked.
	Shown []string
	// Secrets are options this program takes a secret after, beyond the
	// common ones the gate knows. Their values are never read as targets
	// and never written down.
	Secrets []string
	// Network says the program reaches other machines. Its targets must
	// be in scope, and a command whose targets cairn cannot see is
	// refused.
	Network bool
	// Named is for a program cairn knows nothing about: the targets its
	// command names are judged as a network program's are, but a command
	// that names none is let through.
	Named bool
	// Target, when set, is the one machine this run reaches, already
	// known to the caller (a Workbench tool). The command line is then
	// not searched.
	Target *values.Value
	// Unchecked marks a run that is not judged against the scope at all:
	// a look-up, or a tool that only reads this computer.
	Unchecked bool
	// Note, for an Unchecked run, is what the log says in place of "not
	// checked" (a program handed the terminal, say).
	Note string
	// Override says the person was asked and chose to go ahead outside
	// the scope, or with none set. It is written to the log.
	Override bool
}

// Refusal is why a command was not started. Begin writes it to the log
// before returning it.
type Refusal struct {
	Target string
	Status scope.Status
	Reason string
	// Unseen is set when cairn could not tell which machines the command
	// reaches, so there was nothing to judge.
	Unseen bool
}

func (r *Refusal) Error() string { return r.Reason }

// ErrLog wraps a failure to write the audit log: the command was not
// started because it could not be written down.
var ErrLog = errors.New("the audit log could not be written")

// Run is a command the gate let through, between its two log lines.
type Run struct {
	ID    string
	entry store.Entry
	// Confine says the run is one to hold to the scope at the network
	// too: it was judged, and the person did not override the answer.
	Confine bool
	// Hosts are the names the run was let through for. Their addresses
	// are part of what it may reach.
	Hosts []string
}

// Decision is what the gate would do with a request, before anything is
// written.
type Decision struct {
	// Refusal is nil when the command may run.
	Refusal *Refusal
	// Target and Scope are what the log line will say.
	Target string
	Scope  string
	// Confine and Hosts are as in Run.
	Confine bool
	Hosts   []string
}

// Scope texts for the log.
const (
	scopeNone      = "no machine named"
	scopeUnchecked = "not checked"
	scopeLocal     = "not checked (does not reach other machines)"
)

// Judge is the scope's answer for one target.
func (g *Gate) Judge(v values.Value) scope.Verdict { return scope.Check(g.Rules(), v) }

// Check decides without writing anything.
func (g *Gate) Check(req Request) Decision {
	rules := g.Rules()
	name := req.Tool
	if req.Unchecked {
		d := Decision{Scope: scopeUnchecked}
		if req.Note != "" {
			d.Scope = req.Note
		}
		if req.Target != nil {
			d.Target = req.Target.Text
		}
		return d
	}
	if req.Target != nil {
		v := scope.Check(rules, *req.Target)
		d := Decision{Target: req.Target.Text, Scope: v.Status.String(), Confine: !req.Override, Hosts: hostNames(*req.Target)}
		if v.Status != scope.InScope && !req.Override {
			d.Refusal = refusalFor(name, req.Target.Text, v.Status, rules, false)
		}
		return d
	}
	found := req.found()
	if !req.Network && !req.Named {
		// A program that reaches no other machine: its words are not
		// judged, but the first thing that looks like a machine is noted.
		d := Decision{Scope: scopeLocal}
		if len(found.Targets) > 0 {
			d.Target = found.Targets[0].Text
		}
		return d
	}
	d := Decision{Scope: scopeNone, Confine: !req.Override}
	for _, t := range found.Targets {
		if !t.span() {
			d.Hosts = append(d.Hosts, hostNames(t.Value)...)
		}
	}
	if len(found.Targets) > 0 {
		d.Target, d.Scope = found.Targets[0].Text, scope.InScope.String()
	}
	for _, t := range found.Targets {
		if st := t.check(rules); st != scope.InScope {
			d.Target = t.Text
			d.Refusal = refusalFor(name, t.Text, st, rules, t.Value.Kind == values.Domain && t.From == "")
			break
		}
	}
	switch {
	case d.Refusal != nil || !req.Network:
	case len(found.Unknown) > 0:
		d.Refusal = &Refusal{Target: found.Unknown[0], Status: scope.OutScope, Unseen: true,
			Reason: fmt.Sprintf("cairn cannot tell which machines %q means, so %s was not run. Name each target as an address, a network, a name or a web address", clip(found.Unknown[0], 60), name)}
	case len(found.Targets) == 0 && !asksNothing(req.Argv):
		d.Refusal = &Refusal{Status: scope.OutScope, Unseen: true,
			Reason: fmt.Sprintf("cairn could not see which machine this command reaches, so %s was not run. Name the target as an address, a network, a name or a web address", name)}
	}
	if d.Refusal != nil && req.Override {
		// The person was asked and went ahead: the log says what the
		// scope's answer was, and that it was overridden.
		d.Scope, d.Refusal = refusedText(d.Refusal), nil
	}
	return d
}

// found is what the command names, with secrets left out: a password is
// not a machine, and must not be written down as one.
func (req Request) found() Found {
	shown := Mask(req.Argv, req.Secrets)
	argv := append([]string(nil), req.Argv...)
	for i := range argv {
		// A web address keeps its place (its host is still a target);
		// any other word that holds a secret is passed over.
		if shown[i] != argv[i] && !strings.Contains(argv[i], "://") {
			argv[i] = "-"
		}
	}
	f := Targets(argv)
	kept := f.Targets[:0]
	for _, t := range f.Targets {
		// For a program cairn knows nothing about, a bare word (grep
		// "error") is far more likely an ordinary argument than a
		// machine's name. A known network program's bare words are
		// names (ssh web1).
		if !req.Network && t.From == "" && t.Value.Kind == values.Domain && !strings.Contains(t.Value.Text, ".") {
			continue
		}
		t.Text = hideUserInfo(t.Text)
		kept = append(kept, t)
	}
	f.Targets = kept
	return f
}

func refusalFor(name, target string, st scope.Status, rules []string, maybeFile bool) *Refusal {
	r := &Refusal{Target: target, Status: st}
	if st == scope.NoScope {
		r.Reason = fmt.Sprintf("this case has no scope yet, so %s was not run. In Case, list what you may test, then run it again", name)
		return r
	}
	r.Reason = fmt.Sprintf("%s is outside this case's scope (%s), so nothing was sent. Add it in Case if you may test it", target, strings.Join(rules, ", "))
	if maybeFile {
		r.Reason += fmt.Sprintf(". If %s is a file, write it as ./%s", target, target)
	}
	return r
}

// Begin checks the request and writes the line that says it is about to
// run. A *Refusal means it must not be started (the refusal is in the
// log); an error wrapping ErrLog means the log could not take the line,
// and it must not be started either.
func (g *Gate) Begin(req Request) (*Run, error) {
	d := g.Check(req)
	shown := req.Shown
	if len(shown) == 0 {
		shown = Mask(req.Argv, req.Secrets)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if d.Refusal != nil {
		// Best effort: a refusal that cannot be logged is still a refusal.
		g.Record(store.Entry{Time: now, Tool: req.Tool, Argv: shown, Target: d.Refusal.Target,
			Scope: "refused: " + refusedText(d.Refusal), Exit: -1, Error: d.Refusal.Reason})
		return nil, d.Refusal
	}
	e := store.Entry{Time: now, Tool: req.Tool, Argv: shown, Target: d.Target, Scope: d.Scope, Override: req.Override,
		Started: true, Run: newID()}
	if err := g.Record(e); err != nil {
		return nil, fmt.Errorf("%s was not run: %w (%v)", req.Tool, ErrLog, err)
	}
	return &Run{ID: e.Run, entry: e, Confine: d.Confine, Hosts: d.Hosts}, nil
}

func refusedText(r *Refusal) string {
	if r.Unseen {
		return "target not recognised"
	}
	return r.Status.String()
}

// Outcome is how a run ended.
type Outcome struct {
	Exit    int
	Seconds float64
	// Findings is how many results the run's output was read into, or
	// NotCounted when nothing read it (a program run as it is).
	Findings int
	Error    string
	// Output and SHA256 name the saved output of the run, if any was
	// kept, and its hash.
	Output string
	SHA256 string
	// Guard and Blocked are what the network guard reported, if the run
	// was put under it.
	Guard   string
	Blocked []string
}

// NotCounted is the Findings of a run whose output cairn did not read.
const NotCounted = -1

// End writes the line with how the run ended, tied to the line Begin
// wrote.
func (g *Gate) End(r *Run, o Outcome) error {
	e := r.entry
	e.Started = false
	e.Time = time.Now().UTC().Truncate(time.Second)
	e.Exit, e.Seconds, e.Findings, e.Error = o.Exit, o.Seconds, o.Findings, o.Error
	e.Output, e.SHA256 = o.Output, o.SHA256
	e.Guard, e.Blocked = o.Guard, o.Blocked
	return g.Record(e)
}

// hostNames is the name a target is reached by, if it is a name and not
// an address.
func hostNames(v values.Value) []string {
	h := v.HostText()
	if h == "" {
		return nil
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return nil
	}
	return []string{h}
}

// Line is a command as one quoted line, for the log and for messages.
func Line(argv []string) string { return action.Command{Argv: argv}.String() }

func newID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b[:])
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
