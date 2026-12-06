package ui

// Programs opened inside cairn: a Mint interface (mint-appkit) for any
// command-line program, shown in cairn's own frame, with cairn watching
// every command it runs.

import (
	"fmt"
	"strings"
	"sync"

	mint "github.com/CurtisD4q/min-kit"

	appkit "github.com/CurtisD4q/min-wrap/v2/appkit"
	"github.com/CurtisD4q/min-wrap/v2/spec"

	"github.com/CurtisD4q/cairn/internal/gate"
	"github.com/CurtisD4q/cairn/internal/store"
)

// inside keeps one interface per program while cairn runs, so options set
// in nmap are still there when nmap is opened again.
type inside struct {
	mu   sync.Mutex
	apps map[string]*appkit.ToolApp
}

// closeInside wipes every secret typed into a program opened inside cairn.
func (a *App) closeInside() {
	a.in.mu.Lock()
	defer a.in.mu.Unlock()
	for _, t := range a.in.apps {
		t.Close()
	}
	a.in.apps = nil
}

// toolApp is the interface for sp, made once.
func (a *App) toolApp(sp spec.ToolSpec) *appkit.ToolApp {
	a.in.mu.Lock()
	defer a.in.mu.Unlock()
	if a.in.apps == nil {
		a.in.apps = map[string]*appkit.ToolApp{}
	}
	if t, ok := a.in.apps[sp.Name]; ok {
		return t
	}
	t := appkit.New(sp)
	t.Hooks = a.hooksFor(t.Spec)
	a.in.apps[sp.Name] = t
	return t
}

// openInside asks where the program starts, then shows that screen inside
// cairn.
func (a *App) openInside(c *mint.Ctx, sp spec.ToolSpec) {
	t := a.toolApp(sp)
	app := t.BuildApp()
	var items []mint.HomeItem
	var choices []mint.Choice
	for _, it := range app.Items {
		if it.Label == "Theme" {
			continue // cairn has its own look
		}
		items = append(items, it)
		label := it.Label
		if it.Desc != "" {
			label += " — " + it.Desc
		}
		choices = append(choices, mint.Choice{Label: label, Value: fmt.Sprint(len(items) - 1)})
	}
	if len(items) == 0 {
		return
	}
	pick := 0
	if len(items) > 1 {
		ch, ok := c.ChooseItem(label(t.Spec), choices, a.scopeNote(t.Spec))
		if !ok {
			return
		}
		fmt.Sscan(ch.Value, &pick)
	}
	scr := items[pick].Open()
	if scr == nil {
		return
	}
	scr.Breadcrumb = "cairn · " + t.Spec.Name
	if sendsTraffic(t.Spec) && scr.Banner == "" {
		scr.Banner = a.scopeNote(t.Spec)
	}
	c.Push(scr)
}

// label is a program's title without its icon.
func label(sp spec.ToolSpec) string {
	t := strings.TrimSpace(sp.Title)
	if f := strings.Fields(t); len(f) > 1 && len([]rune(f[0])) == 1 {
		t = strings.Join(f[1:], " ")
	}
	if t == "" {
		t = sp.Name
	}
	return t
}

// scopeNote says how cairn treats the program's targets.
func (a *App) scopeNote(sp spec.ToolSpec) string {
	if !sendsTraffic(sp) {
		return "Every run goes in the case's audit log."
	}
	_, _, _, rules, _ := a.snapshot()
	if len(rules) == 0 {
		return "No scope set for this case: runs at a target are refused until you set one in Case."
	}
	return "Scope " + strings.Join(rules, ", ") + ": targets outside it are refused."
}

// sendsTraffic reports whether a program reaches other machines, so its
// targets must be in scope.
func sendsTraffic(sp spec.ToolSpec) bool {
	if gate.Network(sp.BinaryName()) || gate.Network(sp.Name) {
		return true
	}
	for _, m := range sp.Members() {
		if m.Group == "Act on targets" {
			return true
		}
	}
	return false
}

// secretFlags are the options a program's description marks as secret
// and passes on the command line, so their values stay out of the log.
func secretFlags(sp spec.ToolSpec) []string {
	var out []string
	for _, f := range sp.Flags {
		if f.Kind == spec.FlagSecret && f.Flag != "" {
			out = append(out, strings.TrimSuffix(f.Flag, "="))
		}
	}
	return out
}

// runs remembers the id of each command of one program between the line
// written before it starts and the line with its result.
type runs struct {
	mu sync.Mutex
	m  map[string][]*gate.Run // command line -> runs, oldest first
}

func (r *runs) put(cmd string, id *gate.Run) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string][]*gate.Run{}
	}
	r.m[cmd] = append(r.m[cmd], id)
}

func (r *runs) take(cmd string) *gate.Run {
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := r.m[cmd]
	if len(ids) == 0 {
		return nil
	}
	r.m[cmd] = ids[1:]
	return ids[0]
}

// hooksFor is what cairn does around each command of a program opened
// inside it: the command goes through the gate. Before: for a program
// that sends traffic, every target it names must be in the case's scope,
// and a command whose targets cairn cannot see is refused (a refusal is
// written to the audit log); then the line saying the command is about to
// run is written, and a command that cannot be written down is not run.
// After: the line with its result. Secrets on the command line are masked
// in what is written.
func (a *App) hooksFor(sp spec.ToolSpec) appkit.Hooks {
	network, secrets := sendsTraffic(sp), secretFlags(sp)
	var ids runs
	shown := func(argv []string) string { return gate.Line(gate.Mask(argv, secrets)) }
	guard := func(argv []string) error {
		cmd := shown(argv)
		run, err := a.gate().Begin(gate.Request{Tool: label(sp), Argv: argv, Shown: []string{cmd}, Secrets: secrets, Network: network})
		if err != nil {
			return err
		}
		ids.put(cmd, run)
		return nil
	}
	ran := func(r appkit.Ran) {
		cmd := shown(r.Argv)
		o := gate.Outcome{Exit: r.Exit, Seconds: r.Seconds, Findings: gate.NotCounted}
		if network {
			// A program opened here is started by its own screens, where
			// the guard cannot yet be put around it: its command line is
			// checked, and the log says the guard was not on.
			o.Guard = "off: not yet available for programs opened inside cairn"
		}
		if r.Err != nil {
			o.Error = r.Err.Error()
		}
		run := ids.take(cmd)
		if run == nil {
			// A command the kit ran without asking first: still written down.
			d := a.gate().Check(gate.Request{Tool: label(sp), Argv: r.Argv, Secrets: secrets, Network: network, Override: true})
			a.record(store.Entry{Time: r.Started, Tool: label(sp), Argv: []string{cmd}, Target: d.Target, Scope: d.Scope,
				Exit: o.Exit, Seconds: o.Seconds, Error: o.Error})
			return
		}
		a.gate().End(run, o)
	}
	return appkit.Hooks{Guard: guard, Ran: ran}
}
