// Package ui is cairn's terminal interface, built on the Mint library: the
// workbench, the case, one screen per tool, and the audit log.
package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/CurtisD4q/min-kit"
	"github.com/CurtisD4q/min-kit/runner"

	"github.com/CurtisD4q/cairn/internal/gate"
	"github.com/CurtisD4q/cairn/internal/guard"
	"github.com/CurtisD4q/cairn/internal/store"
	"github.com/CurtisD4q/min-base/values"
	"github.com/CurtisD4q/min-tools/action"
	"github.com/CurtisD4q/min-tools/run"
)

// Version is cairn's version.
const Version = "0.4.0"

// Limits keep a case file small and its screens quick.
const (
	maxTargets = 200
	maxScope   = 200
	maxNotes   = 2000
)

// App is the program: the open case and the store it lives in.
type App struct {
	st   *store.Store
	mu   sync.Mutex
	cs   *store.Case
	ents []store.Entry
	seen int64 // the log file's size when ents was read

	exec  action.Executor // runs the commands that ask a program about itself
	self  string          // cairn's own executable, for the network guard ("" = no guard)
	shims *guard.Shims    // the guard for programs whose own screens start them (nil = none)
	exts  []Extension
	in    inside // programs opened inside cairn
}

// Extension adds pages to cairn from outside this package, without this
// package knowing what they are: the defender pages are one (see package
// defend). An extension sees the case only through what App exports.
type Extension struct {
	// Items are its pages, placed on the menu after Programs.
	Items func() []mint.HomeItem
	// Offers are what it can do with a value from a result row.
	Offers func(values.Value) []Offer
	// Guide is its paragraph in the Guide: a heading and a body.
	Guide [2]string
}

// Offer is one thing to do with a value from a result row.
type Offer struct {
	Label string
	Do    func(*mint.Ctx)
}

// Extend adds an extension. Call it before Run.
func (a *App) Extend(e Extension) { a.exts = append(a.exts, e) }

// EnableGuard turns on the network guard for runs from the Workbench:
// self is cairn's own executable, which the guard runs again as its
// supervisor.
func (a *App) EnableGuard(self string) {
	a.self = self
	// Programs opened inside cairn are started by their own screens, by
	// name: stand-ins on the PATH put the guard around them.
	if s, err := guard.NewShims(self); err == nil {
		a.shims = s
	}
}

// Record writes one line to the open case's audit log, for an extension.
// An error means the line is not on disk.
func (a *App) Record(e store.Entry) error { return a.record(e) }

// LogLen is how many lines of the case's log the screens hold: only what
// reached the disk.
func (a *App) LogLen() int { return len(a.entries()) }

// Rules is the open case's scope.
func (a *App) Rules() []string { _, _, _, rules, _ := a.snapshot(); return rules }

// DataDir is the folder cairn keeps its files in.
func (a *App) DataDir() string { return filepath.Dir(a.st.Dir()) }

// Exec is how cairn runs a command that only reads.
func (a *App) Exec() action.Executor { return a.exec }

// New opens the store's current case, making one called "default" if there is
// none.
func New(st *store.Store) (*App, error) {
	a := &App{st: st, exec: run.Local{}}
	name := st.Current()
	if name == "" {
		if names := st.List(); len(names) > 0 {
			name = names[0]
		} else {
			name = "default"
		}
	}
	return a, a.use(name)
}

// use makes name the open case, creating it if it does not exist.
func (a *App) use(name string) error {
	c, err := a.st.Load(name)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		if c, err = a.st.Create(name); err != nil {
			return err
		}
	}
	ents, err := a.st.Entries(c.Name)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.cs, a.ents, a.seen = c, ents, a.logSize(c.Name)
	a.mu.Unlock()
	return a.st.SetCurrent(c.Name)
}

// Case is the open case. Callers must not change it directly.
func (a *App) Case() *store.Case {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cs
}

func (a *App) save() {
	a.mu.Lock()
	c := *a.cs
	a.mu.Unlock()
	if err := a.st.Save(&c); err != nil {
		mint.ToastError("Could not save the case: " + err.Error())
	}
}

// AddTarget checks a target, adds it to the case and makes it the one tools
// start with. It returns the target as stored.
func (a *App) AddTarget(text string) (string, error) {
	v, ok := values.Parse(text)
	if !ok {
		return "", fmt.Errorf("%q is not an address, name, network or web address", clip(text, 40))
	}
	a.mu.Lock()
	found := false
	for _, t := range a.cs.Targets {
		found = found || t == v.Text
	}
	if !found {
		if len(a.cs.Targets) >= maxTargets {
			a.mu.Unlock()
			return "", fmt.Errorf("a case holds up to %d targets", maxTargets)
		}
		a.cs.Targets = append(a.cs.Targets, v.Text)
	}
	a.cs.Active = v.Text
	a.mu.Unlock()
	a.save()
	return v.Text, nil
}

// RemoveTarget takes a target out of the case.
func (a *App) RemoveTarget(text string) {
	a.mu.Lock()
	var keep []string
	for _, t := range a.cs.Targets {
		if t != text {
			keep = append(keep, t)
		}
	}
	a.cs.Targets = keep
	if a.cs.Active == text {
		a.cs.Active = ""
	}
	a.mu.Unlock()
	a.save()
}

// SetActive makes an existing target the one tools start with.
func (a *App) SetActive(text string) {
	a.mu.Lock()
	a.cs.Active = text
	a.mu.Unlock()
	a.save()
}

// AddScope checks a scope rule and adds it.
func (a *App) AddScope(text string) error {
	rule, ok := ruleOf(text)
	if !ok {
		return fmt.Errorf("%q is not a network, address or domain", clip(text, 40))
	}
	a.mu.Lock()
	for _, r := range a.cs.Scope {
		if r == rule {
			a.mu.Unlock()
			return nil
		}
	}
	if len(a.cs.Scope) >= maxScope {
		a.mu.Unlock()
		return fmt.Errorf("a case holds up to %d scope rules", maxScope)
	}
	a.cs.Scope = append(a.cs.Scope, rule)
	a.mu.Unlock()
	a.save()
	return nil
}

// RemoveScope takes a rule out of the scope.
func (a *App) RemoveScope(rule string) {
	a.mu.Lock()
	var keep []string
	for _, r := range a.cs.Scope {
		if r != rule {
			keep = append(keep, r)
		}
	}
	a.cs.Scope = keep
	a.mu.Unlock()
	a.save()
}

// SetNotes stores the case notes.
func (a *App) SetNotes(s string) {
	if len(s) > maxNotes {
		s = s[:maxNotes]
	}
	a.mu.Lock()
	a.cs.Notes = s
	a.mu.Unlock()
	a.save()
}

// snapshot copies what a screen needs, so it never holds the lock while it
// draws.
func (a *App) snapshot() (name string, active string, targets, rules []string, notes string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cs.Name, a.cs.Active, append([]string(nil), a.cs.Targets...), append([]string(nil), a.cs.Scope...), a.cs.Notes
}

func (a *App) record(e store.Entry) error {
	a.mu.Lock()
	name := a.cs.Name
	a.mu.Unlock()
	// The file first: the list on screen shows only what is on disk.
	if err := a.st.Append(name, e); err != nil {
		mint.ToastError("Could not write the audit log: " + err.Error())
		return err
	}
	a.mu.Lock()
	// Shown at once; the next read checks the file again, in case another
	// cairn (cairn run) wrote a line between this one and the last read.
	a.ents = append(a.ents, e)
	a.seen = -1
	a.mu.Unlock()
	return nil
}

// logSize is the size of a case's log on disk (0 if there is none).
func (a *App) logSize(name string) int64 {
	p, err := a.st.LogPath(name)
	if err != nil {
		return 0
	}
	st, err := os.Stat(p)
	if err != nil {
		return 0
	}
	return st.Size()
}

// gate is the one way a command leaves cairn: it checks the open case's
// scope and writes the run to its log before it starts (see package gate).
func (a *App) gate() *gate.Gate {
	return &gate.Gate{
		Rules:  func() []string { _, _, _, rules, _ := a.snapshot(); return rules },
		Record: a.record,
	}
}

// shown is the log as a person reads it: one line for each run. The line
// written before a run started is left out once its result is there; one
// with no result stays, as a run that was cut off.
func (a *App) shown() []store.Entry { return shownOf(a.entries()) }

func shownOf(es []store.Entry) []store.Entry {
	done := map[string]bool{}
	for _, e := range es {
		if !e.Started && e.Run != "" {
			done[e.Run] = true
		}
	}
	out := make([]store.Entry, 0, len(es))
	for _, e := range es {
		if e.Started && done[e.Run] {
			continue
		}
		out = append(out, e)
	}
	return out
}

// entries is the case's log. Runs written from outside this screen
// (cairn run in another terminal) are picked up: when the file has grown
// since it was read, it is read again.
func (a *App) entries() []store.Entry {
	a.mu.Lock()
	defer a.mu.Unlock()
	if size := a.logSize(a.cs.Name); size != a.seen {
		if ents, err := a.st.Entries(a.cs.Name); err == nil {
			a.ents, a.seen = ents, size
		}
	}
	return append([]store.Entry(nil), a.ents...)
}

// Items is the home list.
func (a *App) Items() []mint.HomeItem {
	items := []mint.HomeItem{
		{Icon: "◈", Label: "Workbench", Desc: "Your case, your tools and what they found", Open: a.hub},
		{Icon: "◇", Label: "Case", Desc: "Targets, scope and notes", Open: a.caseScreen},
		{Icon: "▤", Label: "Programs", Desc: "Every Mint program on this computer, in groups: choose one, then open it", Open: a.programsScreen},
	}
	for _, e := range a.exts {
		if e.Items != nil {
			items = append(items, e.Items()...)
		}
	}
	return append(items,
		mint.HomeItem{Icon: "≡", Label: "Audit log", Desc: "Everything done in this case, by every part of cairn", Open: a.logScreen},
		mint.HomeItem{Icon: "i", Label: "Guide", Desc: "A short guide, in plain words", Open: a.guide},
	)
}

func (a *App) status() []mint.Badge {
	name, _, _, rules, _ := a.snapshot()
	b := []mint.Badge{{Text: "case " + name, Kind: mint.BadgeInfo}}
	if len(rules) == 0 {
		b = append(b, mint.Badge{Text: "no scope set", Kind: mint.BadgeWarn})
	}
	return b
}

// context is the line after the trail at the top of every screen: the case
// and what it may test.
func (a *App) context() string {
	name, _, _, rules, _ := a.snapshot()
	switch {
	case len(rules) == 0:
		return "case " + name + " · no scope set"
	case len(rules) > 3:
		return fmt.Sprintf("case %s · scope %s and %d more", name, strings.Join(rules[:3], ", "), len(rules)-3)
	}
	return "case " + name + " · scope " + strings.Join(rules, ", ")
}

// Run opens the interface and returns when the person quits.
func (a *App) Run() {
	UsePalette()
	app := &mint.App{
		Title:   "◈ cairn",
		Crumb:   "cairn",
		Version: Version,
		Items:   a.Items(),
		Status:  a.status,
		Context: a.context,
		// Pages stay open, as tabs do: going from Workbench to Case and
		// back loses nothing, and , and . step through the open ones. The
		// next run starts on the page this one ended on.
		KeepPages: true,
		Remember:  true,
		// The footer shows the case and messages, not the keys: ? lists
		// every key on any screen, and the Guide has them all.
		HideKeys: true,
		QuickStart: []string{
			"Pick Workbench from the menu. Set a scope in Case before you",
			"test anything that is not your own machine.",
			"",
			"Pick a tool in Tools; what it finds is kept in Recent.",
			"",
			"m shows every page down the left; Enter opens one.",
			"Pages stay open: , and . step through the open ones.",
			"Tab or 1-3 moves between panes · / filters a list",
			"? lists every key, on any screen · q quits",
		},
	}
	app.Run()
	a.closeInside() // wipe secrets typed into programs opened here
	runner.StopAll()
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

func cleanCase(s string) (string, error) { return store.CleanName(s) }
