// Package defend is the defender pages: What's wrong, Threats, Health,
// Machines, Keys and Hardening. cairn's own job is to keep an authorised
// test inside its scope and write it down; looking for intruders on this
// machine and hardening it is a different job, so it is not in the cairn
// command. It is whole here, and the cairn-defend command adds it to the
// same program through ui.Extension, seeing the case only through what
// ui.App exports.
package defend

// cairn's siblings: the Mint packs it is built with. Lookout looks for
// signs of trouble and intrusion, Conduit hunts through the logs, Bridge
// keeps the machines a case works on, and Warden hardens this one. Every
// action they take is written to the open case's audit log.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	mint "github.com/CurtisD4q/min-kit"
	"github.com/CurtisD4q/min-kit/layouts"

	"github.com/CurtisD4q/min-base/values"
	bridge "github.com/CurtisD4q/min-bridge"
	bridgeui "github.com/CurtisD4q/min-bridge/ui"
	conduit "github.com/CurtisD4q/min-conduit"
	conduitui "github.com/CurtisD4q/min-conduit/ui"
	lookout "github.com/CurtisD4q/min-lookout"
	lookoutui "github.com/CurtisD4q/min-lookout/ui"
	netfilter "github.com/CurtisD4q/min-netfilter"
	serial "github.com/CurtisD4q/min-serial"
	"github.com/CurtisD4q/min-tools/action"
	"github.com/CurtisD4q/min-tools/scope"
	warden "github.com/CurtisD4q/min-warden"
	wardenui "github.com/CurtisD4q/min-warden/ui"

	"github.com/CurtisD4q/cairn/internal/security"
	"github.com/CurtisD4q/cairn/internal/store"
	"github.com/CurtisD4q/cairn/internal/ui"
)

// packs are the siblings, set up once.
type packs struct {
	a       *ui.App
	exec    action.Executor
	look    *lookout.Lookout
	cond    *conduit.Conduit
	hosts   *bridge.Hosts
	bridge  *bridgeui.App
	program string
	home    string
}

// caseRecorder writes the packs' actions into the open case's audit log,
// so one log holds everything done in the case. A change is written twice:
// before it runs, and with how it ended.
type caseRecorder struct{ a *ui.App }

func (r caseRecorder) Record(e action.Entry) error {
	s := store.Entry{Time: e.Time, Tool: e.Name, Argv: e.Commands, Target: e.Target, Exit: e.Exit, Seconds: e.Seconds, Error: e.Error}
	if e.Risk != "read" && e.Agreed {
		// The action layer writes a change twice, with the same time and
		// name: before it runs, and with how it ended.
		s.Started, s.Run = e.Started, strconv.FormatInt(e.Time.UnixNano(), 36)+" "+e.Name
	}
	switch {
	case e.Risk == "read":
		s.Scope = "reads only"
	case !e.Agreed:
		s.Scope = "not agreed"
	case e.Started:
		// Written before a change runs; the next line says how it ended.
		s.Scope = "starting (" + e.Risk + ")"
	default:
		s.Scope = "agreed (" + e.Risk + ")"
	}
	// A change the log cannot take is refused, so the error goes back.
	return r.a.Record(s)
}

// plug gives the packs the engines that do their heavy work. The packs use
// only the pmin foundation and never import an engine, so the program
// chooses: Warden reads and changes the firewall with min-netfilter, and
// Bridge finds serial ports and opens consoles with min-serial.
func plug() {
	warden.Net = netfilter.Engine{}
	bridge.Serial = serial.Engine{}
}

// HandleGuard serves Hardening's lockout guard: a guarded change runs
// the program again in the background to put things back if the change
// cuts the person off. It reports whether args were such a call.
func HandleGuard(args []string) bool { return warden.HandleArgs(args) }

// Attach adds the defender pages to a.
func Attach(a *ui.App) {
	p := setup(a)
	a.Extend(ui.Extension{Items: p.items, Offers: p.offers, Guide: [2]string{"Look, hunt and harden",
		"What's wrong runs checks for signs that someone got in, or what others can reach. Threats narrows the logs down to failed logins, logins or administrator commands, step by step. Machines keeps the machines you work on, for ssh and tunnels. Hardening changes accounts, permissions, the firewall and ssh settings, and puts a change back on its own if it cuts you off."}})
}

func setup(a *ui.App) *packs {
	plug()
	exe, _ := os.Executable()
	home := a.DataDir()
	p := &packs{a: a, exec: a.Exec(), program: exe, home: home}
	p.look = lookout.New(p.exec)
	security.Add(p.look)
	p.look.Record = caseRecorder{a}
	p.cond = conduit.New(p.exec)
	security.AddHunting(p.cond)
	hs, err := bridge.Load(filepath.Join(home, "machines.json"))
	if err != nil {
		hs, _ = bridge.Load(filepath.Join(home, "machines-new.json"))
	}
	p.hosts = hs
	p.bridge = bridgeui.New(bridgeui.Options{Hosts: hs, Exec: p.exec, Record: caseRecorder{a}})
	return p
}

// packItems are the siblings' places on the home list.
func (p *packs) items() []mint.HomeItem {
	a := p.a
	look := lookoutui.Entries(p.look)
	bridges := p.bridge.Entries()
	harden := wardenui.Entries(wardenui.Options{Exec: p.exec, Record: caseRecorder{a}, Program: p.program, GuardDir: filepath.Join(p.home, "guards")})
	out := []mint.HomeItem{
		{Icon: "?", Label: "What's wrong", Desc: "Has someone got in? What can others reach? Start from what you notice", Open: look[1].Open},
		{Icon: "⌕", Label: "Threats", Desc: "Failed logins, who logged in, administrator commands: step by step", Open: p.huntScreen},
		{Icon: "◉", Label: "Health", Desc: "How this machine is doing, kept up to date", Open: look[0].Open},
		{Icon: "⇄", Label: "Machines", Desc: "The machines this work touches: check, connect, tunnel", Open: bridges[0].Open},
		{Icon: "◎", Label: "Keys", Desc: "Your ssh keys and fingerprints", Open: bridges[1].Open},
		{Icon: "⛨", Label: "Hardening", Desc: "Accounts, permissions, firewall and ssh, with a lockout guard", Open: harden[0].Open},
	}
	return out
}

// huntScreen lists cairn's ready-made hunts and an empty one.
func (p *packs) huntScreen() *mint.Screen {
	var rows []mint.Row
	rows = append(rows, layouts.Paragraphs([]string{"Each hunt is a chain of steps that narrows the logs down to what matters, and shows how many lines each step keeps. Change any step, or start from nothing. Hunting only reads."}, 0.9)...)
	rows = append(rows, mint.Spacer())
	for _, h := range security.Hunts() {
		h := h
		rows = append(rows, mint.Action(mint.ActionOpts{ID: "hunt-" + h.Chain.Name, Label: h.Title, Get: func() string { return h.Plain },
			OnActivate: func(c *mint.Ctx) { c.Push(p.huntBuilder(h.Chain)) }}))
	}
	rows = append(rows, mint.Action(mint.ActionOpts{ID: "hunt-new", Label: "Start from nothing", OnActivate: func(c *mint.Ctx) {
		c.Push(p.huntBuilder(conduit.Chain{}))
	}}))
	return &mint.Screen{Icon: "⌕", Title: "Threats", Sections: []mint.Section{{Rows: rows}}}
}

func (p *packs) huntBuilder(ch conduit.Chain) *mint.Screen {
	return conduitui.Builder(p.cond, conduitui.Options{Start: ch, Doer: action.Doer{Exec: p.exec, Record: caseRecorder{p.a}}})
}

var hostSafe = regexp.MustCompile(`[^a-z0-9._-]+`)

// saveMachine saves a value from a result as a Bridge machine, after
// checking it against the case's scope.
func (p *packs) saveMachine(c *mint.Ctx, v values.Value) {
	a := p.a
	host := v.HostText()
	if host == "" {
		c.ToastWarn("That is not a machine")
		return
	}
	verdict := scope.Check(a.Rules(), v)
	if verdict.Status == scope.OutScope && !c.Confirm("Outside your scope", host+" is outside this case's scope. Save it as a machine anyway?") {
		return
	}
	name := strings.Trim(hostSafe.ReplaceAllString(strings.ToLower(host), "-"), "-.")
	if len(name) > 60 {
		name = name[:60]
	}
	if _, exists := p.hosts.Get(name); exists {
		c.Toast(name + " is already a saved machine")
		return
	}
	user, ok := c.Prompt("Save "+host+" as a machine", "The user to log in as (empty: the same as here)", "")
	if !ok {
		return
	}
	h := bridge.Host{Name: name, Address: host, User: strings.TrimSpace(user), Notes: "Saved from case " + a.Case().Name + " on " + time.Now().Format("2 Jan 2006")}
	if v.Kind == values.Endpoint {
		h.Port = v.Port()
	}
	if err := p.hosts.Put(h); err != nil {
		c.ToastError(err.Error())
		return
	}
	if err := p.hosts.Save(); err != nil {
		c.ToastError(err.Error())
		return
	}
	c.Toast(fmt.Sprintf("Saved %s; open Machines to connect or tunnel", name))
}

// offers are what the defender pages can do with a value from a result
// row.
func (p *packs) offers(o values.Value) []ui.Offer {
	out := []ui.Offer{{Label: "Hunt for it in the logs   " + o.Text, Do: func(c *mint.Ctx) { c.Push(p.huntBuilder(security.HuntFor(o.Text))) }}}
	if o.HostText() != "" {
		out = append(out, ui.Offer{Label: "Save as a machine (connect, tunnel, copy)   " + o.HostText(), Do: func(c *mint.Ctx) { p.saveMachine(c, o) }})
	}
	return out
}
