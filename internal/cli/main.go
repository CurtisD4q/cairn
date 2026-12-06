package cli

import (
	"fmt"
	"os"

	"github.com/CurtisD4q/min-base/selfinstall"
	"github.com/CurtisD4q/min-tools/audit"

	"github.com/CurtisD4q/cairn/internal/guard"
	"github.com/CurtisD4q/cairn/internal/private"
	"github.com/CurtisD4q/cairn/internal/store"
	"github.com/CurtisD4q/cairn/internal/ui"
)

// Program is one command built from cairn: cairn itself, or cairn with
// more pages added (cairn-defend).
type Program struct {
	// Name is the command's name, as it is installed.
	Name string
	// Before, when set, is given the arguments first, and reports whether
	// it dealt with them (a helper call the program makes to itself).
	Before func(args []string) bool
	// Attach, when set, adds pages to the app before it opens.
	Attach func(*ui.App)
}

// Main is the whole command: it does not return.
func Main(p Program) {
	// The network guard runs cairn again as its own helper: that call is
	// nothing but the guard, and must not open a store or a screen.
	if guard.IsCall(os.Args[1:]) {
		os.Exit(guard.Main(os.Args[1:]))
	}
	// Started under another program's name, as its stand-in (see
	// guard.Shims): guard that program, or be it.
	if guard.IsShim(os.Args[0]) {
		os.Exit(guard.ShimMain(os.Args))
	}
	// `cairn install` puts this program on the PATH, with cairn.el beside
	// it; `cairn uninstall` takes them off again.
	if ok, code := selfinstall.Handle(selfinstall.Program{Name: p.Name, Files: []string{"emacs/cairn.el"},
		After: "For Emacs, add to your init file: (load \"{data}/cairn.el\")"}, os.Args[1:], os.Stdout, os.Stderr); ok {
		os.Exit(code)
	}
	// A guarded change (Hardening, when it is built in) runs cairn again
	// in the background to put things back if the change cuts the person
	// off.
	if p.Before != nil && p.Before(os.Args[1:]) {
		return
	}
	// From here on, what cairn and the programs it starts write is the
	// user's alone: new files are private by default, and scratch files go
	// to a private folder, not the shared /tmp.
	private.Lock()
	st, err := store.Open("")
	if err != nil {
		fmt.Fprintln(os.Stderr, "cairn:", err)
		os.Exit(1)
	}
	os.Exit(serve(st, p))
}

func serve(st *store.Store, p Program) int {
	if _, cleanup, err := private.Temp(store.Dir()); err == nil {
		defer cleanup()
	} else {
		// Not fatal, but not silent: scratch files will go to the
		// system's shared temporary folder.
		fmt.Fprintln(os.Stderr, "cairn: no private folder for scratch files could be made, so the system's is used:", err)
	}
	// cairn audit verify|head|path [CASE]: check that a case's log has not
	// been changed, or print its head to keep somewhere else.
	if len(os.Args) > 1 && os.Args[1] == "audit" {
		return auditCommand(st, os.Args[2:])
	}
	// cairn run -- COMMAND: any command, from the person's own shell,
	// through the same gate and into the same log as the screens.
	if len(os.Args) > 1 && os.Args[1] == "run" {
		self, _ := os.Executable()
		return Run(st, os.Args[2:], Streams{In: os.Stdin, Out: os.Stdout, Err: os.Stderr, Self: self})
	}
	a, err := ui.New(st)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cairn:", err)
		return 1
	}
	if self, err := os.Executable(); err == nil {
		a.EnableGuard(self)
	}
	if p.Attach != nil {
		p.Attach(a)
	}
	// With no arguments cairn opens on its launch menu.
	a.Run()
	return 0
}

func auditCommand(st *store.Store, args []string) int {
	if len(args) == 0 || (args[0] != "verify" && args[0] != "head" && args[0] != "path") || len(args) > 2 {
		fmt.Fprintln(os.Stderr, "usage: cairn audit verify | head | path [CASE]\n\nWith no CASE, the case that is open. A case's report (in Case) is how its log is sent on.")
		return 2
	}
	name := st.Current()
	if len(args) == 2 {
		name = args[1]
	}
	if name == "" {
		fmt.Fprintln(os.Stderr, "cairn: no case has been opened yet, so there is no log to check.")
		return 1
	}
	path, err := st.LogPath(name)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cairn:", err)
		return 1
	}
	code := audit.Run("cairn", path, args[:1], os.Stdout, os.Stderr)
	if args[0] != "verify" || code != 0 {
		return code
	}
	// The chain holds, so the hashes in it can be trusted: check each
	// saved output against the hash its log line carries.
	checked, bad, err := st.VerifyEvidence(name)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cairn:", err)
		return 1
	}
	for _, b := range bad {
		fmt.Fprintln(os.Stdout, "Saved output", b)
	}
	if len(bad) > 0 {
		return 1
	}
	if checked > 0 {
		fmt.Fprintf(os.Stdout, "Saved outputs match their hashes: %d.\n", checked)
	}
	return 0
}
