// Command cairn is a terminal workbench for security work: one place to keep
// a case, check scope, run the usual tools, and send what one finds to the
// next.
package main

import (
	"fmt"
	"github.com/CurtisD4q/min-tools/audit"
	"os"

	"github.com/CurtisD4q/min-base/selfinstall"

	"github.com/CurtisD4q/cairn/internal/cli"
	"github.com/CurtisD4q/cairn/internal/private"
	"github.com/CurtisD4q/cairn/internal/store"
	"github.com/CurtisD4q/cairn/internal/ui"
)

func main() {
	// `cairn install` puts this program on the PATH, with cairn.el beside
	// it; `cairn uninstall` takes them off again.
	if ok, code := selfinstall.Handle(selfinstall.Program{Name: "cairn", Files: []string{"emacs/cairn.el"},
		After: "For Emacs, add to your init file: (load \"{data}/cairn.el\")"}, os.Args[1:], os.Stdout, os.Stderr); ok {
		os.Exit(code)
	}
	// A guarded change (Hardening, when it is built in) runs cairn again
	// in the background to put things back if the change cuts the person
	// off.
	if handleGuard(os.Args[1:]) {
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
	os.Exit(run(st))
}

func run(st *store.Store) int {
	if _, cleanup, err := private.Temp(store.Dir()); err == nil {
		defer cleanup()
	}
	// cairn audit verify|head|path [CASE]: check that a case's log has not
	// been changed, or print its head to keep somewhere else.
	if len(os.Args) > 1 && os.Args[1] == "audit" {
		return auditCommand(st, os.Args[2:])
	}
	// cairn run -- COMMAND: any command, from the person's own shell,
	// through the same gate and into the same log as the screens.
	if len(os.Args) > 1 && os.Args[1] == "run" {
		return cli.Run(st, os.Args[2:], cli.Streams{In: os.Stdin, Out: os.Stdout, Err: os.Stderr})
	}
	a, err := ui.New(st)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cairn:", err)
		return 1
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
	return audit.Run("cairn", path, args[:1], os.Stdout, os.Stderr)
}
