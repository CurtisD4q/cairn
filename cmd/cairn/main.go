// Command cairn is a terminal workbench for security work: one place to keep
// a case, check scope, run the usual tools, and send what one finds to the
// next.
package main

import (
	"fmt"
	"github.com/CurtisD4q/pmin-tools/audit"
	"os"

	"github.com/CurtisD4q/pmin-base/selfinstall"
	warden "github.com/CurtisD4q/pmin-warden"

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
	// A guarded change (Hardening) runs cairn again in the
	// background to put things back if the change cuts the person off.
	if warden.HandleArgs(os.Args[1:]) {
		return
	}
	st, err := store.Open("")
	if err != nil {
		fmt.Fprintln(os.Stderr, "cairn:", err)
		os.Exit(1)
	}
	// cairn audit verify|head|path [CASE]: check that a case's log has not
	// been changed, or print its head to keep somewhere else.
	if len(os.Args) > 1 && os.Args[1] == "audit" {
		os.Exit(auditCommand(st, os.Args[2:]))
	}
	a, err := ui.New(st)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cairn:", err)
		os.Exit(1)
	}
	// With no arguments cairn opens on its launch menu.
	a.Run()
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
