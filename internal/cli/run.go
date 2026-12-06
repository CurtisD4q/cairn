// Package cli is cairn without its screens: commands for a person's own
// shell that go through the same gate, into the same case and log.
package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/CurtisD4q/cairn/internal/gate"
	"github.com/CurtisD4q/cairn/internal/guard"
	"github.com/CurtisD4q/cairn/internal/store"
)

const runUsage = `usage: cairn run [--case NAME] [--override] [--quiet] -- COMMAND [ARGUMENT...]

Runs COMMAND from your own shell, through cairn: its targets are checked
against the case's scope, the run is written to the case's audit log before
it starts, and what it prints is kept in the case with its hash in the log.

  --case NAME   the case to use (default: the one cairn has open)
  --override    go ahead outside the scope, after typing the target to
                confirm; the log says you did
  --quiet       do not print cairn's own line when the command ends

A command cairn refuses exits with status 3 and nothing is run.
`

// Exit statuses of `cairn run` itself; otherwise it exits as COMMAND did.
const (
	exitUsage   = 2
	exitRefused = 3
	exitFailed  = 1
)

// Streams are where a command reads and writes; tests stand in for them.
type Streams struct {
	In       io.Reader
	Out, Err io.Writer
	// Confirm asks the person to type want to go ahead. Nil: the
	// terminal is asked.
	Confirm func(prompt, want string) bool
	// Self is cairn's own executable, which the network guard runs again
	// as its supervisor. Empty: no guard.
	Self string
}

// Run is `cairn run`. args are the words after "run".
func Run(st *store.Store, args []string, std Streams) int {
	caseName, override, quiet := "", false, false
	var argv []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--":
			argv = args[i+1:]
			i = len(args)
		case a == "--override":
			override = true
		case a == "--quiet":
			quiet = true
		case a == "--case" && i+1 < len(args):
			caseName = args[i+1]
			i++
		case strings.HasPrefix(a, "--case="):
			caseName = strings.TrimPrefix(a, "--case=")
		case a == "-h" || a == "--help":
			fmt.Fprint(std.Out, runUsage)
			return 0
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(std.Err, "cairn run: unknown option %s\n\n%s", a, runUsage)
			return exitUsage
		default:
			argv = args[i:]
			i = len(args)
		}
	}
	if len(argv) == 0 {
		fmt.Fprint(std.Err, runUsage)
		return exitUsage
	}
	if caseName == "" {
		caseName = st.Current()
	}
	if caseName == "" {
		fmt.Fprintln(std.Err, "cairn: no case is open. Open cairn once to make one, or name one with --case.")
		return exitFailed
	}
	c, err := st.Load(caseName)
	if err != nil {
		fmt.Fprintf(std.Err, "cairn: case %s: %v\n", caseName, err)
		return exitFailed
	}
	g := &gate.Gate{
		Rules:  func() []string { return c.Scope },
		Record: func(e store.Entry) error { return st.Append(c.Name, e) },
	}
	req := gate.Request{Tool: filepath.Base(argv[0]), Argv: argv, Network: gate.Network(argv[0]), Named: true}

	if d := g.Check(req); d.Refusal != nil && override {
		want := d.Refusal.Target
		if want == "" {
			want = "unchecked"
		}
		confirm := std.Confirm
		if confirm == nil {
			confirm = askTerminal
		}
		prompt := fmt.Sprintf("cairn: %s.\nTo go ahead anyway, type %s and press Enter (the log will say you did): ", d.Refusal.Reason, want)
		req.Override = confirm(prompt, want)
	}

	run, err := g.Begin(req)
	var refused *gate.Refusal
	switch {
	case errors.As(err, &refused):
		msg := refused.Reason
		if !strings.HasPrefix(msg, "cairn ") {
			msg = "cairn: " + msg
		}
		fmt.Fprintf(std.Err, "%s.\n", msg)
		return exitRefused
	case err != nil:
		fmt.Fprintf(std.Err, "cairn: %v\n", err)
		return exitFailed
	}

	// What the command prints goes to the terminal and into the case.
	out, errw := std.Out, std.Err
	ev, everr := st.Evidence(c.Name, run.ID)
	if everr == nil {
		out, errw = tee(std.Out, ev), tee(std.Err, ev)
	}
	// Held to the scope at the network too, whatever the command says.
	o := gate.Outcome{Findings: gate.NotCounted}
	runArgv := argv
	var guarded func() guard.Report
	if run.Confine && std.Self != "" {
		if wrapped, report, ok, why := guard.Wrap(std.Self, argv, guard.Policy{Rules: c.Scope, Hosts: run.Hosts}); ok {
			runArgv, guarded = wrapped, report
		} else {
			o.Guard = "off: " + why
			fmt.Fprintf(std.Err, "cairn: the network guard is off for this run (%s); the command line was still checked.\n", why)
		}
	}
	cmd := exec.Command(runArgv[0], runArgv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = std.In, out, errw

	// Ctrl-C is for the command, which shares the terminal: cairn stays
	// to write down how it ended. A request to stop cairn is passed on.
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sig)
	start := time.Now()
	if err := cmd.Start(); err != nil {
		o.Exit, o.Error = -1, err.Error()
	} else {
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		for waiting := true; waiting; {
			select {
			case s := <-sig:
				if s != os.Interrupt {
					cmd.Process.Signal(s)
				}
			case err := <-done:
				waiting = false
				o.Exit = cmd.ProcessState.ExitCode()
				if err != nil && o.Exit == 0 {
					o.Exit, o.Error = -1, err.Error()
				}
			}
		}
	}
	o.Seconds = time.Since(start).Seconds()
	if guarded != nil {
		rep := guarded()
		o.Guard, o.Blocked = rep.Text(), rep.Blocked
	}
	kept := ""
	if everr == nil {
		if path, sum, err := ev.Close(); err == nil && path != "" {
			o.Output, o.SHA256, kept = filepath.Base(path), sum, path
		}
	}
	if err := g.End(run, o); err != nil {
		fmt.Fprintf(std.Err, "cairn: the run ended, but its result could not be written to the audit log: %v\n", err)
	}
	if o.Exit == -1 && o.Error != "" {
		fmt.Fprintf(std.Err, "cairn: %s could not be run: %s\n", argv[0], o.Error)
		return 127
	}
	if !quiet {
		line := "cairn: written to case " + c.Name
		if o.Guard != "" {
			line += "; guard " + o.Guard
		}
		if kept != "" {
			line += "; output kept in " + kept + " (sha256 " + o.SHA256[:12] + "…)"
		}
		fmt.Fprintln(std.Err, line)
	}
	if o.Exit < 0 {
		return exitFailed
	}
	return o.Exit
}

// tee writes to the terminal first; what is kept never holds it up.
func tee(term io.Writer, keep io.Writer) io.Writer { return io.MultiWriter(term, keep) }

// askTerminal asks on the terminal itself, so the answer cannot come from
// a pipe or a script.
func askTerminal(prompt, want string) bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cairn: --override asks you to confirm, and there is no terminal to ask on.")
		return false
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt)
	line, _ := bufio.NewReader(tty).ReadString('\n')
	return strings.TrimSpace(line) == want
}
