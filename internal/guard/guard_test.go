//go:build linux && (amd64 || arm64)

package guard

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The test program stands in for cairn: run again as the guard's helper,
// it is the guard.
func TestMain(m *testing.M) {
	if IsCall(os.Args[1:]) {
		os.Exit(Main(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// serverOn starts a web server on a loopback address of its own.
func serverOn(t *testing.T, ip string, hits *int) string {
	t.Helper()
	l, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Skipf("cannot listen on %s: %v", ip, err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { *hits++ }))
	srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return srv.URL
}

func guarded(t *testing.T, p Policy, argv ...string) (string, Report, error) {
	t.Helper()
	if ok, why := Supported(); !ok {
		t.Skip(why)
	}
	t.Setenv("TMPDIR", t.TempDir())
	wrapped, report, ok, why := Wrap(os.Args[0], argv, p)
	if !ok {
		t.Fatal(why)
	}
	out, err := exec.Command(wrapped[0], wrapped[1:]...).CombinedOutput()
	rep := report()
	if !rep.On && rep.Why != "the command was not found" {
		t.Skipf("the guard could not start here: %s", rep.Why)
	}
	return string(out), rep, err
}

// What is in scope is reached; what is not is refused at the connection,
// with nothing sent, and the report says what was refused.
func TestOnlyTheScopeIsReached(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	var in, out int
	inside := serverOn(t, "127.0.0.1", &in)
	outside := serverOn(t, "127.0.0.2", &out)
	p := Policy{Rules: []string{"127.0.0.1"}}

	if text, rep, err := guarded(t, p, "curl", "-sS", "-m", "5", inside); err != nil || in != 1 || len(rep.Blocked) != 0 || rep.Allowed == 0 {
		t.Fatalf("in scope: %v %+v\n%s", err, rep, text)
	}
	text, rep, err := guarded(t, p, "curl", "-sS", "-m", "5", outside)
	if err == nil || out != 0 {
		t.Fatalf("outside the scope was reached (%d requests): %s", out, text)
	}
	if want := strings.TrimPrefix(outside, "http://"); len(rep.Blocked) != 1 || rep.Blocked[0] != want {
		t.Errorf("blocked %v, want %s", rep.Blocked, want)
	}
	if !strings.Contains(text, "the guard blocked") {
		t.Errorf("the person was not told: %s", text)
	}

	// What the command line cannot show: a program started by the command,
	// and a datagram with its address on the send.
	text, rep, _ = guarded(t, p, "sh", "-c", "curl -sS -m 5 "+outside+"; curl -sS -m 5 "+inside)
	if out != 0 || in != 2 || len(rep.Blocked) != 1 {
		t.Errorf("a program inside a script: in=%d out=%d %+v\n%s", in, out, rep, text)
	}
}

// A name the run was let through for is reached by its address.
func TestANameLetThroughIsReached(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	var hits int
	url := serverOn(t, "127.0.0.1", &hits)
	byName := strings.Replace(url, "127.0.0.1", "localhost", 1)
	// No address rule covers it: only the name does.
	if text, rep, err := guarded(t, Policy{Rules: []string{"10.0.0.0/24"}, Hosts: []string{"localhost"}}, "curl", "-sS", "-4", "-m", "5", byName); err != nil || hits != 1 {
		t.Fatalf("%v %+v\n%s", err, rep, text)
	}
	if text, _, err := guarded(t, Policy{Rules: []string{"10.0.0.0/24"}}, "curl", "-sS", "-4", "-m", "5", byName); err == nil || hits != 1 {
		t.Fatalf("reached without the name being let through: %s", text)
	}
}

// The command's own result comes back unchanged.
func TestTheCommandIsOtherwiseUntouched(t *testing.T) {
	text, rep, err := guarded(t, Policy{}, "sh", "-c", "echo hello; exit 7")
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 7 || strings.TrimSpace(text) != "hello" || !rep.On {
		t.Fatalf("%v %q %+v", err, text, rep)
	}
	if _, _, err := guarded(t, Policy{}, "/no/such/program"); err == nil {
		t.Fatal("a missing program reported success")
	}
}

func TestTheFilterIsWellFormed(t *testing.T) {
	f := filter()
	for i, ins := range f {
		// Every jump lands inside the program.
		if ins.code == bpfJeq || ins.code == bpfJge {
			if i+1+int(ins.jt) >= len(f) || i+1+int(ins.jf) >= len(f) {
				t.Errorf("instruction %d jumps out of the program", i)
			}
		}
	}
	if last := f[len(f)-1]; last.code != bpfRet {
		t.Error("the program does not end in a return")
	}
}

// A link-layer socket cannot be made under the guard: frames written to
// one carry no address to judge.
func TestNoLinkLayerSockets(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	text, _, _ := guarded(t, Policy{}, "python3", "-c", `
import socket
try:
    socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    print("made")
except OSError as e:
    print("refused", e.errno)
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); print("ordinary ok")
`)
	if !strings.Contains(text, "refused 1") || !strings.Contains(text, "ordinary ok") {
		t.Errorf("%s", text)
	}
}

// A program installed with privileges of its own is not put under the
// guard, which would take them away and break it.
func TestAPrivilegedProgramIsNotWrapped(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root loses nothing under the guard")
	}
	dir := t.TempDir()
	prog := dir + "/tool"
	os.WriteFile(prog, []byte("#!/bin/sh\n"), 0o755)
	if err := os.Chmod(prog, 0o755|os.ModeSetuid); err != nil {
		t.Skip(err)
	}
	if _, _, ok, why := Wrap(os.Args[0], []string{prog}, Policy{}); ok || !strings.Contains(why, "privileges of its own") {
		t.Errorf("ok=%v why=%q", ok, why)
	}
}
