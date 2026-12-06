package gate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CurtisD4q/min-base/values"
	"github.com/CurtisD4q/min-tools/scope"

	"github.com/CurtisD4q/cairn/internal/store"
)

func found(argv ...string) string {
	var s []string
	f := Targets(argv)
	for _, t := range f.Targets {
		if t.span() {
			s = append(s, "span:"+t.Lo.String()+"-"+t.Hi.String())
			continue
		}
		s = append(s, string(t.Value.Kind)+":"+t.Value.Text)
	}
	for _, u := range f.Unknown {
		s = append(s, "unknown:"+filepath.Base(u))
	}
	return strings.Join(s, " ")
}

func TestTargetsInACommand(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "notes.txt")
	os.WriteFile(local, nil, 0o600)
	list := filepath.Join(dir, "targets")
	os.WriteFile(list, []byte("10.0.0.5 # the web server\nexample.lab.test\n192.168.1.*\n"), 0o600)
	// A file in the working folder named like an address.
	back, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(back)
	addrFile := "10.9.9.9"
	os.WriteFile(addrFile, nil, 0o600)
	bad := filepath.Join(dir, "bad")
	os.WriteFile(bad, []byte("10.0.0.5\n10.0.0.300\n"), 0o600)
	for _, c := range []struct {
		argv []string
		want string
	}{
		{[]string{"nmap", "-sV", "-p", "22", "10.0.0.5"}, "ip:10.0.0.5"},
		{[]string{"nmap", "10.0.0.0/24"}, "range:10.0.0.0/24"},
		{[]string{"curl", "-sI", "https://example.lab.test/x"}, "url:https://example.lab.test/x"},
		{[]string{"ssh", "alice@10.20.0.5"}, "ip:10.20.0.5"},
		{[]string{"rsync", "-a", local, "backup@10.1.2.3:/srv/"}, "ip:10.1.2.3"},
		{[]string{"nmap", "--exclude=10.0.0.9", "10.0.0.5"}, "ip:10.0.0.9 ip:10.0.0.5"},
		{[]string{"tar", "-cf", local}, ""},
		// A file can stand in for a name, never for an address.
		{[]string{"nmap", addrFile}, "ip:10.9.9.9"},
		// The forms that used to pass unseen.
		{[]string{"nmap", "-iL", list}, "ip:10.0.0.5 domain:example.lab.test span:192.168.1.0-192.168.1.255"},
		{[]string{"nmap", "-iL", bad}, "ip:10.0.0.5 unknown:10.0.0.300"},
		{[]string{"nmap", "-iL", filepath.Join(dir, "missing")}, "unknown:missing"},
		{[]string{"nmap", "192.168.1.*"}, "span:192.168.1.0-192.168.1.255"},
		{[]string{"nmap", "10.0.0.5,9"}, "span:10.0.0.5-10.0.0.9"},
		{[]string{"nmap", "10.0.0-3.1-50"}, "span:10.0.0.1-10.0.3.50"},
		{[]string{"nmap", "134744072"}, "ip:8.8.8.8"},
		{[]string{"ping", "0x08080808"}, "ip:8.8.8.8"},
		{[]string{"curl", "-xhttp://proxy.example.com:3128", "http://127.0.0.1/"}, "url:http://proxy.example.com:3128 url:http://127.0.0.1/"},
		{[]string{"nmap", "10.0.0.256"}, "unknown:10.0.0.256"},
		// Ports, counts and timeouts are not addresses.
		{[]string{"nmap", "-p", "8080", "--max-retries", "3", "-T4", "10.0.0.5"}, "ip:10.0.0.5"},
		{[]string{"curl", "-m", "2.5", "http://10.0.0.5/"}, "url:http://10.0.0.5/"},
	} {
		if g := found(c.argv...); g != c.want {
			t.Errorf("%q: got %q, want %q", c.argv, g, c.want)
		}
	}
}

type log struct {
	rules []string
	lines []store.Entry
	fail  bool
}

func (l *log) gate() *Gate {
	return &Gate{Rules: func() []string { return l.rules }, Record: func(e store.Entry) error {
		if l.fail {
			return errors.New("disk full")
		}
		l.lines = append(l.lines, e)
		return nil
	}}
}

func TestANetworkProgramMustNameTargetsInScope(t *testing.T) {
	l := &log{rules: []string{"10.0.0.0/24", "*.lab.test"}}
	g := l.gate()
	dir := t.TempDir()
	list := filepath.Join(dir, "targets")
	os.WriteFile(list, []byte("10.0.0.5\n8.8.8.8\n"), 0o600)
	for _, c := range []struct {
		argv []string
		ok   bool
		why  string
	}{
		{[]string{"nmap", "10.0.0.5"}, true, ""},
		{[]string{"nmap", "10.0.0.1-50"}, true, ""},
		{[]string{"nmap", "10.0.0.*"}, true, ""},
		{[]string{"nmap", "--version"}, true, ""},
		{[]string{"nmap"}, true, ""},
		{[]string{"nmap", "192.168.1.*"}, false, "outside this case's scope"},
		{[]string{"nmap", "10.0.0.5,9", "10.0.1.5,9"}, false, "10.0.1.5,9 is outside"},
		{[]string{"nmap", "10.0.0-1.5"}, false, "outside"},
		{[]string{"nmap", "134744072"}, false, "134744072 is outside"},
		{[]string{"nmap", "-iL", list}, false, "8.8.8.8 is outside"},
		{[]string{"nmap", "-iL", "/tmp/no-such-list"}, false, "cannot tell which machines"},
		{[]string{"nmap", "-sn", "-PE"}, false, "could not see which machine"},
		{[]string{"curl", "-xhttp://proxy.example.com:3128", "http://10.0.0.5/"}, false, "proxy.example.com:3128 is outside"},
		{[]string{"curl", "-o", "out.html", "http://10.0.0.5/"}, false, "write it as ./out.html"},
		{[]string{"curl", "-o", "./out.html", "http://10.0.0.5/"}, true, ""},
	} {
		_, err := g.Begin(Request{Tool: "Nmap", Argv: c.argv, Network: true})
		var r *Refusal
		switch {
		case c.ok && err != nil:
			t.Errorf("%q was refused: %v", c.argv, err)
		case !c.ok && !errors.As(err, &r):
			t.Errorf("%q was let through", c.argv)
		case !c.ok && !strings.Contains(err.Error(), c.why):
			t.Errorf("%q: %q does not say %q", c.argv, err, c.why)
		}
	}
	// Every refusal is in the log, and nothing refused has a started line.
	for _, e := range l.lines {
		if strings.HasPrefix(e.Scope, "refused") == e.Started {
			t.Errorf("%+v", e)
		}
	}
	// With no scope, a command at a target is refused; so is one cairn
	// cannot read.
	l.rules = nil
	if _, err := g.Begin(Request{Tool: "Nmap", Argv: []string{"nmap", "10.0.0.5"}, Network: true}); err == nil || !strings.Contains(err.Error(), "no scope yet") {
		t.Errorf("no scope: %v", err)
	}
	// A program that reaches no other machine is written down, not judged.
	if _, err := g.Begin(Request{Tool: "df", Argv: []string{"df", "10.9.9.9"}}); err != nil {
		t.Errorf("df was judged: %v", err)
	}
}

func TestOverrideIsWrittenDown(t *testing.T) {
	l := &log{rules: []string{"10.0.0.0/24"}}
	run, err := l.gate().Begin(Request{Tool: "Nmap", Argv: []string{"nmap", "8.8.8.8"}, Network: true, Override: true})
	if err != nil {
		t.Fatal(err)
	}
	if e := l.lines[0]; !e.Override || !e.Started || e.Scope != scope.OutScope.String() || e.Target != "8.8.8.8" {
		t.Errorf("%+v", e)
	}
	if err := l.gate().End(run, Outcome{Exit: 1, Output: "x.out", SHA256: "abc"}); err != nil {
		t.Fatal(err)
	}
	if e := l.lines[1]; e.Started || e.Run != l.lines[0].Run || e.Exit != 1 || !e.Override || e.SHA256 != "abc" {
		t.Errorf("%+v", e)
	}
}

func TestAKnownTargetIsJudgedAgain(t *testing.T) {
	l := &log{rules: []string{"10.0.0.0/24"}}
	out, _ := values.Parse("http://8.8.8.8/")
	_, err := l.gate().Begin(Request{Tool: "curl", Argv: []string{"curl", "--url", out.Text}, Target: &out})
	var r *Refusal
	if !errors.As(err, &r) || r.Status != scope.OutScope {
		t.Fatalf("a step outside the scope was let through: %v", err)
	}
	if _, err := l.gate().Begin(Request{Tool: "dig", Argv: []string{"dig", "example.com"}, Unchecked: true}); err != nil {
		t.Fatal(err)
	}
	if e := l.lines[len(l.lines)-1]; e.Scope != "not checked" {
		t.Errorf("%+v", e)
	}
}

func TestNothingRunsThatCannotBeWrittenDown(t *testing.T) {
	l := &log{rules: []string{"10.0.0.0/24"}, fail: true}
	if _, err := l.gate().Begin(Request{Tool: "Nmap", Argv: []string{"nmap", "10.0.0.5"}, Network: true}); !errors.Is(err, ErrLog) {
		t.Fatalf("%v", err)
	}
}

func TestSecretsStayOutOfTheLog(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"hydra -l admin --password hunter2 10.0.0.5", "hydra -l admin --password •••••• 10.0.0.5"},
		{"tool --token=abc123 x", "tool --token=•••••• x"},
		{"curl -u alice:hunter2 http://10.0.0.5/", "curl -u alice:•••••• http://10.0.0.5/"},
		{"curl http://alice:hunter2@10.0.0.5/x", "curl http://alice:••••••@10.0.0.5/x"},
		{"mysql -p hunter2 -h 10.0.0.5", "mysql -p •••••• -h 10.0.0.5"},
		{"nmap -p 22 10.0.0.5", "nmap -p 22 10.0.0.5"},
	} {
		var flags []string
		if strings.HasPrefix(c.in, "mysql") {
			flags = []string{"-p"}
		}
		if got := strings.Join(Mask(strings.Fields(c.in), flags), " "); got != c.want {
			t.Errorf("%q: got %q", c.in, got)
		}
	}
	// -u is curl's user:password. In another program it may be a target,
	// which must stay readable and be judged.
	if got := strings.Join(Mask([]string{"nuclei", "-u", "evil.example:443"}, nil), " "); got != "nuclei -u evil.example:443" {
		t.Errorf("%q", got)
	}
	nl := &log{rules: []string{"10.0.0.0/24"}}
	if _, err := nl.gate().Begin(Request{Tool: "nuclei", Argv: []string{"nuclei", "-u", "evil.example:443", "-u", "10.0.0.5"}, Network: true}); err == nil {
		t.Error("a target after -u was passed over")
	}
	got := Mask([]string{"curl", "-H", "Authorization: Bearer abc", "http://10.0.0.5/"}, nil)
	if got[2] != "Authorization: ••••••" {
		t.Errorf("%q", got)
	}
	// A secret is not read as a machine either, in scope or refused.
	l := &log{rules: []string{"10.0.0.0/24"}}
	for _, argv := range [][]string{
		{"curl", "-u", "alice:hunter2", "http://10.0.0.5/"},
		{"curl", "http://alice:hunter2@10.0.0.5/"},
		{"hydra", "--password", "hunter2", "10.0.0.5"},
		{"hydra", "--password=hunter2", "8.8.8.8"},
		{"curl", "http://alice:hunter2@8.8.8.8/"},
	} {
		_, err := l.gate().Begin(Request{Tool: argv[0], Argv: argv, Network: true})
		if want := strings.Contains(strings.Join(argv, " "), "8.8.8.8"); (err != nil) != want {
			t.Errorf("%q: %v", argv, err)
		}
	}
	for _, e := range l.lines {
		if s := fmt.Sprintf("%+v", e); strings.Contains(s, "hunter2") {
			t.Errorf("the log holds the password: %s", s)
		}
	}
}

// A program cairn knows nothing about is held to the machines it names,
// and its ordinary words are not taken for machines.
func TestAnUnknownProgramIsHeldToWhatItNames(t *testing.T) {
	l := &log{rules: []string{"10.0.0.0/24", "*.lab.test"}}
	// A script that is here is a file, not a machine.
	back, _ := os.Getwd()
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(back)
	os.WriteFile("exploit.py", nil, 0o600)
	for _, c := range []struct {
		argv []string
		ok   bool
	}{
		{[]string{"grep", "-r", "error", "."}, true},
		{[]string{"python3", "exploit.py", "--target", "10.0.0.5"}, true},
		{[]string{"python3", "exploit.py", "web.lab.test"}, true},
		{[]string{"python3", "exploit.py", "8.8.8.8"}, false},
		{[]string{"./scan", "http://example.com/"}, false},
		{[]string{"./scan", "192.168.1.*"}, false},
	} {
		_, err := l.gate().Begin(Request{Tool: c.argv[0], Argv: c.argv, Named: true})
		if (err == nil) != c.ok {
			t.Errorf("%q: %v", c.argv, err)
		}
	}
}
