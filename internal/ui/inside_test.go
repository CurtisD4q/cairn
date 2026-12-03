package ui

import (
	"errors"
	"github.com/CurtisD4q/cairn/internal/store"
	"github.com/CurtisD4q/cairn/internal/tools"
	"github.com/CurtisD4q/pmin-tools/scope"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appkit "github.com/CurtisD4q/pmin-wrap/v2/appkit"
	"github.com/CurtisD4q/pmin-wrap/v2/spec"
)

func TestTargetsInACommand(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "notes.txt")
	os.WriteFile(local, nil, 0o600)
	got := func(argv ...string) string {
		var s []string
		for _, v := range targetsIn(argv) {
			s = append(s, string(v.Kind)+":"+v.Text)
		}
		return strings.Join(s, " ")
	}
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
	} {
		if g := got(c.argv...); g != c.want {
			t.Errorf("%q: got %q, want %q", c.argv, g, c.want)
		}
	}
}

func TestOnlyProgramsThatReachOtherMachinesAreChecked(t *testing.T) {
	if !sendsTraffic(spec.ToolSpec{Name: "curl"}) || !sendsTraffic(spec.ToolSpec{Name: "nmap", ArchetypeID: "probe"}) {
		t.Error("curl and nmap reach other machines")
	}
	if sendsTraffic(spec.ToolSpec{Name: "tar", ArchetypeID: "convert"}) || sendsTraffic(spec.ToolSpec{Name: "df", ArchetypeID: "list"}) {
		t.Error("tar and df do not")
	}
}

func TestGuardKeepsProgramsInScope(t *testing.T) {
	a, _ := newApp(t)
	nmap := spec.ToolSpec{Name: "nmap", ArchetypeID: "probe"}
	guard := a.hooksFor(nmap).Guard
	// df reaches no other machine, so its targets are not checked; its
	// run is still written down before it starts.
	if err := a.hooksFor(spec.ToolSpec{Name: "df", ArchetypeID: "list"}).Guard([]string{"df", "10.9.9.9"}); err != nil {
		t.Errorf("df was checked against the scope: %v", err)
	}
	if err := guard([]string{"nmap", "10.0.0.5"}); err == nil || !strings.Contains(err.Error(), "no scope yet") {
		t.Errorf("no scope: %v", err)
	}
	if err := a.AddScope("10.0.0.0/24"); err != nil {
		t.Fatal(err)
	}
	if err := guard([]string{"nmap", "-p", "22", "10.0.0.5"}); err != nil {
		t.Errorf("in scope was refused: %v", err)
	}
	err := guard([]string{"nmap", "10.0.0.5", "192.168.1.1"})
	if err == nil || !strings.Contains(err.Error(), "192.168.1.1 is outside") {
		t.Errorf("out of scope: %v", err)
	}
	if err := guard([]string{"nmap", "--version"}); err != nil {
		t.Errorf("no target named: %v", err)
	}
	// Refusals are in the audit log.
	var refused int
	for _, e := range a.entries() {
		if strings.HasPrefix(e.Scope, "refused") {
			refused++
		}
	}
	if refused != 2 {
		t.Errorf("%d refusals logged, want 2", refused)
	}
}

func TestRunsInsideCairnAreLoggedAndGuarded(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	a, _ := newApp(t)
	if err := a.AddScope("127.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	tool := a.toolApp(spec.ToolSpec{Name: "ping", ArchetypeID: "probe"})
	if tool != a.toolApp(spec.ToolSpec{Name: "ping"}) {
		t.Error("a program's interface should be kept while cairn runs")
	}
	tool.Target = "192.168.77.1"
	if _, err := tool.StartJob(); !errors.Is(err, appkit.ErrRefused) {
		t.Fatalf("out of scope should be refused: %v", err)
	}
	tool.Hooks.Ran(appkit.Ran{Argv: []string{"ping", "-c", "1", "127.0.0.1"}, Started: time.Now(), Exit: 0})
	ents := a.entries()
	last := ents[len(ents)-1]
	if last.Tool != "ping" || last.Target != "127.0.0.1" || last.Scope != "in scope" || !strings.Contains(last.Argv[0], "ping -c 1 127.0.0.1") {
		t.Errorf("logged %+v", last)
	}
	a.closeInside()
}

// Every run is written to the log before it starts, and tied to the line
// with its result; a run the log cannot take is not started.
func TestRunsAreWrittenDownBeforeTheyStart(t *testing.T) {
	a, st := newApp(t)
	if err := a.AddScope("10.0.0.0/24"); err != nil {
		t.Fatal(err)
	}
	h := a.hooksFor(spec.ToolSpec{Name: "nmap", ArchetypeID: "probe"})
	argv := []string{"nmap", "10.0.0.5"}
	if err := h.Guard(argv); err != nil {
		t.Fatal(err)
	}
	name, _, _, _, _ := a.snapshot()
	disk, _ := st.Entries(name)
	if n := len(disk); n == 0 || !disk[n-1].Started || disk[n-1].Run == "" || disk[n-1].Target != "10.0.0.5" {
		t.Fatalf("no line before the run: %+v", disk)
	}
	// Cut off here, the log shows a run with no result.
	if es := a.shown(); !es[len(es)-1].Started || !strings.Contains(resultOf(es[len(es)-1]), "no result") {
		t.Fatalf("%+v", es)
	}
	h.Ran(appkit.Ran{Argv: argv, Started: time.Now(), Exit: 0, Seconds: 1})
	raw, es := a.entries(), a.shown()
	if len(raw) != 2 || raw[0].Run != raw[1].Run || raw[1].Started {
		t.Fatalf("want a started line and its result, tied by Run: %+v", raw)
	}
	if len(es) != 1 || es[0].Started {
		t.Fatalf("the log should show one line for the run: %+v", es)
	}

	// The log becomes a folder: nothing can be appended, so nothing runs.
	log := st.Path(name) + ".log.jsonl"
	os.Remove(log)
	if err := os.Mkdir(log, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := h.Guard(argv); err == nil || !strings.Contains(err.Error(), "audit log") {
		t.Fatalf("a run started with no line in the log: %v", err)
	}
	if _, err := a.begin(store.Entry{Tool: "x"}); err == nil {
		t.Fatal("begin must fail when the log cannot be written")
	}
}

// A tool run from the Workbench is written down before it starts too.
func TestAToolRunIsWrittenDownBeforeItStarts(t *testing.T) {
	a, st := newApp(t)
	s := &session{a: a, t: tools.Ss(), opts: tools.Ss().Defaults()}
	in, err := s.input()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.launch(in, scope.Verdict{}); err != nil {
		t.Fatal(err)
	}
	name, _, _, _, _ := a.snapshot()
	disk, _ := st.Entries(name)
	if len(disk) != 1 || !disk[0].Started || disk[0].Tool != "ss" {
		t.Fatalf("no line before the run: %+v", disk)
	}
	for i := 0; i < 200 && !s.fin; i++ {
		s.poll()
		time.Sleep(20 * time.Millisecond)
	}
	if es := a.shown(); !s.fin || len(es) != 1 || es[0].Started || es[0].Run != disk[0].Run {
		t.Fatalf("fin=%v shown=%+v", s.fin, es)
	}

	log := st.Path(name) + ".log.jsonl"
	os.Remove(log)
	os.Mkdir(log, 0o700)
	s2 := &session{a: a, t: tools.Ss(), opts: tools.Ss().Defaults()}
	if err := s2.launch(in, scope.Verdict{}); err == nil || s2.job != nil {
		t.Fatal("a run started with no line in the log")
	}
}
