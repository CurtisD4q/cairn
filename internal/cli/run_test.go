package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CurtisD4q/cairn/internal/store"
)

func setup(t *testing.T, rules ...string) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c, err := st.Create("acme")
	if err != nil {
		t.Fatal(err)
	}
	c.Scope = rules
	if err := st.Save(c); err != nil {
		t.Fatal(err)
	}
	st.SetCurrent("acme")
	return st
}

func run(st *store.Store, confirm func(string, string) bool, args ...string) (code int, out, errs string) {
	var o, e bytes.Buffer
	code = Run(st, args, Streams{In: strings.NewReader(""), Out: &o, Err: &e, Confirm: confirm})
	return code, o.String(), e.String()
}

func TestRunGoesThroughTheGateAndKeepsTheOutput(t *testing.T) {
	st := setup(t, "10.0.0.0/24")
	code, out, errs := run(st, nil, "--", "sh", "-c", "echo found 10.0.0.5; echo warn >&2; exit 4")
	if code != 4 || out != "found 10.0.0.5\n" || !strings.Contains(errs, "warn\n") || !strings.Contains(errs, "written to case acme") {
		t.Fatalf("code %d out %q err %q", code, out, errs)
	}
	es, _ := st.Entries("acme")
	if len(es) != 2 || !es[0].Started || es[1].Run != es[0].Run || es[1].Exit != 4 || es[1].Tool != "sh" {
		t.Fatalf("%+v", es)
	}
	// The output is in the case, private, and the log holds its hash.
	path := filepath.Join(st.Dir(), "acme.evidence", es[1].Output)
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), "found 10.0.0.5") || !strings.Contains(string(b), "warn") {
		t.Fatalf("%q %v", b, err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("output mode %v", info.Mode().Perm())
	}
	if info, _ := os.Stat(filepath.Dir(path)); info.Mode().Perm() != 0o700 {
		t.Errorf("folder mode %v", info.Mode().Perm())
	}
	if ok, err := store.CheckEvidence(path, es[1].SHA256); !ok || err != nil {
		t.Errorf("hash does not match: %v", err)
	}
	os.WriteFile(path, append(b, 'x'), 0o600)
	if ok, _ := store.CheckEvidence(path, es[1].SHA256); ok {
		t.Error("a changed file still matched")
	}
	if c, _ := st.Verify("acme"); !c.OK() {
		t.Errorf("the log's chain is broken: %v", c)
	}
}

func TestRunRefusesOutsideTheScope(t *testing.T) {
	st := setup(t, "10.0.0.0/24")
	marker := filepath.Join(t.TempDir(), "ran")
	// A program cairn knows reaches other machines: refused, not run.
	code, _, errs := run(st, nil, "--", "nmap", "8.8.8.8")
	if code != exitRefused || !strings.Contains(errs, "8.8.8.8 is outside this case's scope") {
		t.Fatalf("code %d err %q", code, errs)
	}
	// A program cairn knows nothing about is still held to the targets
	// it names.
	code, _, errs = run(st, nil, "--", "sh", "-c", "touch "+marker, "sh", "8.8.8.8")
	if code != exitRefused {
		t.Fatalf("code %d err %q", code, errs)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the refused command ran")
	}
	// One that names no machine runs.
	if code, _, errs = run(st, nil, "--quiet", "--", "true"); code != 0 || errs != "" {
		t.Fatalf("code %d err %q", code, errs)
	}
	es, _ := st.Entries("acme")
	var refused int
	for _, e := range es {
		if strings.HasPrefix(e.Scope, "refused") {
			refused++
		}
	}
	if refused != 2 {
		t.Errorf("%d refusals in the log, want 2: %+v", refused, es)
	}
}

func TestOverrideMustBeTypedAndIsWrittenDown(t *testing.T) {
	st := setup(t, "10.0.0.0/24")
	wrong := func(string, string) bool { return false }
	if code, _, _ := run(st, wrong, "--override", "--", "sh", "-c", "true", "sh", "8.8.8.8"); code != exitRefused {
		t.Fatalf("an override that was not confirmed ran: %d", code)
	}
	var asked string
	right := func(_, want string) bool { asked = want; return true }
	if code, _, errs := run(st, right, "--override", "--", "sh", "-c", "true", "sh", "8.8.8.8"); code != 0 || asked != "8.8.8.8" {
		t.Fatalf("code %d asked %q err %q", code, asked, errs)
	}
	es, _ := st.Entries("acme")
	if last := es[len(es)-1]; !last.Override || last.Scope != "out of scope" || last.Target != "8.8.8.8" {
		t.Errorf("%+v", last)
	}
}

func TestRunKeepsSecretsOutOfTheLog(t *testing.T) {
	st := setup(t, "10.0.0.0/24")
	run(st, nil, "--quiet", "--", "true", "--password", "hunter2", "10.0.0.5")
	b, _ := os.ReadFile(filepath.Join(st.Dir(), "acme.log.jsonl"))
	if strings.Contains(string(b), "hunter2") || !strings.Contains(string(b), "10.0.0.5") {
		t.Errorf("log: %s", b)
	}
}

func TestRunNeedsACaseAndACommand(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	if code, _, errs := run(st, nil, "--", "true"); code != exitFailed || !strings.Contains(errs, "no case is open") {
		t.Errorf("%d %q", code, errs)
	}
	if code, _, _ := run(setup(t), nil); code != exitUsage {
		t.Errorf("%d", code)
	}
	if code, _, errs := run(setup(t, "10.0.0.0/24"), nil, "--quiet", "--", "/no/such/program"); code != 127 || !strings.Contains(errs, "could not be run") {
		t.Errorf("%d %q", code, errs)
	}
}
