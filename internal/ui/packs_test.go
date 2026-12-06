//go:build cairn_defend

package ui

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/CurtisD4q/min-tools/action"

	"github.com/CurtisD4q/cairn/internal/security"
)

type execFunc func(context.Context, action.Pipeline) action.Result

func (f execFunc) Run(ctx context.Context, p action.Pipeline) action.Result { return f(ctx, p) }

const packPages = "What's wrong,Threats,Health,Machines,Keys,Hardening,"

func packScreens(a *App, h, w int) map[string]func() string {
	return map[string]func() string{
		"hunt builder": func() string { return a.huntBuilder(security.Hunts()[0].Chain).FrameText(h, w) },
	}
}

func TestHomeHasTheSiblings(t *testing.T) {
	a, _ := newApp(t)
	var labels []string
	for _, it := range a.Items() {
		labels = append(labels, it.Label)
	}
	want := "Workbench,Case,Programs," + packPages + "Audit log,Guide"
	if strings.Join(labels, ",") != want {
		t.Fatal(strings.Join(labels, ","))
	}
	frame := plain(a.huntScreen().FrameText(30, 120))
	for _, w := range []string{"Failed logins by address", "Who logged in", "Administrator commands", "Start from nothing", "Hunting only reads"} {
		if !strings.Contains(frame, w) {
			t.Errorf("hunts lack %q", w)
		}
	}
}

// What the siblings do lands in the open case's audit log.
func TestSiblingsRecordIntoTheCase(t *testing.T) {
	a, st := newApp(t)
	caseRecorder{a}.Record(action.Entry{Time: time.Now(), Name: "Check: Failed logins", Risk: "read", Commands: []string{"journalctl -u ssh | grep -c x"}, Agreed: true})
	caseRecorder{a}.Record(action.Entry{Time: time.Now(), Name: "Change the firewall", Risk: "change", Commands: []string{"ufw allow 22"}, Agreed: false, Error: "not agreed to"})
	es, _ := st.Entries(a.Case().Name)
	if len(es) != 2 || es[0].Scope != "reads only" || es[1].Scope != "not agreed" || es[1].Tool != "Change the firewall" {
		t.Fatalf("%+v", es)
	}
}

// A pack's change is written to the case's log before it runs and again
// with how it ended; and when the log cannot be written the recorder says
// so, which makes the action layer refuse the change.
func TestPackChangesAreRecordedFirstOrRefused(t *testing.T) {
	a, st := newApp(t)
	rec := caseRecorder{a}
	now := time.Now()
	if err := rec.Record(action.Entry{Time: now, Name: "Allow ssh", Risk: "change", Commands: []string{"ufw allow 22"}, Agreed: true, Started: true}); err != nil {
		t.Fatal(err)
	}
	if err := rec.Record(action.Entry{Time: now, Name: "Allow ssh", Risk: "change", Commands: []string{"ufw allow 22"}, Agreed: true, Ran: 1}); err != nil {
		t.Fatal(err)
	}
	name, _, _, _, _ := a.snapshot()
	ents, _ := st.Entries(name)
	if n := len(ents); n < 2 || ents[n-2].Scope != "starting (change)" || ents[n-1].Scope != "agreed (change)" {
		t.Fatalf("%+v", ents)
	}

	// The case's log becomes a folder, so nothing can be appended to it.
	log := st.Path(name) + ".log.jsonl"
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(log, 0o700); err != nil {
		t.Fatal(err)
	}
	before := len(a.entries())
	ran := false
	exec := execFunc(func(context.Context, action.Pipeline) action.Result { ran = true; return action.Result{} })
	out := action.Doer{Exec: exec, Record: rec, Ask: action.AskFunc(func(action.Plan, *action.Result) bool { return true })}.
		Do(context.Background(), action.Action{Name: "Allow ssh", Risk: action.Change, Steps: []action.Pipeline{action.One("ufw", "allow", "22")}})
	if ran || !errors.Is(out.Err, action.ErrNotRecorded) {
		t.Fatalf("a change ran with no record: ran=%v err=%v", ran, out.Err)
	}
	if len(a.entries()) != before {
		t.Fatal("the screen lists an entry that is not on disk")
	}
}
