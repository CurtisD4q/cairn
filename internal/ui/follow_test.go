package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/CurtisD4q/min-base/values"
	mint "github.com/CurtisD4q/min-kit"

	"github.com/CurtisD4q/cairn/internal/store"
	"github.com/CurtisD4q/cairn/internal/tools"
)

// A redirect is followed one step at a time, each a run of its own through
// the gate: a step that leaves the scope is refused, written down, and
// nothing is sent to it.
func TestRedirectsAreFollowedOnlyInsideTheScope(t *testing.T) {
	tool := tools.Curl()
	if !tool.Available() {
		t.Skip("curl is not installed")
	}
	var outsideHits int
	outside := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outsideHits++ }))
	outside.Start()
	defer outside.Close()
	// The same server reached by another name: "localhost" is not in scope.
	outsideURL := strings.Replace(outside.URL, "127.0.0.1", "localhost", 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			http.Redirect(w, r, "/b", http.StatusFound)
		case "/b":
			w.Header().Set("Server", "cairn-test")
		case "/out":
			http.Redirect(w, r, outsideURL+"/x", http.StatusFound)
		}
	}))
	defer srv.Close()

	run := func(path string) (*session, *App) {
		a, _ := newApp(t)
		if err := a.AddScope("127.0.0.0/8"); err != nil {
			t.Fatal(err)
		}
		v, _ := values.Parse(srv.URL + path)
		s := &session{a: a, t: tool, target: v.Text, opts: map[string]string{"method": "head", "redirects": "on"}}
		in, err := s.input()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.launch(in); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			s.poll()
			if s.fin && !s.running() {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		return s, a
	}

	s, a := run("/a")
	if !strings.HasPrefix(s.summary, "2 steps. Final status: 200") {
		t.Errorf("summary %q", s.summary)
	}
	if es := a.shown(); len(es) != 2 || es[0].Target != srv.URL+"/a" || es[1].Target != srv.URL+"/b" || es[1].Scope != "in scope" {
		t.Errorf("each step should be a line of its own: %+v", es)
	}
	if n := len(s.res.Rows); n < 4 || s.res.Rows[n-1].Cells[0] != "2" {
		t.Errorf("both steps should be on screen: %v", s.res.Rows)
	}

	s, a = run("/out")
	if !strings.Contains(s.summary, "Not followed to "+outsideURL+"/x") || !strings.Contains(s.summary, "outside this case's scope") {
		t.Errorf("summary %q", s.summary)
	}
	if outsideHits != 0 {
		t.Errorf("%d requests reached the server outside the scope", outsideHits)
	}
	es := a.shown()
	if last := es[len(es)-1]; !strings.HasPrefix(last.Scope, "refused") || last.Target != outsideURL+"/x" {
		t.Errorf("the refused step should be in the log: %+v", es)
	}
}

func TestAReportDoesNotCarryTheHomeFolder(t *testing.T) {
	t.Setenv("HOME", "/home/alice")
	if got := hideHome("nmap -oN /home/alice/out.nmap 10.0.0.5"); got != "nmap -oN ~/out.nmap 10.0.0.5" {
		t.Error(got)
	}
}

// A run made with cairn run, from another terminal, shows in the open
// screens without restarting them.
func TestRunsFromOutsideShowInTheLog(t *testing.T) {
	a, st := newApp(t)
	name := a.Case().Name
	if len(a.shown()) != 0 {
		t.Fatal("the log should start empty")
	}
	if err := st.Append(name, store.Entry{Time: time.Now(), Tool: "nmap", Scope: "in scope"}); err != nil {
		t.Fatal(err)
	}
	if es := a.shown(); len(es) != 1 || es[0].Tool != "nmap" {
		t.Fatalf("%+v", es)
	}
}

func TestSentences(t *testing.T) {
	got := strings.Join(sentences("Run cairn run -- nmap -sV 10.0.0.5. It is checked, e.g. by scope. Then logged! 3 ways? cairn says so. done"), " | ")
	if want := "Run cairn run -- nmap -sV 10.0.0.5. | It is checked, e.g. by scope. | Then logged! | 3 ways? | cairn says so. | done"; got != want {
		t.Errorf("%q", got)
	}
}

// A long body is a lead sentence and a tree; a short one stays a
// paragraph.
func TestLongTextIsALeadAndATree(t *testing.T) {
	long := "One thing to say first. A second sentence that adds a detail. A third that adds another, so the text is long enough to run past three lines in a narrow pane. And a fourth."
	scr := &mint.Screen{Sections: []mint.Section{{Rows: append([]mint.Row{mint.Label(mint.StyleHeading, "Head")}, block(mint.StyleBody, long, 0.45)...)}}}
	frame := plain(scr.FrameText(30, 100))
	for _, want := range []string{"One thing to say first.", "├ A second sentence", "╰ And a fourth."} {
		if !strings.Contains(frame, want) {
			t.Errorf("no %q in\n%s", want, frame)
		}
	}
	short := block(mint.StyleBody, "Short. Text.", 0.45)
	if len(short) != 1 {
		t.Errorf("a short text became %d rows", len(short))
	}
}
