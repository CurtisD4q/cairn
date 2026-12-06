package ui

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/CurtisD4q/min-base/values"
	"github.com/CurtisD4q/min-wrap/v2/spec"

	"github.com/CurtisD4q/cairn/internal/guard"
	"github.com/CurtisD4q/cairn/internal/store"
	"github.com/CurtisD4q/cairn/internal/tools"
)

// The test program stands in for cairn when the guard runs it again.
func TestMain(m *testing.M) {
	if guard.IsCall(os.Args[1:]) {
		os.Exit(guard.Main(os.Args[1:]))
	}
	if guard.IsShim(os.Args[0]) {
		os.Exit(guard.ShimMain(os.Args))
	}
	os.Exit(m.Run())
}

// A Workbench run is held to the scope where it connects: the tool is
// pointed at a target in scope, but reaches for an address outside it.
func TestAWorkbenchRunIsHeldToTheScopeAtTheNetwork(t *testing.T) {
	if ok, why := guard.Supported(); !ok {
		t.Skip(why)
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	var hits int
	l, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skip(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	defer srv.Close()

	t.Setenv("TMPDIR", t.TempDir())
	a, _ := newApp(t)
	a.EnableGuard(os.Args[0])
	a.AddScope("127.0.0.1")
	tool := fakeTool("sh", "-c", "curl -sS -m 5 "+srv.URL)
	tool.Active, tool.Takes = true, []values.Kind{values.Host}
	v, _ := values.Parse("127.0.0.1")
	s := &session{a: a, t: tool, opts: tool.Defaults(), in: tools.Input{Target: v, Opts: tool.Defaults()}}
	finishRun(t, s)
	es := a.shown()
	last := es[len(es)-1]
	if strings.HasPrefix(last.Guard, "off") {
		t.Skipf("the guard could not start here: %q", last.Guard)
	}
	if hits != 0 {
		t.Fatalf("%d requests reached a server outside the scope", hits)
	}
	if last.Guard != "on" || len(last.Blocked) != 1 || !strings.Contains(s.summary, "The guard blocked "+strings.TrimPrefix(srv.URL, "http://")) {
		t.Errorf("entry %+v\nsummary %q", last, s.summary)
	}
	found := false
	for _, b := range s.badges() {
		found = found || b.Text == "guard blocked 1"
	}
	if !found {
		t.Errorf("badges %+v", s.badges())
	}
}

// A program opened inside cairn is started by its own screens, yet it is
// held to the scope at the network: curl is pointed at a server in scope
// and told to follow redirects, and the server sends it outside.
func TestAProgramOpenedInsideIsHeldToTheScopeAtTheNetwork(t *testing.T) {
	if ok, why := guard.Supported(); !ok {
		t.Skip(why)
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	var hits int
	l, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skip(err)
	}
	outside := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	outside.Listener.Close()
	outside.Listener = l
	outside.Start()
	defer outside.Close()
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outside.URL+"/x", http.StatusFound)
	}))
	defer inside.Close()

	// EnableGuard puts the stand-ins on this process's PATH: put it back.
	t.Setenv("PATH", os.Getenv("PATH"))
	t.Setenv("CAIRN_GUARD_SHIMS", "")
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	a, _ := newApp(t)
	a.EnableGuard(os.Args[0])
	a.AddScope("127.0.0.1")
	tool := a.toolApp(spec.ToolSpec{Name: "curl", ArchetypeID: "probe"})
	tool.Target = inside.URL + "/"
	tool.ExtraArgs = "-sS -L -m 5"
	job, err := tool.StartJob()
	if err != nil {
		t.Fatal(err)
	}
	job.Wait()
	var last store.Entry
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if es := a.shown(); len(es) > 0 && !es[len(es)-1].Started {
			last = es[len(es)-1]
			break
		}
	}
	a.closeInside()
	if strings.HasPrefix(last.Guard, "off") {
		t.Skipf("the guard could not start here: %q", last.Guard)
	}
	if hits != 0 {
		t.Fatalf("%d requests reached a server outside the scope", hits)
	}
	if last.Guard != "on" || len(last.Blocked) != 1 || last.Blocked[0] != strings.TrimPrefix(outside.URL, "http://") {
		t.Errorf("log: %+v", last)
	}
}
