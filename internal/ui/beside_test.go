package ui

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// A program opened beside cairn is written down before it opens, and the
// log says cairn did not check it or see it end. With no log, it is not
// opened.
func TestOpeningBesideIsRecordedFirst(t *testing.T) {
	a, st := newApp(t)
	name, _, _, _, _ := a.snapshot()
	var opened [][]string
	onDisk := 0
	old := openBeside
	t.Cleanup(func() { openBeside = old })
	openBeside = func(argv []string, dir string) (string, error) {
		disk, _ := st.Entries(name)
		onDisk = len(disk)
		opened = append(opened, argv)
		return "tmux", nil
	}
	how, err := a.launchBeside("jobwatch", []string{"/usr/bin/jobwatch"})
	if err != nil || how != "tmux" || len(opened) != 1 {
		t.Fatalf("%q %v %v", how, err, opened)
	}
	if onDisk != 1 {
		t.Fatalf("%d lines were in the log when it opened, want the started line", onDisk)
	}
	es := a.shown()
	if len(es) != 1 || es[0].Tool != "Opened jobwatch" || !strings.Contains(es[0].Scope, "not checked") || !strings.Contains(es[0].Argv[0], "jobwatch") || es[0].Started {
		t.Fatalf("%+v", es)
	}

	// The terminal refusing is recorded as a failure.
	openBeside = func([]string, string) (string, error) { return "", errors.New("no space for new pane") }
	if _, err := a.launchBeside("jobwatch", []string{"jobwatch"}); err == nil {
		t.Fatal("want the error")
	}
	if es := a.shown(); len(es) != 2 || !strings.Contains(es[len(es)-1].Error+es[0].Error, "no space") {
		t.Fatalf("%+v", es)
	}

	// No log, no launch.
	opened = nil
	openBeside = func(argv []string, _ string) (string, error) { opened = append(opened, argv); return "tmux", nil }
	log := st.Path(name) + ".log.jsonl"
	os.Remove(log)
	if err := os.Mkdir(log, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := a.launchBeside("jobwatch", []string{"jobwatch"}); !errors.Is(err, errNoAudit) || len(opened) != 0 {
		t.Fatalf("%v %v", err, opened)
	}
}
