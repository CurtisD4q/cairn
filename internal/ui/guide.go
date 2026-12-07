package ui

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/CurtisD4q/min-kit"
)

// guide is the short orientation: a few lines, in plain words.
func (a *App) guide() *mint.Screen {
	text := func(style mint.Style, s string) []mint.Row { return paragraph(style, s, 0.85) }
	var rows []mint.Row
	add := func(head, body string) {
		rows = append(rows, mint.Label(mint.StyleHeading, head))
		rows = append(rows, block(mint.StyleBody, body, 0.85)...)
		rows = append(rows, mint.Spacer())
	}
	steps := [][2]string{
		{"Set what you may test", "Open Case and add your scope: the networks, addresses or domains you have permission to test. cairn checks every scan against it and asks before going outside it."},
		{"Enter a target once", "Type a target in the Workbench. Every tool starts with it, so you do not retype it."},
		{"Pick a tool and choose Run", "Each tool explains itself beside its controls, and shows the exact command it will run, so you can see what is happening and learn from it."},
		{"Send results on", "Select a row in the results. You can open it in another tool, add it to the case, or copy it. A port found by a scan can go straight to a web check."},
	}
	for _, e := range a.exts {
		if e.Guide[0] != "" {
			steps = append(steps, e.Guide)
		}
	}
	steps = append(steps,
		[2]string{"Any program, in the Mint layout", "Programs opens any command-line program inside cairn: its options, the exact command, Run and what came back, in panes. Type a name with Open a program, or choose one from the groups. For programs that reach other machines, every command is checked against the case's scope first. It is refused if a target is outside the scope, or if cairn cannot see which machine it reaches. Every run goes in the audit log."},
		[2]string{"From your own shell", "Outside cairn, put cairn run -- in front of any command: cairn run -- nmap -sV 10.0.0.5. It goes through the same scope check, into the same case and log, and what it prints is kept with the case."},
		[2]string{"Everything is recorded", "The Audit log lists everything done in the case, by every part of cairn: each command, when it ran, and whether it was in scope or agreed to. A run is written down before it starts. Save a report from the Case screen when you are done."},
	)
	for i, st := range steps {
		add(fmt.Sprintf("%d. %s", i+1, st[0]), st[1])
	}
	rows = append(rows, mint.Label(mint.StyleHeading, "Every key"))
	rows = append(rows, text(mint.StyleCaption, "? shows this list for the screen you are on, from any screen.")...)
	// Each group of keys under its name; lines of text, not rows to
	// select: the guide is for reading.
	var group []string
	flush := func() { rows = append(rows, tree(group)...); group = nil }
	keyW := 0
	for _, k := range guideKeys {
		keyW = max(keyW, utf8.RuneCountInString(k[0]))
	}
	for _, k := range guideKeys {
		if k[0] == "" {
			flush()
			rows = append(rows, mint.Spacer(), mint.Label(mint.StyleHeading, k[1]))
			continue
		}
		group = append(group, k[0]+strings.Repeat(" ", keyW+2-utf8.RuneCountInString(k[0]))+k[1])
	}
	flush()
	rows = append(rows, mint.Spacer())
	rows = append(rows, text(mint.StyleCaption, "Set MIN_KEYS=emacs or vim for those key styles.")...)
	return &mint.Screen{Icon: "?", Title: "Guide", Hints: " ↑↓ scroll   b back   q quit ", Sections: []mint.Section{{Rows: rows}}}
}

// guideKeys are every key, in groups (a group's name has no key). They are
// the keys Mint gives every screen, as its ? list has them.
var guideKeys = [][2]string{
	{"", "Moving"},
	{"↑ ↓", "move up and down"},
	{"PgUp PgDn", "a page at a time"},
	{"Home End", "the first or last row"},
	{"Tab  Shift+Tab", "the next or previous pane"},
	{"1 – 9", "go straight to a pane"},
	{"[  ]", "make the pane smaller or larger"},
	{"|", "hide or show the pane"},
	{"z", "the pane alone, filling the page; z again for every pane"},
	{"", "Rows"},
	{"Enter", "open the row, or change it"},
	{"Space", "tick or change the row"},
	{"← →", "change the row's value; on a wide table, scroll sideways"},
	{"H  L", "on a wide table, make the column narrower or wider"},
	{"y", "copy the row"},
	{"/", "filter the list: ↑ ↓ move, Enter keeps the filter, Esc clears it"},
	{"", "While changing a row"},
	{"type", "the new value"},
	{"Enter", "save it"},
	{"Esc", "leave it as it was"},
	{"", "In a pop-up"},
	{"← →", "choose between the answers"},
	{"y  n", "yes or no"},
	{"↑ ↓", "move in a list; type to filter it"},
	{"Space", "mark a row, where several can be chosen"},
	{"Enter", "confirm, select or dismiss"},
	{"Esc", "cancel"},
	{"", "Pages"},
	{"m", "the list of pages; Enter opens one, m or Esc closes the list"},
	{",  .", "the open page before or after this one"},
	{"b  Esc", "back"},
	{"q", "quit"},
	{"?", "every key for the screen you are on"},
	{"", "Reading results, a log or this guide"},
	{"↑ ↓", "scroll"},
	{"/", "find; n and N go to the next and the one before"},
	{"s", "save what is shown"},
	{"", "The mouse"},
	{"click", "choose a row; twice to open it"},
	{"wheel", "scroll"},
	{"drag", "a pane's title line to resize it, a scroll bar to scroll"},
	{"right button", "a menu for the row"},
}
