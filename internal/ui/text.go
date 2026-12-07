package ui

import (
	"github.com/CurtisD4q/min-base/values"
	"github.com/CurtisD4q/min-tools/scope"
	"strings"
	"unicode"

	"github.com/CurtisD4q/min-kit"
)

// wrap breaks text into lines of at most width cells, at spaces.
func wrap(text string, width int) []string {
	if width < 16 {
		width = 16
	}
	var lines []string
	line := ""
	for _, w := range strings.Fields(text) {
		switch {
		case line == "":
			line = w
		case mint.VLen(line)+1+mint.VLen(w) <= width:
			line += " " + w
		default:
			lines = append(lines, line)
			line = w
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// paragraph is text as readable rows, wrapped to a pane about frac of the
// terminal's width.
func paragraph(style mint.Style, text string, frac float64) []mint.Row {
	_, cols := mint.TermSize()
	var rows []mint.Row
	for _, l := range wrap(text, int(float64(cols)*frac)-8) {
		rows = append(rows, mint.Label(style, l))
	}
	return rows
}

// block is a body of related text, read only, under a heading. Short
// (under three lines at this width) it is a paragraph in style. Longer,
// it is laid out as jobwatch lays out a finding: the first sentence as
// the lead, in style, and the rest as a tree of muted lines hanging off
// it, a sentence to a line, so a long explanation can be skimmed.
func block(style mint.Style, text string, frac float64) []mint.Row {
	_, cols := mint.TermSize()
	if len(wrap(text, int(float64(cols)*frac)-8)) < 3 {
		return paragraph(style, text, frac)
	}
	ss := sentences(text)
	if len(ss) < 2 {
		return paragraph(style, text, frac)
	}
	return append(paragraph(style, ss[0], frac), mint.Tree(mint.Leaves(ss[1:]...)...))
}

// tree is lines that belong together under a heading (keys, say): three
// or more as a tree of muted lines, fewer as plain notes.
func tree(lines []string) []mint.Row {
	if len(lines) >= 3 {
		return []mint.Row{mint.Tree(mint.Leaves(lines...)...)}
	}
	var rows []mint.Row
	for _, l := range lines {
		rows = append(rows, mint.Note(l))
	}
	return rows
}

// sentences splits text after each ".", "!" or "?" that ends a sentence:
// one followed by a space and a letter or digit (cairn's name starts a
// sentence in lower case), unless it ends an abbreviation such as "e.g.".
// "10.0.0.5" stays whole.
func sentences(text string) []string {
	var out []string
	rs := []rune(strings.TrimSpace(text))
	start := 0
	for i := 0; i+2 < len(rs); i++ {
		if !(rs[i] == '.' || rs[i] == '!' || rs[i] == '?') || rs[i+1] != ' ' || !(unicode.IsLetter(rs[i+2]) || unicode.IsDigit(rs[i+2])) {
			continue
		}
		word := string(rs[start : i+1])
		if f := strings.Fields(word); len(f) > 0 && abbreviations[strings.ToLower(f[len(f)-1])] {
			continue
		}
		out = append(out, strings.TrimSpace(word))
		start = i + 2
	}
	if rest := strings.TrimSpace(string(rs[start:])); rest != "" {
		out = append(out, rest)
	}
	return out
}

// abbreviations end with a full stop that does not end a sentence.
var abbreviations = map[string]bool{"e.g.": true, "i.e.": true, "etc.": true, "vs.": true, "cf.": true, "approx.": true}

// kindName says what a target is, in words a newcomer knows.
func kindName(k values.Kind) string {
	switch k {
	case values.IP:
		return "address"
	case values.Domain:
		return "name"
	case values.URL:
		return "web address"
	case values.Endpoint:
		return "address and port"
	case values.Range:
		return "network"
	}
	return string(k)
}

func kindOf(text string) string {
	if v, ok := values.Parse(text); ok {
		return kindName(v.Kind)
	}
	return ""
}

func ruleOf(text string) (string, bool) { return scope.Rule(text) }
