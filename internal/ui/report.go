package ui

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/CurtisD4q/cairn/internal/store"
	"github.com/CurtisD4q/cairn/internal/tools"
)

// Report is the case as Markdown: what was in scope, what was tested, and
// every command that was run, ready to hand on or paste into notes.
func Report(c *store.Case, entries []store.Entry, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Case: %s\n\n", c.Name)
	fmt.Fprintf(&b, "Created %s. Report made %s.\n\n", c.Created.Format("2006-01-02"), now.UTC().Format("2006-01-02 15:04 UTC"))
	b.WriteString("## Scope\n\n")
	if len(c.Scope) == 0 {
		b.WriteString("No scope was set.\n\n")
	}
	for _, r := range c.Scope {
		fmt.Fprintf(&b, "- %s\n", mdText(r))
	}
	b.WriteString("\n## Targets\n\n")
	if len(c.Targets) == 0 {
		b.WriteString("None.\n")
	}
	for _, t := range c.Targets {
		fmt.Fprintf(&b, "- %s\n", mdText(t))
	}
	if strings.TrimSpace(c.Notes) != "" {
		b.WriteString("\n## Notes\n\n" + strings.TrimSpace(c.Notes) + "\n")
	}
	b.WriteString("\n## Commands run\n\n")
	if len(entries) == 0 {
		b.WriteString("None.\n")
		return b.String()
	}
	b.WriteString("| Time (UTC) | Tool | Target | Scope | Result |\n|---|---|---|---|---|\n")
	for _, e := range entries {
		scope := e.Scope
		if e.Override {
			scope += " (overridden)"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", e.Time.UTC().Format("2006-01-02 15:04:05"),
			mdText(e.Tool), mdText(orDash(e.Target)), scope, mdText(resultOf(e)))
	}
	b.WriteString("\n```\n")
	for _, e := range entries {
		fmt.Fprintf(&b, "%s  %s\n", e.Time.UTC().Format("15:04:05"), strings.ReplaceAll(tools.Quote(e.Argv), "```", "'''"))
		if e.Guard != "" {
			line := "          guard " + e.Guard
			if len(e.Blocked) > 0 {
				line += "; blocked " + strings.Join(e.Blocked, ", ")
			}
			fmt.Fprintln(&b, line)
		}
		if e.SHA256 != "" {
			// The saved output and its hash: the file can be checked
			// against this line, and this line against the log.
			fmt.Fprintf(&b, "          output %s  sha256 %s\n", e.Output, e.SHA256)
		}
	}
	b.WriteString("```\n")
	return hideHome(b.String())
}

// hideHome writes the person's home folder as ~, so a report that is sent
// on does not carry their user name in every path.
func hideHome(s string) string {
	home, err := os.UserHomeDir()
	if err != nil || len(home) < 2 {
		return s
	}
	return strings.ReplaceAll(s, home, "~")
}

func resultOf(e store.Entry) string {
	switch {
	case e.Started:
		return "started; no result was recorded"
	case e.Error != "":
		return "failed: " + e.Error
	case e.Exit != 0:
		return fmt.Sprintf("exit %d", e.Exit) + blockedText(e)
	}
	if e.Findings < 0 {
		// A program run as it is: cairn did not read its output.
		return "finished" + blockedText(e)
	}
	return fmt.Sprintf("%d found", e.Findings) + blockedText(e)
}

// blockedText says what the network guard refused during a run.
func blockedText(e store.Entry) string {
	if len(e.Blocked) == 0 {
		return ""
	}
	return fmt.Sprintf("; the guard blocked %d outside the scope", len(e.Blocked))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// mdText makes text safe inside a Markdown table cell or list item.
func mdText(s string) string {
	s = strings.NewReplacer("|", `\|`, "\n", " ", "\r", " ", "`", "'").Replace(s)
	return strings.TrimSpace(s)
}
