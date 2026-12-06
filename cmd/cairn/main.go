// Command cairn is a scope-enforced recorder for authorised testing: one
// place to keep a case, say what may be tested, run tools through the
// scope check, and keep a log of every run.
package main

import "github.com/CurtisD4q/cairn/internal/cli"

func main() { cli.Main(cli.Program{Name: "cairn"}) }
