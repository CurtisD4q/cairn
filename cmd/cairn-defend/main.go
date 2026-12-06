// Command cairn-defend is cairn with the defender pages added: What's
// wrong, Threats, Health, Machines, Keys and Hardening, for looking after
// the machine it runs on. It uses the same cases and logs as cairn.
package main

import (
	"github.com/CurtisD4q/cairn/internal/cli"
	"github.com/CurtisD4q/cairn/internal/defend"
)

func main() {
	cli.Main(cli.Program{Name: "cairn-defend", Before: defend.HandleGuard, Attach: defend.Attach})
}
