//go:build !cairn_defend

package ui

// The standard build: cairn without the defender pages (What's wrong,
// Threats, Health, Machines, Keys, Hardening). They are in packs.go, built
// in with -tags cairn_defend.

import (
	mint "github.com/CurtisD4q/min-kit"

	"github.com/CurtisD4q/min-base/values"
	"github.com/CurtisD4q/min-tools/action"
	"github.com/CurtisD4q/min-tools/run"
)

// packs holds only what the rest of cairn needs from it: how commands
// that ask a program about itself are run.
type packs struct {
	exec action.Executor
}

func (a *App) setupPacks() { a.packs = &packs{exec: run.Local{}} }

func (a *App) packItems() []mint.HomeItem { return nil }

func (a *App) packOffers(values.Value) []packOffer { return nil }

func packGuide() (head, body string) { return "", "" }
