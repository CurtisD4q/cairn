//go:build cairn_defend

package main

import warden "github.com/CurtisD4q/min-warden"

func handleGuard(args []string) bool { return warden.HandleArgs(args) }
