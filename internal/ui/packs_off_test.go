//go:build !cairn_defend

package ui

const packPages = ""

func packScreens(*App, int, int) map[string]func() string { return nil }
