//go:build linux || darwin

package verify

// The fixtures name places and programs as they are here.

func fixturePath(p string) string { return p }

func fixtureProgram(p string) string { return p }

func fixtureTool(name string) string { return name }

func fixtureAsked(asked string) string { return asked }

var fixtureEnv = map[string]string{"PATH": "/usr/bin"}
