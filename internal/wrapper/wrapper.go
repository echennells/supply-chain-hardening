// Package wrapper is the argv[0] side of sch: the same binary, installed under
// a tool's name, runs as that tool's wrapper. In this milestone there is no
// tool logic: every wrapper refuses, runs nothing, and exits 126 with one line
// (engineering rule 1.8).
package wrapper

import (
	"fmt"
	"io"
	"path/filepath"
	"slices"
)

// ExitRefused is a wrapper's exit status when it runs nothing.
const ExitRefused = 126

// Names are the tools v2 wraps (the role's and harden.sh's wrappers).
var Names = []string{"bun", "bunx", "cargo", "composer", "deno", "npm", "pip", "pip3"}

// Name returns the wrapper name argv0 selects, and whether it selects one.
func Name(argv0 string) (string, bool) {
	name := filepath.Base(argv0)
	return name, slices.Contains(Names, name)
}

// Run is a wrapper's whole run for now: refuse.
func Run(name string, args []string, stderr io.Writer) int {
	_ = args
	fmt.Fprintf(stderr, "sch: %s: refused: the v3 %s wrapper is not built yet, so nothing was run\n", name, name)
	return ExitRefused
}
