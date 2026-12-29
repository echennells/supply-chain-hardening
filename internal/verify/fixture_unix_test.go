//go:build linux || darwin

package verify

import (
	"os"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// The fixtures name places and programs as they are here.

func fixturePath(p string) string { return p }

func fixtureProgram(p string) string { return p }

func fixtureLink(tree *os.Root, target, p string) error {
	return tree.Symlink(target, strings.TrimPrefix(p, "/"))
}

func fixtureLayout(layout string) string { return layout }

func fixtureTool(name string) string { return name }

func fixtureAsked(asked string) string { return asked }

var fixtureEnv = map[string]string{"PATH": "/usr/bin"}

// The files of a fixture belong to root, who runs these tests.
var fixturePolicy = trust.Root()
