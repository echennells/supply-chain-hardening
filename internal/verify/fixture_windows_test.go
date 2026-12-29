package verify

import (
	"path"
	"strings"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// The fixtures name the places of Linux. Here each file goes to where the same tool
// has it on Windows, and a program gets an ending with which Windows starts it.

var fixturePlaces = strings.NewReplacer(
	"/home/u/.config/pip/pip.conf", "/home/u/AppData/Roaming/pip/pip.ini",
	"/home/u/.config/uv/", "/home/u/AppData/Roaming/uv/",
	"/home/u/.config/go/", "/home/u/AppData/Roaming/go/",
	"/home/u/.config/pypoetry/", "/home/u/AppData/Roaming/pypoetry/",
	"/home/u/.config/composer/", "/home/u/AppData/Roaming/Composer/",
	"/home/u/.composer/", "/home/u/AppData/Roaming/Composer/",
	"/home/u/.config/pnpm/", "/home/u/AppData/Local/pnpm/config/",
)

func fixturePath(p string) string { return fixturePlaces.Replace(p) }

func fixtureProgram(p string) string {
	if unix.Program(p) || path.Ext(p) == ".phar" {
		return p
	}
	return p + ".exe"
}

func fixtureTool(name string) string { return strings.TrimSuffix(name, ".exe") }

func fixtureAsked(asked string) string {
	return strings.Replace(asked, " --log=", " --log /dev/null", 1)
}

// cmd.exe would look in the working folder first.
var fixtureEnv = map[string]string{"PATH": "/usr/bin", "NODEFAULTCURRENTDIRECTORYINEXEPATH": "1"}
