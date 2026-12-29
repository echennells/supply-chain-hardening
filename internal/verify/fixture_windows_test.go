package verify

import (
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/root"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// The fixtures name the places of Linux. Here each file goes to where the same tool
// has it on Windows, and a program gets an ending with which Windows starts it.

func init() { testfs.Ending = ".exe" }

var fixturePlaces = strings.NewReplacer(
	"/home/u/.config/pip/pip.conf", "/home/u/AppData/Roaming/pip/pip.ini",
	"/home/u/.config/uv/", "/home/u/AppData/Roaming/uv/",
	"/home/u/.config/go/", "/home/u/AppData/Roaming/go/",
	"/home/u/.config/pypoetry/", "/home/u/AppData/Roaming/pypoetry/",
	"/home/u/.config/composer/", "/home/u/AppData/Roaming/Composer/",
	"/home/u/.composer/", "/home/u/AppData/Roaming/Composer/",
	"/home/u/.config/pnpm/", "/home/u/AppData/Local/pnpm/config/",
	"/home/u/.nuget/NuGet/", "/home/u/AppData/Roaming/NuGet/",
	"/home/u/.pip/pip.conf", "/home/u/pip/pip.ini",
	"/usr/pip.conf", "/usr/bin/pip.ini", // beside python.exe
	root.PipConfigDir+"/pip.conf", "/C/ProgramData/pip/pip.ini",
	"/etc/uv/", "/C/ProgramData/uv/",
)

func fixturePath(p string) string { return fixturePlaces.Replace(p) }

func fixtureProgram(p string) string {
	if unix.Program(p) || path.Ext(p) == ".phar" {
		return p
	}
	return p + ".exe"
}

// fixtureLink makes a link that leads below tree, as a full path would name a
// drive. A link to a program has the ending of one.
func fixtureLink(tree *os.Root, target, p string) error {
	p, target = fixturePath(p), fixturePath(target)
	if !path.IsAbs(target) {
		target = path.Join(path.Dir(p), target)
	}
	if _, err := tree.Lstat(target[1:] + ".exe"); err == nil {
		target += ".exe"
		if path.Ext(p) == "" {
			p += ".exe"
		}
	}
	rel, err := filepath.Rel(path.Dir(p), target)
	if err != nil {
		return err
	}
	return tree.Symlink(rel, p[1:])
}

// fixtureLayout is what the Python of the fixture says about itself.
func fixtureLayout(layout string) string {
	return strings.Replace(layout, `/bin/python3"`, `/bin/python3.exe"`, 1)
}

func fixtureTool(name string) string { return strings.TrimSuffix(name, ".exe") }

func fixtureAsked(asked string) string {
	return strings.Replace(asked, " --log=", " --log /dev/null", 1)
}

// cmd.exe would look in the working folder first.
var fixtureEnv = map[string]string{"PATH": "/usr/bin", "NODEFAULTCURRENTDIRECTORYINEXEPATH": "1"}

// The files of a fixture belong to the account that runs these tests.
var fixturePolicy = trust.User(unix.Self)
