//go:build linux || darwin

package probe

import (
	"context"
	"io"
	"os/exec"
	filepath "path"
	hostpath "path/filepath"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// What platform_windows.go says differently.

const onWindows = false

// OneShell is for Windows.
const OneShell = ""

// listSigns are the signs that end an entry of PATH, for a program that sch starts.
// A folder with one of them in its name would be handed on as two others.
const listSigns = ":"

func hostGlob(pattern string) ([]string, error) { return hostpath.Glob(pattern) }

// programFiles are the names under which a shell finds the program p.
func programFiles(p string) []string { return []string{p} }

// programName is the name of a program without what its file adds to it.
func programName(p string) string { return filepath.Base(p) }

// installDirs are folders that a tool's own installer puts into PATH.
func installDirs(home string) []string { return nil }

func moreGlobs(tool, home string, env map[string]string) []string { return nil }

// npmPrefix is npm's folder for global packages, from the place of its program.
func npmPrefix(p string) string { return filepath.Dir(filepath.Dir(p)) }

func (search *toolSearch) npmOfNode(bin string, env, args []string) (out string, ok, done bool) {
	return "", false, false
}

// Unseen: what this account cannot look up, its tools cannot read either.
func Unseen(path string, err error) bool { return false }

func (search *toolSearch) partsOurs(p string, h *trust.Handle) bool { return true }

// besideProgram is the package.json of the npm or pnpm that p starts, where p
// is no link into it.
func besideProgram(p, name string) string { return "" }

func runProgram(ctx context.Context, argv, env []string, out io.Writer) error {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = "/"
	cmd.Env = env
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = toolWaitDelay
	return cmd.Run()
}

func toolText(s string) string { return s }

func systemFolders() map[string]string { return nil }

func ofSystem(h *trust.Handle) bool { return true }

// ourEnv is the environment as the rest of sch reads it.
func ourEnv(env map[string]string) map[string]string { return env }

func fromSession(v string) string { return v }

// composerArchive is the archive that the program at path starts.
func composerArchive(r *trust.Resolver, path string) string { return path }

const toolTimeout = 5 * time.Second

// systemEnv is what a program of Windows needs to start.
func systemEnv(home string) []string { return nil }

const noDirs = "/dev/null"

// envPrograms is where an environment of Python has its programs.
const envPrograms, exeSuffix = "/bin/", ""

// pythonPrefixes are the folders of the Python whose programs lie in d.
func pythonPrefixes(d string) []string { return []string{filepath.Dir(filepath.Clean(d))} }

// python39 is a file that only Python 3.9 has below its folder p, anyPython one
// that each Python has, and inLib is name in the library of any.
func python39(p string) string { return p + "/lib*/python3.9/os.py" }

func anyPython(p string) string { return python39(p) }

func inLib(p, name string) string { return p + "/lib*/python3*/" + name }

func defaultSysDirs() *sysDirs {
	return &sysDirs{
		etcXDG:      "/etc/xdg",
		binDirs:     []string{"/usr/local/bin", "/usr/bin", "/bin"},
		npmBins:     []string{"/usr/bin/npm", "/usr/local/bin/npm"},
		pnpmDirs:    []string{"/usr/local/bin", "/usr/bin"},
		nPrefixRoot: "/usr/local",
	}
}

// PlacesOf is for Windows.
func PlacesOf(home string, env map[string]string) Places { return Places{} }

// pythonCmd is the usual name of Python.
const pythonCmd = "python3"
