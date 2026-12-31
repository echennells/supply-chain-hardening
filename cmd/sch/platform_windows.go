package main

import (
	"io"
	filepath "path"
	"strings"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"golang.org/x/sys/windows"
)

const onWindows = true

const homeVariable, homeSource = "USERPROFILE", "Windows"

func calledAs(argv0 string) string {
	return strings.ToLower(filepath.Base(strings.ReplaceAll(argv0, `\`, "/")))
}

func asCaller(uid int) string { return "as this Windows account" }

// systemHome is the profile that Windows has for the account of this
// process. A window that another account opened can have that one's variables
// (MEASURED with Start-Process -Credential).
func systemHome(id string) (string, error) {
	p, err := windows.GetCurrentProcessToken().GetUserProfileDirectory()
	return unix.FromNative(p), err
}

// asAccount is the home env, as the account's own home writes it: Windows takes
// it in any case.
func asAccount(env, own string) string {
	if strings.EqualFold(env, own) {
		return own
	}
	return env
}

// inWindows writes the paths in each text as Windows does.
type inWindows struct{ w io.Writer }

func written(w io.Writer) io.Writer { return inWindows{w} }

func (o inWindows) Write(b []byte) (int, error) {
	if _, err := io.WriteString(o.w, unix.Text(string(b))); err != nil {
		return 0, err
	}
	return len(b), nil
}

const usageHere = `
On Windows sch protects the account that runs it, with its own files and
variables. --env-layer=false and --home-only leave the variables out. Nothing is
written for all accounts yet, so --podman, --agent-host, --accept-overwrite,
root-apply and root-remove do nothing here or are refused. There are no wrappers
on Windows either: --wrappers, --intel=sfw and exec are refused.
`

const envLayerUsage = "set variables for the account that go before a project's settings"

const noRootHalf = "== files for all accounts: not written on Windows yet"

const pipFile = "pip.ini"
