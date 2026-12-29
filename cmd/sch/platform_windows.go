package main

import (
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

const noRootHalf = "== files for all accounts: not written on Windows yet"

const pipFile = "pip.ini"
