//go:build linux || darwin

package main

import (
	"io"
	"os/user"
	filepath "path"
	"strconv"

	"github.com/echennells/supply-chain-hardening/internal/root"
)

// What platform_windows.go says differently.

const onWindows = false

// homeVariable names the caller's home, and homeSource is who else knows it.
const homeVariable, homeSource = "HOME", "the account database"

func calledAs(argv0 string) string { return filepath.Base(argv0) }

// asCaller says whose files the user half writes.
func asCaller(uid int) string { return "as uid " + strconv.Itoa(uid) }

func systemHome(id string) (string, error) {
	u, err := user.LookupId(id)
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

// asAccount is the home env, as the account's own home writes it.
func asAccount(env, own string) string { return env }

// written is w, to which sch writes its answer.
func written(w io.Writer) io.Writer { return w }

const usageHere = ""

var envLayerUsage = "write the env layer (" + root.EnvLayerFile() + ")"

const noRootHalf = "== root's files: skipped (--home-only)"

const pipFile = "pip.conf"
