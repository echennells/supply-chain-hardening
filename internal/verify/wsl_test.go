//go:build linux

package verify

import (
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// In WSL the folders of Windows are in PATH. verify does not ask a program
// from there about the settings of Linux.
func TestCopyOfWindowsIsNamed(t *testing.T) {
	const mount = `373 292 0:111 / /mnt/c rw,noatime - 9p C:\134 rw,aname=drvfs;path=C:\;uid=1000;gid=1000;symlinkroot=/mnt/,cache=0x5,trans=fd` + "\n"
	windows := func(tr *testfs.Tree) {
		tr.Dirs("/proc", "/proc/self", "/mnt")
		tr.File("/proc/self/mountinfo", mount, 0, 0, 0o444)
		for _, d := range []string{"/mnt/c", "/mnt/c/Program Files", "/mnt/c/Program Files/nodejs"} {
			tr.Dir(d, testfs.UID, testfs.UserGID, 0o777)
		}
		tr.File("/mnt/c/Program Files/nodejs/npm", "#!/usr/bin/env bash\nNODE_EXE=\"$basedir/node.exe\"\n\"$NODE_EXE\" \"$CLI\" \"$@\"\n", testfs.UID, testfs.UserGID, 0o777)
	}
	const dir = "/mnt/c/Program Files/nodejs"
	want := `the shell would run npm of Windows, "/mnt/c/Program Files/nodejs/npm", which reads the settings of Windows and not those of this distribution. Only the sch of Windows, run in Windows, can protect and check it. Or install npm in this distribution`

	rep, ran := d66Run(t, d66Case{path: dir + ":/usr/bin", prep: windows, user: true})
	d66Check(t, rep, "npm", want, false)
	d66Check(t, rep, "pnpm", "", true) // the others are asked as ever
	if slices.ContainsFunc(ran, func(p string) bool { return strings.HasSuffix(p, "/npm") }) {
		t.Errorf("verify started npm: %q", ran)
	}

	// The usual order: the distribution's npm comes first.
	rep, _ = d66Run(t, d66Case{path: "/usr/bin:" + dir, prep: windows, user: true})
	d66Check(t, rep, "npm", "", true)
}

// A script of the account's own that starts the npm of Windows is found out by
// the answer.
func TestNpmThatAnswersForWindows(t *testing.T) {
	s := d631All(t)
	inner := s.answer
	s.answer = func(tool string, env []string, args string) (string, bool, bool) {
		if tool == "npm" && strings.HasPrefix(args, "config list --json") {
			return `{"userconfig":"C:\\Users\\ann\\.npmrc","ignore-scripts":true,"min-release-age":2,"before":null}`, true, true
		}
		if inner != nil {
			return inner(tool, env, args)
		}
		return "", false, false
	}
	rep, _ := d631Run(t, s)
	d66Check(t, rep, "npm", "the shell would run npm of Windows, /usr/bin/npm, which reads the settings of Windows and not those of this distribution. Only the sch of Windows, run in Windows, can protect and check it. Or install npm in this distribution", false)
}
