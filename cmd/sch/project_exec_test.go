//go:build linux || darwin

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/projectscan"
)

// Run the launch in a child so a regression that really execs the inert
// fixture cannot replace the test runner. Change the file at the exact point
// between the two lookups, without sleeps or production-only test switches.
func TestProjectLaunchReplacement(t *testing.T) {
	if !projectscan.UserAllowed() {
		if code := cmdProjectExec([]string{"--project", "--", "/bin/sh", "-c", "exit 91"}, os.Stdout, os.Stderr); code != 126 {
			t.Fatal("privileged launch was not refused")
		}
		return
	}
	if which := os.Getenv("SCH_TEST_LAUNCH_CHILD"); which != "" {
		runReplacement(t, which)
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	for _, which := range []string{"unchanged", "script", "in-place", "script-tail", "review-output", "direct", "env", "missing", "new-path-winner", "symlink", "manifest"} {
		t.Run(which, func(t *testing.T) {
			root, err := os.MkdirTemp(home, ".sch-launch-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(root)
			for _, dir := range []string{"earlier", "tools", "checkout"} {
				if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(self, "-test.run=^TestProjectLaunchReplacement$")
			cmd.Dir = filepath.Join(root, "checkout")
			cmd.Env = []string{"SCH_TEST_LAUNCH_CHILD=" + which, "HOME=" + home, "PATH=" + root + "/earlier:" + root + "/tools:/usr/bin:/bin"}
			out, err := cmd.CombinedOutput()
			if e, ok := err.(*exec.ExitError); which == "unchanged" && ok && e.ExitCode() == 73 {
				return
			}
			if which == "unchanged" || err != nil {
				t.Fatalf("unexpected launch or failed check: %v %s", err, out)
			}
		})
	}
}

// Let a harmless review item synchronize a real cmdProjectExec call with
// an edit. The original report alone would permit this non-strict launch.
type editOnReview struct {
	bytes.Buffer
	edit func()
}

func (w *editOnReview) Write(b []byte) (int, error) {
	if w.edit != nil {
		w.edit()
		w.edit = nil
	}
	return w.Buffer.Write(b)
}

func runReplacement(t *testing.T, which string) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(wd)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tool := filepath.Join(dir, "tools", "example")
	interpreter := filepath.Join(dir, "tools", "demo-interpreter")
	write := func(name, text string) { check(os.WriteFile(name, []byte(text), 0700)) }
	const inert = "#!/bin/sh\nexit 73\n"
	longHeader := "#!/bin/sh\n#" + strings.Repeat("x", 300) + "\n"
	write("package.json", "{}")
	write(interpreter, inert)
	switch which {
	case "review-output":
		write(tool, inert)
		write("package.json", `{"scripts":{"dev":"node init"}}`)
		out := &editOnReview{edit: func() {
			write("new", `{"scripts":{"dev":"echo changed"}}`)
			check(os.Rename("new", "package.json"))
		}}
		code := cmdProjectExec([]string{"--project", "--", "example"}, os.Stdout, out)
		if code != 126 || out.edit != nil || !strings.Contains(out.String(), "project files changed") {
			t.Fatalf("changed checkout was not refused: %d %s", code, out)
		}
		return
	case "script-tail":
		write(tool, longHeader+"exit 73\n")
	case "direct", "missing":
		write(tool, "#!"+interpreter+"\n")
	case "env", "new-path-winner":
		write(tool, "#!/usr/bin/env demo-interpreter\n")
	case "symlink":
		check(os.Symlink(interpreter, tool))
	default:
		write(tool, inert)
	}
	report, recheck := projectscan.InspectForLaunch(false)
	if report.ExitCode(true) != 0 || report.Files != 1 {
		t.Fatalf("fixture failed: %+v", report)
	}
	reached := false
	err = launchProject([]string{"example"}, func() bool {
		reached = true
		next := filepath.Join(dir, "tools", "next")
		write(next, inert)
		switch which {
		case "script":
			check(os.Rename(next, tool))
		case "in-place":
			write(tool, "#!/bin/sh\nexit 74\n")
		case "script-tail":
			write(tool, longHeader+"exit 74\n")
			// Force a distinct timestamp even on coarse filesystems.
			past := time.Unix(1600000000, 0)
			check(os.Chtimes(tool, past, past))
		case "missing":
			check(os.Remove(interpreter))
		case "direct", "env":
			check(os.Rename(next, interpreter))
		case "new-path-winner":
			check(os.Rename(next, filepath.Join(dir, "earlier", "demo-interpreter")))
		case "symlink":
			check(os.Symlink(next, tool+".link"))
			check(os.Rename(tool+".link", tool))
		case "manifest":
			write("package.json", `{"scripts":{"dev":"echo changed"}}`)
		case "unchanged":
		default:
			t.Fatal("unknown fixture")
		}
		return recheck()
	})
	want := "command, interpreter or PATH changed"
	if which == "manifest" {
		want = "project files changed"
	}
	if which == "missing" {
		want = "cannot verify an interpreter"
	}
	if !reached || err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("wrong refusal: %v", err)
	}
}
