//go:build linux || darwin || windows

package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/verify"
)

// Decision 83, a person's whole run: npm's block goes where the npm found has
// a list of approved packages, and source builds are refused only on request.
func TestD83_OwnFiles(t *testing.T) {
	tr, run := ordinaryUser(t)
	npmIs := func(version string) {
		tr.File("/usr/local/bin/npm", "#!/bin/sh\n[ \"$1\" = --version ] && echo "+version+"\n", 0, 0, 0o755)
	}
	has := func(file, line string) bool {
		got, _ := tr.Read("/home/u/" + file)
		return regexp.MustCompile(`(?m)^` + line + `$`).MatchString(got)
	}
	record := func() string { got, _ := tr.Read(verify.UserRecordPath("/home/u/.config")); return got }
	blocks := func(want bool, out string) {
		t.Helper()
		if has(".config/pip/pip.conf", "only-binary = :all:") != want || has(".config/uv/uv.toml", "no-build = true") != want ||
			strings.Contains(record(), `"block_source_builds": true`) != want {
			t.Fatalf("source builds blocked, want %v:\n%s\n%s", want, record(), out)
		}
	}
	npmIs("12.2.3")
	out := run("", 0, "apply")
	blocks(false, out)
	if !has(".npmrc", "ignore-scripts=false") || !has(".bunfig.toml", "ignoreScripts = false") || strings.Contains(out, "npm install scripts: npm") {
		t.Errorf("npm 12:\n%s", out)
	}
	npmIs("11.19.1")
	out = run("", 0, "apply", "--block-source-builds")
	blocks(true, out)
	if !has(".npmrc", "ignore-scripts=true") || !strings.Contains(out, "npm rebuild NAME --ignore-scripts=false") {
		t.Errorf("npm 11:\n%s", out)
	}
	same := tr.Snapshot()
	run("", 0, "apply", "--block-source-builds")
	tr.SameSnapshot(same)
	blocks(false, run("", 0, "apply"))
	run("", 0, "remove")
	for _, f := range []string{".npmrc", ".bunfig.toml", ".config/pip/pip.conf", ".config/uv/uv.toml"} {
		if tr.Exists("/home/u/" + f) {
			t.Errorf("%s stays after sch remove", f)
		}
	}
}

// Decision 83: root writes the variable for every account, so it must hear of a
// tool that needs the block and of an npm that does not fit in its list.
func TestD83_RootHearsOfTheBlock(t *testing.T) {
	many := func(n int) (out []policy.Version) {
		for i := range n {
			out = append(out, policy.MustVersion(fmt.Sprintf("12.0.%d", i)))
		}
		return out
	}
	for _, tc := range []struct {
		name string
		pr   probe.Result
		want bool
	}{
		{"npm 12", probe.Result{NpmVersions: many(1)}, false},
		{"a tool that needs it", probe.Result{NpmVersions: many(1), ScriptBlockWhy: "/x/pnpm"}, true},
		{"32 npm versions", probe.Result{NpmVersions: many(32)}, false},
		{"33 npm versions", probe.Result{NpmVersions: many(33)}, true},
	} {
		var o root.Options
		enrichRootOptions(&o, tc.pr, false)
		if o.KeepScriptBlock != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, o.KeepScriptBlock, tc.want)
		}
	}
}
