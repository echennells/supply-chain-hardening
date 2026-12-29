//go:build linux || darwin || windows

package main

// Review 2E-zshenv-2, cmd/sch's half: the notes on the env layer in
// /etc/zshenv (ZSH2-5, ZSH2-4) and the one-step way out (ZSH2-5).

import (
	"bytes"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
)

// ZSH2-5: the zsh-only note was printed where root refused the env layer
// (MEASURED by the review on macos-15: --env-layer --skip-refused on a link,
// --agent-host, a uchg file), and a preview's notes spoke in the past ("the
// env layer was not written ... everything else was applied"). Now the
// zsh-only note is there only where root's line for /etc/zshenv writes the
// block, would, or finds it there; a preview's kept note says what an apply
// would do; and where an earlier apply's block stays in force the note says
// so (ZSH2-4). CONTROL: on 3807685 the refused, skipped and unchecked cases
// kept the zsh-only note, and every kept note was ZshenvKept.
func TestZSH2_5ZshenvNotes(t *testing.T) {
	line := func(outcome, detail string) string {
		var b bytes.Buffer
		report.Print(&b, []report.Result{{Op: string(root.OpMergeEnv), Dest: root.ZshenvPath, Outcome: outcome, Detail: detail}})
		return b.String()
	}
	earlier := "exists and is a symbolic link; " + root.ZshenvNotTaken + ", so the env layer was not written (decision 36); an earlier apply wrote sch's block in it (root's record names the file): what of that block the change kept is still in force"
	for _, tc := range []struct {
		name    string
		outcome string
		detail  string
		preview bool
		want    string // "" for no note on the env layer
	}{
		{"created", "created", "", false, policy.ZshenvOnlyZsh},
		{"replaced", "replaced", "", false, policy.ZshenvOnlyZsh},
		{"unchanged", "unchanged", "", false, policy.ZshenvOnlyZsh},
		{"would create", "would create", "", true, policy.ZshenvOnlyZsh},
		{"would replace", "would replace", "", true, policy.ZshenvOnlyZsh},
		{"refused", report.Refused, "exists and is a symbolic link", false, ""},
		{"skipped", report.Skipped, "not applied: step 3 was refused", false, ""},
		{"unchecked", report.Unchecked, "cannot be opened: permission denied", true, ""},
		{"kept", report.Kept, "exists and is a symbolic link", false, policy.ZshenvKept},
		{"kept, a preview", report.Kept, "exists and is a symbolic link", true, policy.ZshenvKeptNote(true, false)},
		{"kept, an earlier block", report.Kept, earlier, false, policy.ZshenvKeptNote(false, true)},
		{"kept, an earlier block, a preview", report.Kept, strings.Replace(earlier, "was not written", "would not be written", 1), true, policy.ZshenvKeptNote(true, true)},
	} {
		for _, sudo := range []bool{false, true} {
			var rs []report.Result
			out := ""
			if sudo {
				out = "== root's files\n" + line(tc.outcome, tc.detail) + "sch: done\n"
			} else {
				rs = []report.Result{{Op: string(root.OpMergeEnv), Dest: root.ZshenvPath, Outcome: tc.outcome, Detail: tc.detail}}
			}
			got := zshenvNotes([]string{"a", policy.ZshenvOnlyZsh}, rs, out, tc.preview)
			want := []string{"a"}
			if tc.want != "" {
				want = append(want, tc.want)
			}
			if strings.Join(got, "|") != strings.Join(want, "|") {
				t.Errorf("%s (sudo %v): %q", tc.name, sudo, got)
			}
		}
	}
	// No line for /etc/zshenv (Linux, --home-only, root not reached): no
	// note on it.
	if got := zshenvNotes([]string{"a", policy.ZshenvOnlyZsh}, nil, "== root's files: skipped\n", false); strings.Join(got, "|") != "a" {
		t.Errorf("no line: %q", got)
	}
	for _, n := range []string{policy.ZshenvKeptNote(true, false), policy.ZshenvKeptNote(true, true)} {
		if strings.Contains(n, " was ") || strings.Contains(n, "was applied") || !strings.Contains(n, "would") || !strings.Contains(n, "--env-layer=false") {
			t.Errorf("a preview's note: %q", n)
		}
	}
	for _, n := range []string{policy.ZshenvKeptNote(false, true), policy.ZshenvKeptNote(true, true)} {
		if !strings.Contains(n, "--env-layer=false does not take it out") || strings.Contains(n, "to go without it") {
			t.Errorf("an earlier block's note: %q", n)
		}
	}
}

// ZSH2-5: root's refusal for --agent-host over a /etc/zshenv it does not
// take names --env-layer=false --python-safe-path=false
// --uv-exclude-newer-env=false (TestZSH2_5RefusalNamesTheWholeWayOut). Taken
// together with --agent-host, those flags parse in one run, where
// --env-layer=false alone is refused (POL1-7, exit 2). CONTROL: the
// --env-layer=false alone case, refused.
func TestZSH2_5WayOutIsOneStep(t *testing.T) {
	for _, tc := range []struct {
		args []string
		ok   bool
	}{
		{[]string{"--agent-host", "--env-layer=false", "--python-safe-path=false", "--uv-exclude-newer-env=false"}, true},
		{[]string{"--python-safe-path", "--env-layer=false", "--python-safe-path=false"}, true},
		{[]string{"--uv-exclude-newer-env", "--env-layer=false", "--uv-exclude-newer-env=false"}, true},
		{[]string{"--agent-host", "--env-layer=false"}, false},
	} {
		var errb bytes.Buffer
		if _, ok := parseFlags("apply", tc.args, &errb, true); ok != tc.ok {
			t.Errorf("%v: ok %v, want %v: %s", tc.args, ok, tc.ok, errb.String())
		}
	}
}

// ZSH2-1: an unchecked step is neither a refusal nor a change, and is not
// counted as a file checked (report.Summary), so a preflight that could not
// read /etc/zshenv does not end "1 refused" (exit 1).
func TestZSH2_1UncheckedIsNotARefusal(t *testing.T) {
	rs := []report.Result{
		{Op: string(root.OpWriteFile), Dest: "/etc/npmrc", Outcome: "would create"},
		{Op: string(root.OpMergeEnv), Dest: root.ZshenvPath, Outcome: report.Unchecked},
	}
	if report.AnyRefused(rs) || countAllRefused(rs) != 0 {
		t.Fatal("unchecked counts as refused")
	}
	if checked, changed, refused := report.Summary(rs); checked != 1 || changed != 1 || refused != 0 {
		t.Fatalf("summary %d checked, %d changed, %d refused", checked, changed, refused)
	}
}
