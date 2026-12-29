//go:build linux || darwin || windows

package main

// Review 2E-zshenv-followup-1, cmd/sch's half: ZFU1-1 (a preflight counts
// what only root can check, and does not pass where the apply it previews
// may refuse the run) and ZFU1-6 (the note after a write into a file only
// its owner and group read).

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
)

// ZFU1-1: an unchecked /etc/zshenv (the person may not read it) was counted
// nowhere, and under --env-layer the preflight exited 0 where the apply
// refuses the whole run if root does not take the file. The summary now
// counts it, and a preflight with the env layer asked for (not the default)
// exits 1 saying why; the default env layer, which never refuses the run for
// the host's file (decision 36), and a dry run, which root itself runs
// through sudo, do not. CONTROL: the same results without the unchecked
// line say nothing.
func TestZFU1_1PreflightCountsUnchecked(t *testing.T) {
	rs := []report.Result{
		{Op: string(root.OpWriteFile), Dest: "/etc/npmrc", Outcome: "would create"},
		{Op: string(root.OpMergeEnv), Dest: root.ZshenvPath, Outcome: report.Unchecked},
	}
	explicit := root.Options{ReleaseAgeHours: 48, EnvLayer: true}
	def := explicit
	def.EnvLayerDefault = true
	agent := explicit
	agent.AgentHost = true
	for _, tc := range []struct {
		name      string
		rs        []report.Result
		preflight bool
		o         root.Options
		suffix    string
		stop      bool
	}{
		{"--env-layer", rs, true, explicit, ", 1 unchecked", true},
		{"--agent-host", rs, true, agent, ", 1 unchecked", true},
		{"the default env layer", rs, true, def, ", 1 unchecked", false},
		{"a dry run", rs, false, explicit, ", 1 unchecked", false},
		{"CONTROL: nothing unchecked", rs[:1], true, explicit, "", false},
	} {
		suffix, stop := uncheckedSummary(tc.rs, tc.preflight, tc.o)
		if suffix != tc.suffix || (stop != "") != tc.stop || (tc.stop && !strings.Contains(stop, "sch apply --dry-run asks root")) {
			t.Errorf("%s: %q %q", tc.name, suffix, stop)
		}
	}
}

// ZFU1-6: after root wrote the block into a /etc/zshenv whose kept mode
// lets only its owner and group read it, the note said every zsh reads the
// file. The note now follows root's line: where it says the mode keeps
// other accounts out, so does the note, in this process or through sudo.
// CONTROL: a line without those words keeps ZshenvOnlyZsh.
func TestZFU1_6TheNoteFollowsTheKeptMode(t *testing.T) {
	detail := "its mode 0600 is kept, " + root.ZshenvOwnerGroupOnly + ": the zsh of every other account skips it"
	for _, outcome := range []string{"replaced", "unchanged", "would replace"} {
		for _, tc := range []struct {
			detail string
			want   string
		}{{detail, policy.ZshenvOwnerGroupOnly}, {"", policy.ZshenvOnlyZsh}} {
			rs := []report.Result{{Op: string(root.OpMergeEnv), Dest: root.ZshenvPath, Outcome: outcome, Detail: tc.detail}}
			got := zshenvNotes([]string{"a", policy.ZshenvOnlyZsh, policy.ZshenvOwnerGroupOnly}, rs, "", false)
			if strings.Join(got, "|") != "a|"+tc.want {
				t.Errorf("%s %q: %q", outcome, tc.detail, got)
			}
		}
	}
	if strings.Contains(policy.ZshenvOwnerGroupOnly, "every zsh reads") {
		t.Errorf("the note: %q", policy.ZshenvOwnerGroupOnly)
	}
}
