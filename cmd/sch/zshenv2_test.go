//go:build linux || darwin

package main

// ZSH1-2 (decision 36): a default macOS sch apply goes on with the rest
// when root does not take the host's /etc/zshenv as it is, leaving the env
// layer out with a note that says why and names --env-layer=false; sch verify
// shows the layer as a gap. --env-layer asked for, or an env-only variable,
// still refuses. CONTROL: on d3dd6ec the default apply refused as a whole
// (review 2E-zshenv-1, p2-p4), and env_layer_default did not exist.

import (
	"bytes"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
)

// The default is told from the flag: env_layer_default only where the env
// layer is /etc/zshenv (macOS), with nothing that needs the env layer.
func TestZSH1_2EnvLayerDefaultFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		def  bool
	}{
		{nil, true},
		{[]string{"--env-layer"}, false},
		{[]string{"--env-layer=true"}, false},
		{[]string{"--env-layer=false"}, false},
		{[]string{"--home-only"}, false},
		{[]string{"--agent-host"}, false},
		{[]string{"--python-safe-path"}, false},
		{[]string{"--uv-exclude-newer-env"}, false},
		{[]string{"--agent-host", "--uv-exclude-newer-env=false"}, true},
		{[]string{"--agent-host", "--python-safe-path", "--uv-exclude-newer-env=false"}, false},
		{[]string{"--release-age-hours", "72", "--podman"}, true},
	} {
		for _, name := range []string{"apply", "preflight"} {
			var errb bytes.Buffer
			f, ok := parseFlags(name, tc.args, &errb, name == "apply")
			if !ok {
				t.Fatalf("%s %v: %s", name, tc.args, errb.String())
			}
			if want := tc.def && root.ZshenvLayer(); f.opts.EnvLayerDefault != want {
				t.Errorf("%s %v: env_layer_default %v, want %v", name, tc.args, f.opts.EnvLayerDefault, want)
			}
		}
	}
}

// The note: ZshenvKept in place of ZshenvOnlyZsh when root's result for
// /etc/zshenv is kept, whether root ran in this process or through sudo.
// ZSH2-5: the zsh-only note only where the block is written, would be, or is
// there; none where the env layer was refused, skipped or not checked.
func TestZSH1_2ZshenvKeptNote(t *testing.T) {
	kept := []report.Result{{Op: string(root.OpMergeEnv), Dest: "/etc/npmrc", Outcome: "created"},
		{Op: string(root.OpMergeEnv), Dest: root.ZshenvPath, Outcome: report.Kept, Detail: "exists and is a symbolic link; " + root.ZshenvNotTaken}}
	var printed bytes.Buffer
	report.Print(&printed, kept)
	base := []string{"a", policy.ZshenvOnlyZsh, "b"}
	only := []string{"a", "b", policy.ZshenvOnlyZsh}
	none := []string{"a", "b"}
	for _, tc := range []struct {
		name string
		rs   []report.Result
		out  string
		want []string
	}{
		{"in this process", kept, "", []string{"a", "b", policy.ZshenvKept}},
		{"through sudo", nil, "== root\n" + printed.String() + "sch: done\n", []string{"a", "b", policy.ZshenvKept}},
		{"refused", []report.Result{{Op: string(root.OpMergeEnv), Dest: root.ZshenvPath, Outcome: report.Refused}}, "", none},
		{"another file kept", []report.Result{{Op: string(root.OpMergeEnv), Dest: "/etc/environment", Outcome: report.Kept}}, "", none},
		{"written", []report.Result{{Op: string(root.OpMergeEnv), Dest: root.ZshenvPath, Outcome: "created"}}, "created       merge_env       /etc/zshenv\n", only},
		{"a detail that quotes the words", nil, "created       write_file      /etc/npmrc: kept merge_env /etc/zshenv\n", none},
	} {
		got := zshenvNotes(append([]string(nil), base...), tc.rs, tc.out, false)
		if strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
	if !strings.Contains(policy.ZshenvKept, "--env-layer=false") || !strings.Contains(policy.ZshenvKept, "sch verify shows the env layer as a gap") {
		t.Fatalf("the note: %q", policy.ZshenvKept)
	}
}

// macOS, root as the invoker: the whole run, end to end.
func TestZSH1_2DefaultApplyLeavesAHostZshenvAlone(t *testing.T) {
	if !root.ZshenvLayer() {
		t.Skip("the env layer is /etc/zshenv on macOS only")
	}
	tr := fakeHost(t)
	clearPrivEnv(t)
	tr.File("/etc/static-zshenv", "export HOSTVAR=1\n", 0, 0, 0o644)
	tr.Link(root.ZshenvPath, "static-zshenv", 0, 0)
	only, keptNote := "note: "+policy.ZshenvOnlyZsh, "note: "+policy.ZshenvKept

	// The preview says what the apply would do (ZSH2-5).
	code, out, errs := runSch("", "sch", "preflight")
	if code != 0 || !strings.Contains(out, "kept ") || strings.Count(out, "note: "+policy.ZshenvKeptNote(true, false)) != 1 || strings.Contains(out, keptNote) || strings.Contains(out, only) {
		t.Fatalf("preflight: %d\n%s%s", code, out, errs)
	}
	// --env-layer asked for: refused, naming the way out; nothing written.
	before := tr.Snapshot()
	code, out, errs, _ = runSchWD("", "sch", "apply", "--env-layer")
	if code != 1 || !strings.Contains(out, "refused") || !strings.Contains(out, "--env-layer=false") || strings.Contains(out, keptNote) {
		t.Fatalf("apply --env-layer: %d\n%s%s", code, out, errs)
	}
	tr.SameSnapshot(before)
	// The default: the rest applied, the layer left out, said once.
	code, out, errs, _ = runSchWD("", "sch", "apply")
	if code != 0 || strings.Count(out, keptNote) != 1 || strings.Contains(out, only) {
		t.Fatalf("apply: %d\n%s%s", code, out, errs)
	}
	var line string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "kept ") && strings.Contains(l, root.ZshenvPath+":") {
			line = l
		}
	}
	if !strings.Contains(line, "symbolic link") || !strings.Contains(line, "--env-layer=false") {
		t.Fatalf("no kept line for /etc/zshenv naming --env-layer=false:\n%s", out)
	}
	if !tr.Exists("/etc/npmrc") || !tr.Exists(root.PipConfigDir+"/pip.conf") || !tr.Exists("/var/roothome/.npmrc") {
		t.Fatalf("the rest was not applied:\n%s", out)
	}
	if st, _ := tr.Stat(root.ZshenvPath); st == nil || st.Mode&0o170000 != 0o120000 {
		t.Fatal("/etc/zshenv is no longer the host's link")
	}
	// An env-only variable needs the layer: refused.
	code, out, errs, _ = runSchWD("", "sch", "apply", "--agent-host")
	if code != 1 || !strings.Contains(out, "--env-layer=false") {
		t.Fatalf("apply --agent-host: %d\n%s%s", code, out, errs)
	}
}
