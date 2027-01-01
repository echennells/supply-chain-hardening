//go:build linux || darwin || windows

package main

// Decision 33: the env layer is on by default on both platforms; on macOS it
// is sch's block in /etc/zshenv, and a macOS apply or preflight that writes
// it says, once, that only zsh reads it. POL1-7: --agent-host,
// --python-safe-path and --uv-exclude-newer-env only add variables to the
// env layer, so with --env-layer=false or --home-only they are refused before
// anything runs (=false for each is taken). CONTROL: on 0460de3 macOS
// refused --env-layer, wrote no env layer by default, and took the three
// flags with the env layer off on both platforms.

import (
	"bytes"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// withEnvLayer is args plus --env-layer.
func withEnvLayer(args ...string) []string { return append(args, "--env-layer") }

func TestEnvLayerFlagOnBothPlatforms(t *testing.T) {
	for _, name := range []string{"apply", "preflight"} {
		var errb bytes.Buffer
		f, ok := parseFlags(name, nil, &errb, name == "apply")
		if !ok || !f.opts.EnvLayer {
			t.Fatalf("%s: default env_layer=%v ok=%v: %s", name, f.opts.EnvLayer, ok, errb.String())
		}
		f, ok = parseFlags(name, []string{"--env-layer"}, &errb, name == "apply")
		if !ok || !f.opts.EnvLayer {
			t.Fatalf("%s --env-layer: ok=%v env_layer=%v: %s", name, ok, f.opts.EnvLayer, errb.String())
		}
		if f, ok = parseFlags(name, []string{"--env-layer=false"}, &errb, name == "apply"); !ok || f.opts.EnvLayer {
			t.Fatalf("%s --env-layer=false: ok=%v env_layer=%v: %s", name, ok, f.opts.EnvLayer, errb.String())
		}
	}
}

func TestPOL1_7EnvOnlyFlagsNeedTheEnvLayer(t *testing.T) {
	testfs.NotOnWindows(t, "only the half that writes for all accounts does this, and sch on Windows has none yet")
	for _, tc := range []struct {
		args []string
		ok   bool
		want string
	}{
		{[]string{"--agent-host"}, true, ""},
		{[]string{"--python-safe-path", "--uv-exclude-newer-env"}, true, ""},
		{[]string{"--agent-host", "--env-layer=false"}, false, "refused: UV_EXCLUDE_NEWER would be exported only by the env layer, which --env-layer=false does not write"},
		{[]string{"--agent-host", "--uv-exclude-newer-env=false", "--env-layer=false"}, true, ""},
		{[]string{"--agent-host", "--python-safe-path", "--env-layer=false"}, false, "PYTHONSAFEPATH and UV_EXCLUDE_NEWER would be exported only by the env layer, which --env-layer=false does not write"},
		{[]string{"--python-safe-path", "--env-layer=false"}, false, "PYTHONSAFEPATH would be exported only by the env layer, which --env-layer=false does not write"},
		{[]string{"--uv-exclude-newer-env", "--home-only"}, false, "UV_EXCLUDE_NEWER would be exported only by the env layer, which --home-only does not write"},
		{[]string{"--agent-host", "--home-only"}, false, "which --home-only does not write"},
		{[]string{"--agent-host", "--python-safe-path=false", "--uv-exclude-newer-env=false", "--env-layer=false"}, true, ""},
		{[]string{"--agent-host", "--python-safe-path=false", "--home-only"}, false, "UV_EXCLUDE_NEWER would be"},
		{[]string{"--python-safe-path=false", "--uv-exclude-newer-env=false", "--home-only"}, true, ""},
	} {
		for _, name := range []string{"apply", "preflight"} {
			var errb bytes.Buffer
			_, ok := parseFlags(name, tc.args, &errb, name == "apply")
			if ok != tc.ok || !strings.Contains(errb.String(), tc.want) {
				t.Errorf("%s %v: ok=%v, want %v; stderr %q, want %q", name, tc.args, ok, tc.ok, errb.String(), tc.want)
			}
			if !tc.ok && !strings.Contains(errb.String(), "sch "+name+": refused: ") {
				t.Errorf("%s %v: the refusal does not say so: %q", name, tc.args, errb.String())
			}
		}
	}
	// What root-apply takes on stdin is held to the same rule.
	for in, ok := range map[string]bool{
		`{"release_age_hours":48,"env_layer":false,"agent_host":true}`:                                                       false,
		`{"release_age_hours":48,"env_layer":false,"python_safe_path":true}`:                                                 false,
		`{"release_age_hours":48,"env_layer":false,"uv_exclude_newer_env":true}`:                                             false,
		`{"release_age_hours":48,"env_layer":false,"agent_host":true,"python_safe_path":false,"uv_exclude_newer_env":false}`: true,
		`{"release_age_hours":48,"env_layer":true,"agent_host":true}`:                                                        true,
	} {
		if _, err := root.ParseOptions(strings.NewReader(in)); (err == nil) != ok || (!ok && !strings.Contains(err.Error(), "only by the env layer, and env_layer is false")) {
			t.Errorf("root options %s: %v, want ok=%v", in, err, ok)
		}
	}
}

func TestEnvLayerDefaultPreviewByPlatform(t *testing.T) {
	testfs.NotOnWindows(t, "only the half that writes for all accounts does this, and sch on Windows has none yet")
	tr := fakeHost(t)
	clearPrivEnv(t)
	before := tr.Snapshot()
	code, out, errs := runSch("", "sch", "preflight")
	tr.SameSnapshot(before)
	if code != 0 {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	note := "note: " + policy.ZshenvOnlyZsh
	steps := strings.ReplaceAll(out, note, "")
	linux := strings.Contains(steps, "/etc/profile.d/supply-chain-hardening.sh") && strings.Contains(steps, "/etc/environment")
	mac := strings.Contains(steps, "merge_env /etc/zshenv") || strings.Contains(steps, "/etc/zshenv")
	switch {
	case root.ZshenvLayer() && (!mac || linux || strings.Count(out, note) != 1):
		t.Fatalf("macOS: zshenv %v, profile.d %v, note %d times:\n%s", mac, linux, strings.Count(out, note), out)
	case !root.ZshenvLayer() && (!linux || mac || strings.Contains(out, note)):
		t.Fatalf("linux: profile.d %v, zshenv %v:\n%s", linux, mac, out)
	}
	// --home-only and --env-layer=false write no env layer: no note either.
	for _, args := range [][]string{{"--home-only"}, {"--env-layer=false"}} {
		if code, out, errs := runSch("", append([]string{"sch", "preflight"}, args...)...); code != 0 || strings.Contains(out, note) || strings.Contains(out, "/etc/zshenv") {
			t.Fatalf("%v: %d\n%s%s", args, code, out, errs)
		}
	}
}
