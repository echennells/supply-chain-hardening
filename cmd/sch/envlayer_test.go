//go:build linux || darwin

package main

// 2D polish, the macOS env layer (DECISION FOR ERIC). No macOS shell reads
// /etc/profile.d or /etc/environment (root.EnvLayerSupported), so on macOS
// the default apply writes no env layer and says so in one note, and an
// explicit --env-layer is refused before anything runs. On Linux nothing
// changes: the env layer is on by default and --env-layer is taken. The
// CONTROL on macOS is the stock-Mac evidence (an apply's preflight refused
// /etc/profile.d/supply-chain-hardening.sh: the directory does not exist)
// and go.yml's job "default apply on a stock Mac".

import (
	"bytes"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
)

const envLayerOffNote = "note: macOS shells read neither /etc/profile.d nor /etc/environment, so sch writes no env layer on macOS"

// withEnvLayer is args plus --env-layer where sch has an env layer (Linux);
// on macOS, which refuses it, args as they are (the default: off).
func withEnvLayer(args ...string) []string {
	if root.EnvLayerSupported {
		return append(args, "--env-layer")
	}
	return args
}

func TestEnvLayerFlagByPlatform(t *testing.T) {
	for _, name := range []string{"apply", "preflight"} {
		var errb bytes.Buffer
		f, ok := parseFlags(name, nil, &errb, name == "apply")
		if !ok || f.opts.EnvLayer != root.EnvLayerSupported {
			t.Fatalf("%s: default env_layer=%v ok=%v, want %v: %s", name, f.opts.EnvLayer, ok, root.EnvLayerSupported, errb.String())
		}
		errb.Reset()
		f, ok = parseFlags(name, []string{"--env-layer"}, &errb, name == "apply")
		if ok != root.EnvLayerSupported || (ok && !f.opts.EnvLayer) {
			t.Fatalf("%s --env-layer: ok=%v env_layer=%v, want ok=%v: %s", name, ok, f.opts.EnvLayer, root.EnvLayerSupported, errb.String())
		}
		want := "sch " + name + ": --env-layer: refused: macOS shells read neither /etc/profile.d nor /etc/environment"
		if !root.EnvLayerSupported && !strings.Contains(errb.String(), want) {
			t.Fatalf("%s --env-layer refused without its reason: %q", name, errb.String())
		}
		errb.Reset()
		if f, ok = parseFlags(name, []string{"--env-layer=false"}, &errb, name == "apply"); !ok || f.opts.EnvLayer {
			t.Fatalf("%s --env-layer=false: ok=%v env_layer=%v: %s", name, ok, f.opts.EnvLayer, errb.String())
		}
	}
}

func TestEnvLayerDefaultPreviewByPlatform(t *testing.T) {
	tr := fakeHost(t) // it has an /etc/profile.d: the default does not depend on one
	clearPrivEnv(t)
	before := tr.Snapshot()
	code, out, errs := runSch("", "sch", "preflight")
	tr.SameSnapshot(before)
	if code != 0 {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	steps := strings.ReplaceAll(out, envLayerOffNote, "") // the note names both paths
	wrote := strings.Contains(steps, "/etc/profile.d/supply-chain-hardening.sh") || strings.Contains(steps, "/etc/environment")
	noted := strings.Contains(out, envLayerOffNote)
	if wrote != root.EnvLayerSupported || noted == root.EnvLayerSupported {
		t.Fatalf("env layer in the preview: %v, note: %v; want %v, %v:\n%s", wrote, noted, root.EnvLayerSupported, !root.EnvLayerSupported, out)
	}
	if strings.Count(out, envLayerOffNote) > 1 {
		t.Fatalf("the note is printed more than once:\n%s", out)
	}
	// --home-only never writes the env layer: no note either.
	if code, out, errs := runSch("", "sch", "preflight", "--home-only"); code != 0 || strings.Contains(out, envLayerOffNote) {
		t.Fatalf("--home-only: %d\n%s%s", code, out, errs)
	}
}
