package main

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// What sch apply writes for an account that has a current version of each tool,
// for the comparison with the Action (docs/v3/action-and-host.md). The versions
// are those of tests/ci/17-host-differences.bats. Maven, Gradle and NuGet are
// left out: their files are no lists of settings.
func TestHostSettingsList(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the list is the one of Linux")
	}
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	tr := testfs.New(t)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", testfs.UID, testfs.UserGID, 0o755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	v := func(s string) *policy.Version { x := policy.MustVersion(s); return &x }
	pr := probe.Result{Probed: true, NpmVersions: []policy.Version{*v("12.2.3")}, NpmVersion: v("12.2.3"),
		PnpmVersion: v("12.29.0"), YarnVersion: v("4.19.0"), BunVersion: v("1.4.5"), ComposerVersion: v("2.11.4"),
		BundlerVersion: v("4.1.2"), PipCandidate: true, HasPoetry: true, HasUV: true}
	p, _, err := buildUserPlan(r, trust.User(testfs.UID), testfs.UID, testfs.UserGID, "/home/u", "/home/u",
		flags{opts: root.Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}}, pr)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, s := range p.Steps {
		// macOS has other folders for some of these files, with the same settings.
		if name, ok := strings.CutPrefix(s.Dest, "/home/u/"); ok && s.Content != nil {
			files[name] = *s.Content
		}
	}
	if len(files) < 12 {
		t.Fatalf("only %d files", len(files))
	}
	testfs.SameSettings(t, filepath.Join("..", "..", "tests", "ci", "host-settings", "files.txt"), files)
}
