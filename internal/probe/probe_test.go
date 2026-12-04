//go:build linux || darwin

package probe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/render"
)

func writeFakeTool(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// Rule 1.4 / decision 1: Run() as root MUST return an empty Result without
// reading env vars or executing any binary.
func TestRunAsRootReturnsEmpty(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only guard check")
	}
	binDir := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	writeFakeTool(t, binDir, "npm", "touch "+marker+"\necho 11.19.1")
	t.Setenv("PATH", binDir)
	t.Setenv("XDG_CONFIG_HOME", "/tmp/should-not-read")

	r := Run("/root")
	if r.Probed || r.NpmVersion != nil || r.XDGConfigHome != "" || r.HasMaven {
		t.Fatalf("Run as root returned non-empty result: %+v", r)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("Run as root executed a tool (marker exists)")
	}
}

func TestProbeToolsPreReleaseAndCleanEnv(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	binDir := filepath.Join(root, "bin")
	relDir := filepath.Join(root, "rel")
	for _, d := range []string{home, binDir, relDir, filepath.Join(home, ".composer")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	envDump := filepath.Join(root, "npm-env.txt")
	cwdDump := filepath.Join(root, "npm-cwd.txt")
	relMarker := filepath.Join(root, "rel-ran")

	// Decision 16: pre-release versions must strip cleanly to X.Y.Z.
	writeFakeTool(t, binDir, "npm", `
if [ "$1" = "--version" ]; then
  /usr/bin/env > "`+envDump+`"
  pwd > "`+cwdDump+`"
  echo "11.19.1-rc.2"
  exit 0
fi
if [ "$1" = "config" ] && [ "$2" = "get" ] && [ "$3" = "globalconfig" ]; then
  echo "`+home+`/.nvm/etc/npmrc"
  exit 0
fi
exit 1
`)
	writeFakeTool(t, binDir, "pnpm", `echo "10.34.6-beta.1"`)
	writeFakeTool(t, binDir, "yarn", `echo "4.9.4-canary.0"`)
	writeFakeTool(t, binDir, "bun", `echo "1.2.23-rc.1"`)
	// Apt Composer format (omits "version") with a leading warning line.
	writeFakeTool(t, binDir, "composer", `echo "Do not run Composer as root!"; echo "Composer 2.7.1 2024-02-09 15:26:28"`)
	writeFakeTool(t, binDir, "poetry", `echo "Poetry (version 2.3.1-alpha.1)"`)
	writeFakeTool(t, binDir, "bundle", `echo "Bundler version 2.4.20"`)
	writeFakeTool(t, binDir, "python3", `
if [ "$1" = "--version" ]; then echo "Python 3.10.12"; exit 0; fi
if [ "$1" = "-m" ] && [ "$2" = "pip" ] && [ "$3" = "--version" ]; then echo "pip 24.0 from /usr/lib"; exit 0; fi
if [ "$1" = "-m" ] && [ "$2" = "pip" ] && [ "$3" = "install" ]; then echo "Usage: pip install [options]"; exit 0; fi
exit 1
`)
	// Relative PATH entry must NEVER be executed.
	writeFakeTool(t, relDir, "dotnet", `touch "`+relMarker+`"`)

	// Also plant an nvm package.json to verify passive npm version discovery.
	nvmPkg := filepath.Join(home, ".nvm", "versions", "node", "v24.0.0", "lib", "node_modules", "npm")
	if err := os.MkdirAll(nvmPkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nvmPkg, "package.json"), []byte("{\n  \"name\": \"npm\",\n  \"version\": \"11.4.0-next.1\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		"PATH":              ".:./rel:" + binDir,
		"NPM_CONFIG_PREFIX": "/evil/prefix",
		"PREFIX":            "/evil/prefix",
		"NODE_OPTIONS":      "--require=/evil.js",
		"XDG_CONFIG_HOME":   filepath.Join(home, ".xdg"),
		"CARGO_HOME":        "relative/bad", // must be rejected
	}
	sys := &sysDirs{
		etcXDG:      filepath.Join(root, "no-etc-xdg"),
		binDirs:     []string{binDir},
		npmBins:     []string{filepath.Join(binDir, "npm")},
		pnpmDirs:    []string{binDir},
		nPrefixRoot: filepath.Join(root, "no-n"),
	}

	r := runWith(home, 1000, env, sys)
	if !r.Probed {
		t.Fatal("expected Probed=true")
	}
	checkVer := func(name string, got *policy.Version, want string) {
		t.Helper()
		if got == nil || got.String() != want {
			t.Errorf("%s = %v; want %s", name, got, want)
		}
	}
	checkVer("npm", r.NpmVersion, "11.19.1")
	checkVer("pnpm", r.PnpmVersion, "10.34.6")
	checkVer("yarn", r.YarnVersion, "4.9.4")
	checkVer("bun", r.BunVersion, "1.2.23")
	checkVer("composer", r.ComposerVersion, "2.7.1")
	checkVer("poetry", r.PoetryVersion, "2.3.1")
	checkVer("bundler", r.BundlerVersion, "2.4.20")
	checkVer("python3", r.PythonVersion, "3.10.12")
	checkVer("pip", r.PipVersion, "24.0")
	if !r.PipChecked || r.PipHasUploadedPriorTo {
		t.Errorf("pip check = (%v, %v); want (true, false)", r.PipChecked, r.PipHasUploadedPriorTo)
	}
	if len(r.NpmVersions) != 2 || r.NpmVersions[0].String() != "11.19.1" || r.NpmVersions[1].String() != "11.4.0" {
		t.Errorf("NpmVersions = %v; want [11.19.1 11.4.0]", r.NpmVersions)
	}
	if r.NpmGlobalConfig != filepath.Join(home, ".nvm", "etc", "npmrc") || !r.NpmGlobalIsUser {
		t.Errorf("NpmGlobal = (%q, %v)", r.NpmGlobalConfig, r.NpmGlobalIsUser)
	}
	if r.XDGConfigHome != filepath.Join(home, ".xdg") || !r.HasXDGEnv || r.HasEtcXDG {
		t.Errorf("XDG = (%q, env=%v, etc=%v)", r.XDGConfigHome, r.HasXDGEnv, r.HasEtcXDG)
	}
	if r.CargoHome != "" {
		t.Errorf("relative CARGO_HOME accepted: %q", r.CargoHome)
	}
	if !r.HasDotComposer || r.HasConfigComposer {
		t.Errorf("composer dirs = (%v, %v)", r.HasDotComposer, r.HasConfigComposer)
	}
	if r.HasDotnet {
		t.Error("dotnet detected via relative PATH")
	}
	if _, err := os.Stat(relMarker); !os.IsNotExist(err) {
		t.Error("relative PATH tool was executed")
	}

	// Verify child ran in "/" with stripped env.
	cwd, err := os.ReadFile(cwdDump)
	if err != nil || strings.TrimSpace(string(cwd)) != "/" {
		t.Fatalf("child cwd = %q (%v); want /", cwd, err)
	}
	ed, err := os.ReadFile(envDump)
	if err != nil {
		t.Fatal(err)
	}
	eds := string(ed)
	for _, bad := range []string{"NPM_CONFIG_PREFIX=", "PREFIX=/evil", "NODE_OPTIONS="} {
		if strings.Contains(eds, bad) {
			t.Errorf("hostile env %q leaked to child:\n%s", bad, eds)
		}
	}
	if !strings.Contains(eds, "npm_config_userconfig=/dev/null") {
		t.Errorf("clean npm env missing:\n%s", eds)
	}

	// Verify SkippedProtections reports every version-tier gap for these old tools.
	s := render.Defaults()
	s.AgentHost = true
	skips := SkippedProtections(s, r)
	joined := strings.Join(skips, "\n")
	for _, want := range []string{
		"pnpm exotic-dependency blocking",
		"Yarn publish-age gate",
		"bun minimumReleaseAge",
		"Composer audit blocking",
		"COMPOSER_SKIP_SCRIPTS",
		"Composer publish-age gate",
		"Poetry publish-age gate",
		"Bundler publish-age gate",
		"pip native age gate",
		"PYTHONSAFEPATH",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("SkippedProtections missing %q:\n%s", want, joined)
		}
	}
}
