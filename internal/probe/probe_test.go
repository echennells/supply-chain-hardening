//go:build linux || darwin

package probe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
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
// reading env vars or executing any binary. Decision 68's gates, which look
// for mvn, gradle, dotnet and java without a trust rule, are not reached
// either: as root none is set, whatever the PATH or JAVA_HOME has.
func TestRunAsRootReturnsEmpty(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only guard check")
	}
	tr := testfs.New(t)
	tr.Dirs("/usr/bin")
	marker := filepath.Join(t.TempDir(), "ran")
	tr.File("/usr/bin/npm", "#!/bin/sh\ntouch "+marker+"\necho 11.19.1\n", 0, 0, 0o755)
	for _, tool := range []string{"mvn", "gradle", "dotnet", "java"} {
		tr.File("/usr/bin/"+tool, "#!/bin/sh\ntouch "+marker+"\n", 0, 0, 0o755)
	}
	tr.Dir("/opt", 0, 0, 0o777)
	tr.Dir("/opt/jdk", 0, 0, 0o777)
	tr.Dir("/opt/jdk/bin", 0, 0, 0o777)
	tr.File("/opt/jdk/bin/java", "#!/bin/sh\ntouch "+marker+"\n", 0, 0, 0o777)
	res, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	t.Setenv("PATH", "/usr/bin")
	t.Setenv("XDG_CONFIG_HOME", "/tmp/should-not-read")
	t.Setenv("JAVA_HOME", "/opt/jdk")

	if UserWorkDir() != "" {
		t.Fatal("working directory available as root")
	}
	r := Run(res, trust.Root(), "/root")
	if r.Probed || r.NpmVersion != nil || r.XDGConfigHome != "" || r.HasMaven || r.HasGradle || r.HasDotnet {
		t.Fatalf("Run as root returned non-empty result: %+v", r)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("Run as root executed a tool (marker exists)")
	}
}

func TestProbeToolsPreReleaseAndCleanEnv(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	home := "/home/u"
	binDir := "/bin"
	for _, d := range []string{
		filepath.Join(root, "home", "u", ".composer"),
		filepath.Join(root, "bin"),
		filepath.Join(root, "rel"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Create dump dir outside fake root so tool scripts can write evidence.
	outDir := t.TempDir()
	envDump := filepath.Join(outDir, "npm-env.txt")
	cwdDump := filepath.Join(outDir, "npm-cwd.txt")
	relMarker := filepath.Join(outDir, "rel-ran")

	hostBin := filepath.Join(root, "bin")
	hostRel := filepath.Join(root, "rel")

	// npm: a pre-release line is dropped, as v2 drops it (S3C2-7,
	// TestNpmVersionLinesAreV2s); the other tools read the X.Y.Z in theirs.
	writeFakeTool(t, hostBin, "npm", `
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
	writeFakeTool(t, hostBin, "pnpm", `echo "10.34.6-beta.1"`)
	writeFakeTool(t, hostBin, "yarn", `echo "4.9.4-canary.0"`)
	writeFakeTool(t, hostBin, "bun", `echo "1.2.23-rc.1"`)
	writeFakeTool(t, hostBin, "composer", `echo "Composer version 2.7.7"`)
	writeFakeTool(t, hostBin, "poetry", `
[ "$*" = "--no-plugins --version" ] && [ -z "$COMPOSER_ALLOW_SUPERUSER" ] || exit 1
echo "Poetry (version 2.3.1-alpha.1)"`)
	writeFakeTool(t, hostBin, "bundle", `echo "Bundler version 2.4.20"`)
	writeFakeTool(t, hostBin, "python3", `
if [ "$1" = "--version" ]; then echo "Python 3.10.12"; exit 0; fi
if [ "$1" = "-m" ] && [ "$2" = "pip" ] && [ "$3" = "--version" ]; then echo "pip 24.0 from /usr/lib"; exit 0; fi
if [ "$1" = "-m" ] && [ "$2" = "pip" ] && [ "$3" = "install" ]; then echo "Usage: pip install [options]"; exit 0; fi
exit 1
`)
	// Relative PATH entry must NEVER be executed.
	writeFakeTool(t, hostRel, "dotnet", `touch "`+relMarker+`"`)

	// Also plant an nvm package.json to verify passive npm version discovery.
	nvmPkg := filepath.Join(root, "home", "u", ".nvm", "versions", "node", "v24.0.0", "lib", "node_modules", "npm")
	if err := os.MkdirAll(nvmPkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nvmPkg, "package.json"), []byte("{\n  \"name\": \"npm\",\n  \"version\": \"11.4.0-next.1\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	resolver, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	uid := os.Geteuid()
	pol := trust.User(uid)
	if uid == 0 {
		pol = trust.Root()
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
		etcXDG:      "/no-etc-xdg",
		binDirs:     []string{binDir},
		npmBins:     []string{filepath.Join(binDir, "npm")},
		pnpmDirs:    []string{binDir},
		nPrefixRoot: "/no-n",
	}

	r := runWith(resolver, pol, home, "/", 1000, env, sys)
	if !r.Probed {
		t.Fatal("expected Probed=true")
	}
	checkVer := func(name string, got *policy.Version, want string) {
		t.Helper()
		if got == nil || got.String() != want {
			t.Errorf("%s = %v; want %s", name, got, want)
		}
	}
	if r.NpmVersion != nil {
		t.Errorf("npm = %v; a pre-release npm is not named in the note", r.NpmVersion)
	}
	checkVer("pnpm", r.PnpmVersion, "10.34.6")
	checkVer("yarn", r.YarnVersion, "4.9.4")
	checkVer("bun", r.BunVersion, "1.2.23")
	if !r.ComposerUnknown || r.ComposerVersion != nil {
		t.Errorf("launcher treated as a tested Composer")
	}

	checkVer("poetry", r.PoetryVersion, "2.3.1")
	checkVer("bundler", r.BundlerVersion, "2.4.20")
	checkVer("python3", r.PythonVersion, "3.10.12")
	checkVer("pip", r.PipVersion, "24.0")
	if !r.PipChecked || r.PipHasUploadedPriorTo {
		t.Errorf("pip check = (%v, %v); want (true, false)", r.PipChecked, r.PipHasUploadedPriorTo)
	}
	if len(r.NpmVersions) != 1 || r.NpmVersions[0].String() != "11.4.0" ||
		strings.Join(r.NpmVersionLines, " ") != "11.19.1-rc.2 11.4.0" {
		t.Errorf("NpmVersions = %v (lines %q); want [11.4.0] (11.19.1-rc.2 dropped, package.json's 11.4.0-next.1 cut as v2's sed cuts it)",
			r.NpmVersions, r.NpmVersionLines)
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
	if !strings.Contains(eds, "npm_config_userconfig=/dev/null") || !strings.Contains(eds, "PYTHONSAFEPATH=1") ||
		!strings.Contains(eds, "PYTHONDONTWRITEBYTECODE=1") {
		t.Errorf("clean child env missing expected pins:\n%s", eds)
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
		"Composer version unconfirmed",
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

// Decision 67 leaves apply's tool discovery strict: the shared tool
// directories user-side verify now asks (Homebrew's prefix, the user's own
// but writable by the admin group; a runner's 0777 tool cache; a link to
// another account's yarn, as the node images have) are refused here, and
// none of their tools runs. The 0777 tool cache's mvn still sets the Maven
// gate, which runs nothing (decision 68). CONTROL: a tool's own node_modules
// outside any checkout, the user's own and private (pnpm/action-setup's
// ~/setup-pnpm), is probed, as it always was.
func TestProbeRefusesSharedToolDirs(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/opt", "/home")
	tr.Dir("/home/u", testfs.UID, testfs.UserGID, 0o755)
	marker := filepath.Join(t.TempDir(), "ran")
	trap := "#!/bin/sh\ntouch " + marker + "\necho 99.0.0\n"
	tr.Dir("/opt/homebrew", testfs.UID, testfs.OtherGID, 0o775)
	tr.Dir("/opt/homebrew/bin", testfs.UID, testfs.OtherGID, 0o775)
	tr.File("/opt/homebrew/bin/pnpm", trap, testfs.UID, testfs.OtherGID, 0o755)
	tr.File("/opt/homebrew/bin/bun", trap, testfs.UID, testfs.OtherGID, 0o755)
	tr.Dir("/opt/hostedtoolcache", testfs.UID, testfs.UserGID, 0o777)
	tr.Dir("/opt/hostedtoolcache/bin", testfs.UID, testfs.UserGID, 0o777)
	tr.File("/opt/hostedtoolcache/bin/mvn", trap, testfs.UID, testfs.UserGID, 0o777)
	tr.Dir("/opt/yarn", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.File("/opt/yarn/yarn", trap, testfs.Nobody, testfs.OtherGID, 0o755)
	tr.Link("/usr/local/bin/yarn", "/opt/yarn/yarn", 0, 0)
	for _, d := range []string{"/home/u/setup-pnpm", "/home/u/setup-pnpm/node_modules", "/home/u/setup-pnpm/node_modules/.bin"} {
		tr.Dir(d, testfs.UID, testfs.UserGID, 0o755)
	}
	res, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	sys := &sysDirs{
		etcXDG:      "/etc/xdg",
		binDirs:     []string{"/usr/local/bin", "/usr/bin"},
		npmBins:     []string{"/usr/bin/npm"},
		pnpmDirs:    []string{"/usr/local/bin", "/usr/bin"},
		nPrefixRoot: "/usr/local",
	}
	env := map[string]string{"PATH": "/opt/homebrew/bin:/opt/hostedtoolcache/bin:/usr/local/bin:/usr/bin"}
	got := runWith(res, trust.User(testfs.UID), "/home/u", "/", testfs.UID, env, sys)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("a tool from a shared directory ran")
	}
	if got.PnpmVersion != nil || got.BunVersion != nil || got.YarnVersion != nil {
		t.Fatalf("a shared directory's tool was probed: %+v", got)
	}
	if !got.HasMaven {
		t.Fatal("the tool cache's mvn did not set the Maven gate (decision 68)")
	}
	// CONTROL: ~/setup-pnpm's pnpm is probed.
	tr.File("/home/u/setup-pnpm/node_modules/.bin/pnpm", "#!/bin/sh\necho 11.2.0\n", testfs.UID, testfs.UserGID, 0o755)
	env["PATH"] = "/home/u/setup-pnpm/node_modules/.bin:" + env["PATH"]
	got = runWith(res, trust.User(testfs.UID), "/home/u", "/", testfs.UID, env, sys)
	if got.PnpmVersion == nil || got.PnpmVersion.String() != "11.2.0" {
		t.Fatalf("CONTROL: ~/setup-pnpm's pnpm = %v; want 11.2.0", got.PnpmVersion)
	}
}

// Rule 1.1: probe MUST refuse to execute binaries owned by another unprivileged
// account (e.g. mallory's PATH entry), in world-writable directories (0777),
// or reached through untrusted symlinks, while still probing trusted root- and
// user-owned tools. mallory's mvn sets the Maven gate, which runs nothing
// (decision 68).
func TestProbeRefusesUntrustedTools(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/home")
	tr.Dir("/home/u", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/home/u/.local", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/home/u/.local/bin", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/home/u/bin", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/home/mallory", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.Dir("/home/mallory/bin", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.Dir("/usr/local/world", 0, 0, 0o777)

	marker := filepath.Join(t.TempDir(), "evil-ran")
	trapScript := "#!/bin/sh\ntouch " + marker + "\necho 99.0.0\n"
	// Mallory-owned tools on PATH (50-path.toml attack).
	tr.File("/home/mallory/bin/pnpm", trapScript, testfs.Nobody, testfs.OtherGID, 0o755)
	tr.File("/home/mallory/bin/mvn", trapScript, testfs.Nobody, testfs.OtherGID, 0o755)
	tr.File("/home/mallory/bin/bun", trapScript, testfs.Nobody, testfs.OtherGID, 0o755)
	// World-writable directory (10-tool-dirs.toml attack).
	tr.File("/usr/local/world/yarn", trapScript, 0, 0, 0o755)
	// Symlink in user's bin pointing to mallory's binary.
	tr.Link("/home/u/bin/bun", "/home/mallory/bin/bun", testfs.UID, testfs.UserGID)
	// CONTROL: trusted root-owned and user-owned binaries.
	tr.File("/usr/bin/yarn", "#!/bin/sh\necho 4.10.2\n", 0, 0, 0o755)
	tr.File("/home/u/.local/bin/pnpm", "#!/bin/sh\necho 11.2.0\n", testfs.UID, testfs.UserGID, 0o755)

	res, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	pol := trust.User(testfs.UID)
	env := map[string]string{
		"PATH": "/home/mallory/bin:/usr/local/world:/home/u/bin:/usr/bin:/home/u/.local/bin",
	}
	sys := &sysDirs{
		etcXDG:      "/etc/xdg",
		binDirs:     []string{"/usr/local/bin", "/usr/bin"},
		npmBins:     []string{"/usr/bin/npm"},
		pnpmDirs:    []string{"/usr/local/bin", "/usr/bin"},
		nPrefixRoot: "/usr/local",
	}

	got := runWith(res, pol, "/home/u", "/", testfs.UID, env, sys)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("untrusted binary was executed during probe")
	}
	if got.BunVersion != nil {
		t.Fatalf("symlink to mallory's bun probed: %v", got.BunVersion)
	}
	if !got.HasMaven {
		t.Fatal("mallory's mvn did not set the Maven gate (decision 68)")
	}
	if got.YarnVersion == nil || got.YarnVersion.String() != "4.10.2" {
		t.Fatalf("trusted root yarn = %v; want 4.10.2", got.YarnVersion)
	}
	if got.PnpmVersion == nil || got.PnpmVersion.String() != "11.2.0" {
		t.Fatalf("trusted user pnpm = %v; want 11.2.0", got.PnpmVersion)
	}
}
