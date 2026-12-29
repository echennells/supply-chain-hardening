//go:build linux || darwin || windows

package main

import (
	"fmt"
	"os"
	filepath "path"
	"runtime"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestHomeOnlyHonorsInsideHomeToolDirs(t *testing.T) {
	tr := fakeHost(t)
	tr.Dir("/home/u", 0, 0, 0o755)
	tr.Dir("/home/u/.xdg", 0, 0, 0o755)
	tr.Dir("/home/u/.mycargo", 0, 0, 0o755)
	tr.Dir("/home/u/.mycomp", 0, 0, 0o755)
	tr.Dir("/home/u/.mydotnet", 0, 0, 0o755)
	tr.Dir("/home/u/.mygradle", 0, 0, 0o755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	cv, err := policy.ParseVersion("2.11.0")
	if err != nil {
		t.Fatal(err)
	}
	prIn := probe.Result{
		Probed:          true,
		HasEtcXDG:       true,
		XDGConfigHome:   "/home/u/.xdg",
		CargoHome:       "/home/u/.mycargo",
		ComposerHome:    "/home/u/.mycomp",
		ComposerVersion: &cv,
		HasDotnet:       true,
		DotnetCLIHome:   "/home/u/.mydotnet",
		HasGradle:       true,
		GradleUserHome:  "/home/u/.mygradle",
	}
	f := flags{homeOnly: true, opts: root.Options{ReleaseAgeHours: 48, Configs: true}}
	p, _, err := buildUserPlan(r, trust.Root(), 1000, 1000, "/home/u", "/home/u", f, prIn)
	if err != nil {
		t.Fatal(err)
	}
	dests := map[string]bool{}
	for _, s := range p.Steps {
		dests[s.Dest] = true
	}
	for _, want := range []string{
		"/home/u/.xdg/uv/uv.toml",
		"/home/u/.xdg/pnpm/config.yaml",
		"/home/u/.xdg/.bunfig.toml",
		"/home/u/.mycargo/config.toml",
		"/home/u/.mycomp/config.json",
		"/home/u/.mydotnet/.nuget/NuGet/NuGet.Config",
		"/home/u/.mygradle/init.d/supply-chain-security.gradle",
	} {
		if !dests[want] {
			t.Errorf("inside-home override missing %s", want)
		}
	}
	wantGo := "/home/u/.xdg/go/env"
	if runtime.GOOS == "darwin" {
		wantGo = "/home/u/Library/Application Support/go/env"
	}
	if !dests[wantGo] {
		t.Errorf("go/env missing %s", wantGo)
	}

	// CONTROL: overrides outside $HOME, sibling prefix /home/u2 (P1R1-7), and
	// traversal /home/u/../other (P1R1-9) are rejected under --home-only.
	if underHome("/home/u", "/home/u2") || underHome("/home/u", "/home/u2/.xdg") || underHome("/home/u", "/home/u/../other") || underHome("/home/u/", "/home/u/.xdg") {
		t.Errorf("underHome accepted sibling prefix or uncleaned path")
	}
	if !underHome("/home/u", "/home/u") || !underHome("/home/u", "/home/u/.xdg") {
		t.Errorf("CONTROL: underHome rejected valid inside-home path")
	}
	prOut := prIn
	prOut.XDGConfigHome = "/home/u2/.xdg"
	prOut.CargoHome = "/opt/cargo"
	prOut.ComposerHome = "/opt/comp"
	prOut.DotnetCLIHome = "/opt/dotnet"
	prOut.GradleUserHome = "/opt/gradle"
	pOut, _, err := buildUserPlan(r, trust.Root(), 1000, 1000, "/home/u", "/home/u", f, prOut)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range pOut.Steps {
		if strings.HasPrefix(s.Dest, "/opt/") || strings.HasPrefix(s.Dest, "/home/u2/") {
			t.Errorf("CONTROL: outside-home path leaked under --home-only: %s", s.Dest)
		}
	}

	// P1R1-1: under --home-only with XDG_CONFIG_HOME inside $HOME and
	// COMPOSER_HOME unset, composerConfigDirs writes $XDG_CONFIG_HOME/composer.
	prCompXDG := probe.Result{
		Probed:          true,
		HasXDGEnv:       true,
		XDGConfigHome:   "/home/u/.xdg",
		ComposerVersion: &cv,
	}
	_, extra, _ := composerConfigDirs(r, trust.Root(), "/home/u", prCompXDG, true)
	if extra != "/home/u/.xdg/composer" {
		t.Errorf("P1R1-1 --home-only Composer XDG extra = %q; want /home/u/.xdg/composer", extra)
	}
	prCompXDGOut := prCompXDG
	prCompXDGOut.XDGConfigHome = "/home/u2/.xdg"
	if _, extraOut, _ := composerConfigDirs(r, trust.Root(), "/home/u", prCompXDGOut, true); extraOut != "" {
		t.Errorf("CONTROL --home-only Composer outside XDG extra = %q; want empty", extraOut)
	}
	// P1R2-2 (r2-p1-composer-out-fallthrough): COMPOSER_HOME outside $HOME must
	// NOT fall through to XDG_CONFIG_HOME inside $HOME under --home-only.
	prCompOutWithXDGIn := prCompXDG
	prCompOutWithXDGIn.ComposerHome = "/opt/comp"
	if _, extraFall, _ := composerConfigDirs(r, trust.Root(), "/home/u", prCompOutWithXDGIn, true); extraFall != "" {
		t.Errorf("COMPOSER_HOME outside fell through to inside XDG: extra=%q; want empty", extraFall)
	}
}

func TestComposerFallbackWithoutEtcXDG(t *testing.T) {
	tr := fakeHost(t)
	tr.Dir("/home/u", 0, 0, 0o755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	base, _, _ := composerConfigDirs(r, trust.Root(), "/home/u", probe.Result{Probed: true}, true)
	if base != "/home/u/.composer" {
		t.Fatalf("without /etc/xdg or XDG_*: got %s; want /home/u/.composer", base)
	}
	// CONTROL: with /etc/xdg present, default stays ~/.config/composer.
	baseXDG, _, _ := composerConfigDirs(r, trust.Root(), "/home/u", probe.Result{Probed: true, HasEtcXDG: true}, true)
	if baseXDG != "/home/u/.config/composer" {
		t.Fatalf("CONTROL with /etc/xdg: got %s; want /home/u/.config/composer", baseXDG)
	}
}

func TestGoEnvWrittenWithoutGOFLAGS(t *testing.T) {
	b, err := render.GoEnv(render.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, want := range []string{
		render.GoEnvMarker + "\n",
		"GOTOOLCHAIN=local\n",
		"GOSUMDB=sum.golang.org\n",
		"GOPROXY=https://proxy.golang.org,direct\n",
		"GONOSUMDB=\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("GoEnv missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "GOFLAGS") {
		t.Errorf("GoEnv must not emit GOFLAGS:\n%s", got)
	}
}

func TestBareRootPassiveUsrEtcNpmrcAndPreflightSummary(t *testing.T) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	tr := fakeHost(t)
	tr.Dirs("/usr/etc")
	code, out, errs := runSch("", "sch", "preflight")
	if code != 0 {
		t.Fatalf("preflight code=%d\nout=%s\nerr=%s", code, out, errs)
	}
	if !strings.Contains(out, "/usr/etc/npmrc") {
		t.Errorf("bare root preflight missed /usr/etc/npmrc:\n%s", out)
	}
	if !strings.Contains(out, "sch: preflight complete (") {
		t.Errorf("preflight missing closing line:\n%s", out)
	}
	code, out, errs = runSch("", "sch", "apply")
	if code != 0 {
		t.Fatalf("apply code=%d\nout=%s\nerr=%s", code, out, errs)
	}
	if !tr.Exists("/usr/etc/npmrc") {
		t.Errorf("bare root apply did not write /usr/etc/npmrc")
	}
	wantGo := filepath.Join("/root", ".config", "go", "env")
	if runtime.GOOS == "darwin" {
		wantGo = filepath.Join("/var/root", "Library", "Application Support", "go", "env")
	}
	// fakeHost sets homeOf to /home/u for non-root and /root or /home/u; check stdout.
	if !strings.Contains(out, "/go/env") {
		t.Errorf("apply did not write go/env (expected %s):\n%s", wantGo, out)
	}
}

// An image can set a variable with which root's Composer reads its settings
// somewhere else. sch says so, and verify counts it as a gap.
func TestRootShellVariables(t *testing.T) {
	testfs.RequireRoot(t)
	for _, option := range []string{"", "--home-only"} {
		clearPrivEnv(t)
		tr := fakeHost(t)
		if runtime.GOOS == "darwin" { // fakeHost has root's home of Linux
			tr.Dirs(root.RootHome)
			homeOf = func(int) (homes, error) { return homes{dir: root.RootHome, jvm: root.RootHome}, nil }
		}
		command := func(name string) string {
			args := []string{"sch", name}
			if option != "" {
				args = append(args, option)
			}
			_, out, errs := runSch("", args...)
			return out + errs
		}
		const says, row = "COMPOSER_HOME is set in root's shell, so Composer will not read", "GAP    STATIC      root's shell variables"
		t.Setenv("COMPOSER_HOME", "/tmp")
		if out := command("apply"); !strings.Contains(out, "note: "+says) {
			t.Errorf("apply %s:\n%s", option, out)
		}
		if tr.Exists("/tmp/config.json") {
			t.Error("sch wrote to the folder that the variable names")
		}
		if out := command("verify"); !strings.Contains(out, row) {
			t.Errorf("verify %s:\n%s", option, out)
		}
		t.Setenv("COMPOSER_HOME", "")
		rootHome, err := homeOf(0) // the HOME of this test can be another one
		if err != nil {
			t.Fatal(err)
		}
		// sch writes Bun's file in the home and in its .config.
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(rootHome.dir, ".config"))
		if out := command("verify"); strings.Contains(out, "root's shell") {
			t.Errorf("verify %s, Bun reads its file in .config:\n%s", option, out)
		}
		t.Setenv("XDG_CONFIG_HOME", "/tmp")
		if out := command("verify"); !strings.Contains(out, "XDG_CONFIG_HOME is set in root's shell, so Bun, ") {
			t.Errorf("verify %s, Bun:\n%s", option, out)
		}
		if option == "" { // sudo can keep the home of the person, and root reads no record there
			const at = ".config/supply-chain-hardening/record.json"
			record, ok := tr.Read(root.RootHome + "/" + at)
			if !ok {
				t.Fatal("no record in root's home")
			}
			tr.Dir("/home/u", 0, 0, 0o755) // or root refuses the record because of the owner
			tr.Dir("/home/u/.config", 0, 0, 0o755)
			tr.Dir("/home/u/.config/supply-chain-hardening", 0, 0, 0o755)
			tr.File("/home/u/"+at, record, 0, 0, 0o644)
			mine := homeOf
			homeOf = func(int) (homes, error) { return homes{dir: "/home/u", jvm: "/home/u"}, nil }
			t.Setenv("XDG_CONFIG_HOME", "/tmp")
			if out := command("verify"); !strings.Contains(out, "XDG_CONFIG_HOME is set in root's shell, so Bun, ") {
				t.Errorf("verify read the record in another home:\n%s", out)
			}
			homeOf = mine
		}
		t.Setenv("XDG_CONFIG_HOME", "")
		for _, name := range []string{"apply", "verify"} {
			if out := command(name); strings.Contains(out, "root's shell") {
				t.Errorf("%s %s without the variable:\n%s", name, option, out)
			}
		}
	}
}

func TestUserPreflightNotesUnreadableRootHome(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	tr.Dir(root.RootHome, 0, 0, 0o700)
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUser", tr.Root, "/usr/local/bin/sch", "preflight")
	if err != nil || !strings.Contains(out, "EXIT 0") {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "cannot be inspected without root") {
		t.Errorf("missing unreadable root home note:\n%s", out)
	}
	if !strings.Contains(out, "sch: preflight complete (") {
		t.Errorf("missing preflight closing line:\n%s", out)
	}
	// P1R1-8: --dry-run with missing root-trusted sch must flag root half failure.
	tr2 := fakeHost(t)
	tr2.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr2.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	_ = os.Remove(tr2.Path("/usr/local/bin/sch"))
	out2, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUser", tr2.Root, "/home/u/sch", "apply", "--dry-run")
	if !strings.Contains(out2, "EXIT 1") || !strings.Contains(out2, "root half failed") || !strings.Contains(out2, "sch preflight --home-only") {
		t.Errorf("P1R1-8 dry-run missing root-half-failed suffix:\n%s", out2)
	}
}

// P1R1-5: bare-root passive discovery refuses symlinks escaping the allowlist
// and detects NodeSource layouts where /usr/bin/npm exists before /usr/etc.
func TestPassiveBareRootNpmGlobalSymlinksAndNodeSource(t *testing.T) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	// /usr/etc -> /etc must be ignored rather than aborting apply.
	tr := fakeHost(t)
	tr.Dirs("/usr", "/etc")
	tr.Link("/usr/etc", "/etc", 0, 0)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	if got := passiveBareRootNpmGlobal(r, root.DefaultAllowlist()); got != "" {
		t.Errorf("/usr/etc -> /etc returned %q; want empty", got)
	}
	r.Close()
	if code, out, errs := runSch("", "sch", "apply"); code != 0 {
		t.Fatalf("/usr/etc -> /etc aborted apply: code=%d\n%s\n%s", code, out, errs)
	}

	// /usr/local/etc -> /opt/secret must be ignored without opening /opt/secret/npmrc.
	tr2 := fakeHost(t)
	tr2.Dirs("/usr/local", "/opt/secret")
	tr2.File("/opt/secret/npmrc", "secret=1\n", 0, 0, 0o600)
	tr2.Link("/usr/local/etc", "/opt/secret", 0, 0)
	r2, err := trust.Open(tr2.Root)
	if err != nil {
		t.Fatal(err)
	}
	if got := passiveBareRootNpmGlobal(r2, root.DefaultAllowlist()); got != "" {
		t.Errorf("/usr/local/etc -> /opt/secret returned %q; want empty", got)
	}
	r2.Close()

	// NodeSource Debian: /usr/bin/npm exists while /usr/etc does not yet exist.
	tr3 := fakeHost(t)
	tr3.Dirs("/usr/bin")
	tr3.File("/usr/bin/npm", "#!/bin/sh\nexit 0\n", 0, 0, 0o755)
	r3, err := trust.Open(tr3.Root)
	if err != nil {
		t.Fatal(err)
	}
	if got := passiveBareRootNpmGlobal(r3, root.DefaultAllowlist()); got != "/usr/etc/npmrc" {
		t.Errorf("NodeSource /usr/bin/npm returned %q; want /usr/etc/npmrc", got)
	}
	// P1R2-4: existing root-owned /usr/local/etc/npmrc takes precedence over
	// the absent-/usr/etc NodeSource heuristic (e.g. RHEL prefix=/usr/local).
	tr3.Dirs("/usr/local/etc")
	tr3.File("/usr/local/etc/npmrc", "prefix=/usr/local\n", 0, 0, 0o644)
	if got := passiveBareRootNpmGlobal(r3, root.DefaultAllowlist()); got != "/usr/local/etc/npmrc" {
		t.Errorf("P1R2-4 RHEL /usr/local/etc/npmrc returned %q; want /usr/local/etc/npmrc", got)
	}
	// P1R2-2 (r2-p5-drop-local-uid0): non-root /usr/local/etc/npmrc is ignored.
	_ = os.Lchown(tr3.Path("/usr/local/etc/npmrc"), 1000, 1000)
	_ = os.Remove(tr3.Path("/usr/bin/npm"))
	if got := passiveBareRootNpmGlobal(r3, root.DefaultAllowlist()); got != "" {
		t.Errorf("non-root /usr/local/etc/npmrc returned %q; want empty", got)
	}
	// P1R2-2 (r2-p5-drop-missing-check): regular file at /usr/etc alongside
	// /usr/bin/npm must NOT trigger /usr/etc/npmrc.
	tr3.File("/usr/bin/npm", "#!/bin/sh\nexit 0\n", 0, 0, 0o755)
	tr3.File("/usr/etc", "not-a-dir\n", 0, 0, 0o644)
	if got := passiveBareRootNpmGlobal(r3, root.DefaultAllowlist()); got != "" {
		t.Errorf("regular file /usr/etc + /usr/bin/npm returned %q; want empty", got)
	}
	r3.Close()

	// P1R2-5: non-root /usr/bin/npm is ignored when /usr/etc is absent.
	tr4 := fakeHost(t)
	tr4.Dirs("/usr/bin")
	tr4.File("/usr/bin/npm", "#!/bin/sh\nexit 0\n", 1000, 1000, 0o755)
	r4, err := trust.Open(tr4.Root)
	if err != nil {
		t.Fatal(err)
	}
	if got := passiveBareRootNpmGlobal(r4, root.DefaultAllowlist()); got != "" {
		t.Errorf("non-root /usr/bin/npm returned %q; want empty", got)
	}
	r4.Close()

	// P1R2-2 (r2-p8-drop-parse-ensure-refused, r2-p8-drop-countAllRefused):
	// parseReportSummary and countAllRefused count refused ensure_dir/record steps.
	_, _, parsedRef := parseReportSummary("refused       ensure_dir      /etc/uv: blocked\nrefused       record          /var/lib/x: blocked\nunchanged     write_file      /etc/pip.conf\n")
	if parsedRef != 2 {
		t.Errorf("parseReportSummary ensure_dir+record refused = %d; want 2", parsedRef)
	}
	tr5 := fakeHost(t)
	tr5.File("/etc/uv", "blocker\n", 0, 0, 0o644) // causes ensure_dir /etc/uv + write_file /etc/uv/uv.toml refusal (2, not 1)
	code5, out5, _ := runSch("", "sch", "preflight")
	if code5 != 1 || !strings.Contains(out5, ", 2 refused)") {
		t.Errorf("P1R2-2 preflight with refused ensure_dir /etc/uv: want ', 2 refused)', code=%d\n%s", code5, out5)
	}

	// P1R3-2 (r3-sch-openChildDir-drop-parent-resolves): parent symlink
	// /usr/local -> /opt/secret (outside allowlist) must be refused even when
	// /opt/secret/etc is a real root-owned directory holding npmrc.
	trParent := fakeHost(t)
	trParent.Dirs("/usr", "/opt/secret/etc")
	trParent.File("/opt/secret/etc/npmrc", "prefix=/opt/secret\n", 0, 0, 0o644)
	_ = os.RemoveAll(trParent.Path("/usr/local"))
	trParent.Link("/usr/local", "/opt/secret", 0, 0)
	rp, err := trust.Open(trParent.Root)
	if err != nil {
		t.Fatal(err)
	}
	if got := passiveBareRootNpmGlobal(rp, root.DefaultAllowlist()); got != "" {
		t.Errorf("P1R3-2 /usr/local -> /opt/secret returned %q; want empty", got)
	}
	rp.Close()

	// P1R3-2 (sub-p8-drop-countAllRefused-user-only): a refused user-half
	// ensure_dir counts toward the dry-run closing summary (1 refused, not 0).
	trUser := fakeHost(t)
	trUser.Dir("/home", 0, 0, 0o755)
	trUser.Dir("/home/u", testfs.UID, testfs.UserGID, 0o755)
	trUser.File("/home/u/blocker", "not-a-dir\n", testfs.UID, testfs.UserGID, 0o644)
	planJSON := fmt.Sprintf(`{"schema":"sch.plan/v1","steps":[{"op":"ensure_dir","dest":"/home/u/blocker","owner":{"uid":%d,"gid":%d},"mode":"0755","reason":"test"}]}`, testfs.UID, testfs.UserGID)
	trUser.File("/home/u/plan.json", planJSON, testfs.UID, testfs.UserGID, 0o644)
	outU, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUser", trUser.Root, "/usr/local/bin/sch", "apply", "--dry-run", "--home-only", "--plan", trUser.Path("/home/u/plan.json"))
	if !strings.Contains(outU, "EXIT 1") || !strings.Contains(outU, ", 1 refused)") {
		t.Errorf("P1R3-2 dry-run --home-only with refused user ensure_dir: want EXIT 1 and ', 1 refused)'\n%s", outU)
	}
}

// P1R1-6 & P1R1-7 (npm-ext-false-main, d21-main-drop-readonly): verify npm 12
// vs npm 11.4.0 ignore-extension gating in cmd/sch and RootCallerReadOnly wiring.
func TestNpmIgnoreExtensionTierAndRootCallerReadOnlyWiring(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	v11, _ := policy.ParseVersion("11.4.0")
	v12, _ := policy.ParseVersion("12.0.0")
	for _, tc := range []struct {
		name string
		vs   []policy.Version
		want bool
	}{
		{"unknown", nil, true},
		{"npm-11.4", []policy.Version{v11}, false},
		{"npm-12.0", []policy.Version{v12}, true},
	} {
		p, _, err := buildUserPlan(r, trust.Root(), 1000, 1000, "/home/u", "/home/u",
			flags{homeOnly: true, opts: root.Options{ReleaseAgeHours: 48, Configs: true}},
			probe.Result{Probed: true, NpmVersions: tc.vs})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, s := range p.Steps {
			if s.Dest == "/home/u/.npmrc" {
				found = strings.Contains(*s.Content, "ignore-extension=true\n")
			}
		}
		if found != tc.want {
			t.Errorf("%s: ignore-extension=true present=%v; want %v", tc.name, found, tc.want)
		}
	}
	// P1R1-7: userHalf must pick RootCallerReadOnly when uid==0 && dryRun.
	_, exDry, _, _, err := userHalf(r, flags{dryRun: true, homeOnly: true, opts: root.Options{ReleaseAgeHours: 48, Configs: true}}, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if exDry.Policy != trust.RootCallerReadOnly() {
		t.Errorf("dryRun userHalf Policy = %+v; want RootCallerReadOnly", exDry.Policy)
	}
	_, exReal, _, _, err := userHalf(r, flags{dryRun: false, homeOnly: true, opts: root.Options{ReleaseAgeHours: 48, Configs: true}}, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if exReal.Policy != trust.RootCaller() {
		t.Errorf("real userHalf Policy = %+v; want RootCaller", exReal.Policy)
	}
}
