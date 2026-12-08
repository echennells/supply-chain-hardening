//go:build linux || darwin

package main

import (
	"path/filepath"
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

	// CONTROL: overrides outside $HOME are still ignored under --home-only.
	prOut := prIn
	prOut.XDGConfigHome = "/opt/xdg"
	prOut.CargoHome = "/opt/cargo"
	prOut.ComposerHome = "/opt/comp"
	prOut.DotnetCLIHome = "/opt/dotnet"
	prOut.GradleUserHome = "/opt/gradle"
	pOut, _, err := buildUserPlan(r, trust.Root(), 1000, 1000, "/home/u", "/home/u", f, prOut)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range pOut.Steps {
		if strings.HasPrefix(s.Dest, "/opt/") {
			t.Errorf("CONTROL: outside-home path leaked under --home-only: %s", s.Dest)
		}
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
	base, _ := composerConfigDirs(r, trust.Root(), "/home/u", probe.Result{Probed: true}, true)
	if base != "/home/u/.composer" {
		t.Fatalf("without /etc/xdg or XDG_*: got %s; want /home/u/.composer", base)
	}
	// CONTROL: with /etc/xdg present, default stays ~/.config/composer.
	baseXDG, _ := composerConfigDirs(r, trust.Root(), "/home/u", probe.Result{Probed: true, HasEtcXDG: true}, true)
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
}
