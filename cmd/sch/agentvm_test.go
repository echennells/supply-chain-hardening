//go:build linux

package main

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/goenv"
	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 39 (Grokbot): a go/env the person wrote, with GOPROXY only, gets
// sch's missing keys, keeps GOPROXY as it is, and remove gives the file back
// byte for byte. A weaker value of one of sch's keys stays. CONTROL: on
// 0460de3 the apply refused the file ("does not carry our managed header").
func TestGoEnvMergeKeepsThePersonsKeys(t *testing.T) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	for _, c := range []struct{ name, theirs string }{
		{"grokbot GOPROXY only", "GOPROXY=https://goproxy.example.test,direct\n"},
		{"weaker GOSUMDB kept", "GOSUMDB=off\n"},
	} {
		tr := fakeHost(t)
		tr.Dirs("/etc", "/var/roothome/.config/go")
		goEnv := "/var/roothome/.config/go/env"
		tr.File(goEnv, c.theirs, 0, 0, 0o600)
		code, out, errs := runSch("", "sch", "apply", "--home-only")
		if code != 0 {
			t.Fatalf("%s: apply %d\n%s%s", c.name, code, out, errs)
		}
		got, _ := tr.Read(goEnv)
		if !strings.HasPrefix(got, c.theirs+goenv.AddedHeader+"\n") {
			t.Fatalf("%s: their keys not kept first:\n%s", c.name, got)
		}
		for _, k := range []string{"GOTOOLCHAIN", "GOSUMDB", "GOPROXY", "GOPRIVATE", "GONOPROXY", "GOINSECURE", "GONOSUMDB"} {
			if n := strings.Count("\n"+got, "\n"+k+"="); n != 1 {
				t.Errorf("%s: %s set %d times:\n%s", c.name, k, n, got)
			}
		}
		if st, _ := tr.Stat(goEnv); st.Mode&0o777 != 0o600 {
			t.Errorf("%s: mode widened to %o", c.name, st.Mode&0o777)
		}
		// A second apply changes nothing.
		if code, out, errs := runSch("", "sch", "apply", "--home-only"); code != 0 || !strings.Contains(out, "go/env") {
			t.Fatalf("%s: second apply %d\n%s%s", c.name, code, out, errs)
		}
		if again, _ := tr.Read(goEnv); again != got {
			t.Errorf("%s: second apply changed it:\n%s", c.name, again)
		}
		code, out, errs = runSch("", "sch", "remove", "--home-only")
		if code != 0 {
			t.Fatalf("%s: remove %d\n%s%s", c.name, code, out, errs)
		}
		if back, _ := tr.Read(goEnv); back != c.theirs {
			t.Errorf("%s: remove did not give the file back: %q", c.name, back)
		}
		for _, n := range tr.Entries("/var/roothome/.config/go") {
			if n != "env" {
				t.Errorf("%s: left %s beside it", c.name, n)
			}
		}
	}
}

// Item 3 of the agent-VM round: every per-user file v2's harden.sh
// --home-only wrote (testdata/v2-harden-home-only, MEASURED from 9afc687) is
// taken as v2's by the step that writes its path: replaced, merged or kept,
// never refused as the person's own. One subtest per file. CONTROL: on
// 0460de3 .cargo/cooldown.toml (v2's harden.sh header) and .config/go/env
// were refused.
func TestV2HardenFilesAreRecognised(t *testing.T) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	const src = "testdata/v2-harden-home-only"
	var files []string
	if err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && d.Name() != "README" {
			files = append(files, strings.TrimPrefix(p, src+"/"))
		}
		return err
	}); err != nil || len(files) < 15 {
		t.Fatalf("testdata: %v, %d files", err, len(files))
	}
	// What sch does with each: a file no step writes is left as it is.
	notWritten := map[string]string{
		".gradle/init.gradle.kts": "sch writes gradle's init.d/supply-chain-security.gradle, not this file",
	}
	kept := map[string]bool{
		".config/pypoetry/config.toml": true, // create-only
		".config/go/env":               true, // sets every key sch writes (decision 39)
	}

	tr := fakeHost(t)
	tr.Dirs("/etc")
	const home = "/var/roothome"
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(src, rel))
		if err != nil {
			t.Fatal(err)
		}
		tr.Dirs(filepath.Dir(filepath.Join(home, rel)))
		tr.File(filepath.Join(home, rel), string(data), 0, 0, 0o644)
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	f, ok := parseFlags("apply", []string{"--home-only"}, io.Discard, true)
	if !ok {
		t.Fatal("flags")
	}
	f.homeOnly = true
	pr := probe.Result{Probed: true, HasMaven: true, HasGradle: true, HasDotnet: true}
	p, _, err := buildUserPlan(r, trust.RootCaller(), 0, 0, "/root", "/root", f, pr)
	if err != nil {
		t.Fatal(err)
	}
	ex := &plan.Executor{Resolver: r, Policy: trust.RootCaller(), UID: 0, GID: 0, Home: "/root"}
	rs := ex.Apply(p)
	byDest := map[string]report.Result{}
	for _, res := range rs {
		byDest[res.Dest] = res
	}
	for _, rel := range files {
		t.Run(rel, func(t *testing.T) {
			res, stepped := byDest[filepath.Join(root.RootHome, rel)]
			if why, ok := notWritten[rel]; ok {
				if stepped {
					t.Fatalf("a step writes it (%s): %+v", why, res)
				}
				return
			}
			if !stepped {
				t.Fatalf("no step writes it")
			}
			switch {
			case res.Outcome == report.Refused:
				t.Fatalf("refused: %s", res.Detail)
			case strings.Contains(res.Detail, "foreign") || strings.Contains(res.Detail, "--accept-user-overwrite"):
				t.Fatalf("taken as the person's own: %s", res.Detail)
			case kept[rel] && res.Outcome != "unchanged":
				t.Fatalf("%s; want it kept as it is", res.Outcome)
			case !kept[rel] && res.Outcome != "replaced" && res.Outcome != "unchanged":
				t.Fatalf("outcome %s", res.Outcome)
			}
		})
	}
}

// rootToolHost is fakeHost with a root-owned npm on root's own PATH; its
// `#!/bin/sh` is judged in the fake root and run by the host's /bin/sh.
func rootToolHost(t *testing.T) *testfs.Tree {
	tr := fakeHost(t)
	clearPrivEnv(t)
	tr.Dirs("/opt/bin", "/bin")
	tr.File("/bin/sh", "\x7fELF", 0, 0, 0o755)
	tr.File("/opt/bin/npm", "#!/bin/sh\necho 10.9.4\n", 0, 0, 0o755)
	t.Setenv("PATH", "/opt/bin")
	return tr
}

// Decision 38 (Muse, 2026-12-11): as root, `sch verify --home-only` checks
// HOME and runs the tools that pass the root tool rule. On 0460de3 the flag
// did not exist (exit 2), and root ran no tool. CONTROL: without the flag,
// root keeps decision 1; under sudo, --home-only is refused.
func TestRootVerifyHomeOnlyRunsTools(t *testing.T) {
	testfs.RequireRoot(t)
	rootToolHost(t)
	code, out, errs := runSch("", "sch", "verify", "--home-only", "--json", "--fail-on=never")
	if code != 0 || strings.Contains(out, "root zero-exec mode") || !strings.Contains(out, "npm 10.9.4") {
		t.Errorf("decision 38: verify --home-only as root: exit %d\n%s%s", code, out, errs)
	}
	code, out, _ = runSch("", "sch", "verify", "--json", "--fail-on=never")
	if code != 0 || !strings.Contains(out, "root zero-exec mode") || strings.Contains(out, "npm 10.9.4") {
		t.Errorf("CONTROL: verify as root without --home-only left decision 1: exit %d\n%s", code, out)
	}
	t.Setenv("SUDO_UID", "1000")
	code, _, errs = runSch("", "sch", "verify", "--home-only")
	if code != 2 || !strings.Contains(errs, "not under sudo") {
		t.Errorf("CONTROL: verify --home-only under sudo: exit %d %q", code, errs)
	}
}

// Decision 38: as root, `sch apply`/`preflight --home-only` read tool
// versions (the Muse run could not learn npm's), through the root tool rule
// and with root's policy for HOME. CONTROL: without --home-only root probes
// nothing (decision 1).
func TestRootHomeOnlyApplyReadsToolVersions(t *testing.T) {
	testfs.RequireRoot(t)
	rootToolHost(t)
	saved := runRootProbe
	t.Cleanup(func() { runRootProbe = saved })
	var got []probe.Result
	runRootProbe = func(r *trust.Resolver, pol trust.Policy, home string) probe.Result {
		if home != "/root" || pol.IsRootTool() || pol.String() != "root" {
			t.Errorf("root probe given home %q policy %v", home, pol)
		}
		res := saved(r, pol, home)
		got = append(got, res)
		return res
	}
	if code, out, errs := runSch("", "sch", "preflight", "--home-only"); code != 0 {
		t.Fatalf("preflight --home-only: %d\n%s%s", code, out, errs)
	}
	if len(got) != 1 || got[0].NpmVersion == nil || got[0].NpmVersion.String() != "10.9.4" {
		t.Errorf("decision 38: preflight --home-only as root did not read npm's version: %+v", got)
	}
	got = nil
	if code, out, errs := runSch("", "sch", "preflight"); code != 0 && code != 1 {
		t.Fatalf("preflight: %d\n%s%s", code, out, errs)
	}
	if len(got) != 0 {
		t.Errorf("CONTROL: preflight as root without --home-only probed tools")
	}
}

// Review AVM1-2: preflight --home-only as root under sudo, doas or pkexec is
// refused as apply and verify are: it checks root's own HOME and runs root's
// tools, which is not what someone who ran sudo means. On 4b5d652 it ran.
// These variables only pick the message; the boundary is the root tool rule
// (decisions 38, 44), which holds without them. CONTROL: preflight without
// --home-only under sudo is not refused this way.
func TestRootPreflightHomeOnlyUnderSudoIsRefused(t *testing.T) {
	testfs.RequireRoot(t)
	rootToolHost(t)
	saved := runRootProbe
	t.Cleanup(func() { runRootProbe = saved })
	probed := 0
	runRootProbe = func(r *trust.Resolver, pol trust.Policy, home string) probe.Result {
		probed++
		return saved(r, pol, home)
	}
	for _, v := range []string{"SUDO_UID", "DOAS_USER", "PKEXEC_UID"} {
		t.Run(v, func(t *testing.T) {
			t.Setenv(v, "1000")
			code, out, errs := runSch("", "sch", "preflight", "--home-only")
			if code != 2 || !strings.Contains(errs, "run it as yourself, not under sudo") || probed != 0 {
				t.Errorf("preflight --home-only with %s set: exit %d, probed %d\n%s%s", v, code, probed, out, errs)
			}
		})
	}
	t.Setenv("SUDO_UID", "1000")
	code, _, errs := runSch("", "sch", "preflight")
	if strings.Contains(errs, "not under sudo") || (code != 0 && code != 1) {
		t.Errorf("CONTROL: preflight under sudo without --home-only: exit %d %q", code, errs)
	}
}
