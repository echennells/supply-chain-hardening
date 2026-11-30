//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/runas"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

// The test binary is its own runas child, through the same run() as sch.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == runas.Subcommand {
		os.Exit(run(os.Args, os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

func runSch(stdin string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestArgv0Dispatch(t *testing.T) {
	for _, name := range wrapper.Names {
		for _, argv0 := range []string{name, "/usr/local/bin/" + name, "./" + name} {
			code, out, errs := runSch("", argv0, "install", "left-pad")
			if code != wrapper.ExitRefused || out != "" || strings.Count(errs, "\n") != 1 || !strings.Contains(errs, "refused") {
				t.Fatalf("%s: exit %d out %q err %q", argv0, code, out, errs)
			}
		}
		// A wrapper never reaches the CLI or the internal subcommands.
		if code, _, _ := runSch("", name, "version"); code != wrapper.ExitRefused {
			t.Fatalf("%s version: %d", name, code)
		}
		if code, out, _ := runSch(`{"root":"/","steps":[]}`, name, runas.Subcommand, plan.UserApplyHandler); code != wrapper.ExitRefused || out != "" {
			t.Fatalf("%s internal: %d %q", name, code, out)
		}
	}
	// CONTROL: under its own name (or a release file name) it is the CLI.
	for _, argv0 := range []string{"sch", "/usr/local/libexec/supply-chain-hardening/sch", "sch-linux-amd64", "npm-real"} {
		if code, out, _ := runSch("", argv0, "version"); code != 0 || !strings.HasPrefix(out, "sch dev (go") {
			t.Fatalf("%s version: %d %q", argv0, code, out)
		}
	}
	if code, _, _ := runSch("", "sch"); code != 2 {
		t.Fatal("no command: want 2")
	}
	if code, _, errs := runSch("", "sch", "bogus\n"); code != 2 || !strings.Contains(errs, `"bogus\n"`) {
		t.Fatalf("unknown command: %d %q", code, errs)
	}
	if code, out, _ := runSch("", "sch", "help"); code != 0 || strings.Contains(out, runas.Subcommand) {
		t.Fatal("help shows the internal subcommand")
	}
}

func TestPreflightPrintsAValidPlan(t *testing.T) {
	code, out, errs := runSch("", "sch", "preflight")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	p, err := plan.ParseBytes([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	want := 1
	if os.Geteuid() != 0 {
		want = 4
	}
	if len(p.Steps) != want {
		t.Fatalf("%d steps; want %d", len(p.Steps), want)
	}
	if code, _, _ := runSch("", "sch", "preflight", "extra"); code != 2 {
		t.Fatal("extra argument accepted")
	}
}

func TestApplyUsageAndBadPlans(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "shadow")
	os.WriteFile(secret, []byte("root:SECRET-HASH:19000:0:99999:7:::\n"), 0o600)
	cases := [][]string{
		{"sch", "apply"},
		{"sch", "apply", "--plan"},
		{"sch", "apply", "--plan", "-", "extra"},
		{"sch", "apply", "--bogus"},
		{"sch", "apply", "--plan", filepath.Join(dir, "missing")},
		{"sch", "apply", "--plan", secret},
	}
	for _, args := range cases {
		code, out, errs := runSch("", args...)
		if code != 2 || out != "" {
			t.Fatalf("%q: exit %d out %q", args, code, out)
		}
		if strings.Contains(errs, "SECRET") {
			t.Fatalf("%q: stderr quotes the file: %q", args, errs)
		}
	}
	if code, _, errs := runSch("not a plan", "sch", "apply", "--plan", "-"); code != 2 || !strings.Contains(errs, "not valid JSON") {
		t.Fatalf("stdin garbage: %d %q", code, errs)
	}
}

// The whole CLI path on a fake root: preflight's plan, a dry run that changes
// nothing, a real apply, a re-apply that changes nothing, and a user step that
// goes through the runas child.
func TestApplyOnFakeRoot(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc/profile.d")
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", testfs.UID, testfs.UserGID, 0o755)
	savedR, savedU := newResolver, runUser
	defer func() { newResolver, runUser = savedR, savedU }()
	newResolver = func() (*trust.Resolver, error) { return trust.Open(tr.Root) }
	cred := runas.Cred{UID: testfs.UID, GID: testfs.UserGID, Groups: []uint32{testfs.UserGID}, Name: "u", Home: "/home/u"}
	runUser = func(dry bool) func(int, []plan.Step) ([]plan.Result, error) {
		return func(uid int, steps []plan.Step) ([]plan.Result, error) {
			return plan.RunUserSteps(context.Background(), cred, tr.Root, steps, dry)
		}
	}
	t.Setenv("SUDO_UID", "1000")
	_, pl, _ := runSch("", "sch", "preflight") // run as root: the one root step
	user := `{"op":"write_file","dest":"/home/u/.npmrc","content":"ignore-scripts=true\n","owner":{"uid":1000,"gid":1000},"mode":"0600","reason":"user step"}`
	pl = strings.Replace(pl, `"steps": [`, `"steps": [`+user+",", 1)

	before := tr.Snapshot()
	code, out, errs := runSch(pl, "sch", "apply", "--plan", "-", "--dry-run")
	if code != 0 || strings.Count(out, "would create") != 2 {
		t.Fatalf("dry run: %d %q %q", code, out, errs)
	}
	tr.SameSnapshot(before)

	code, out, errs = runSch(pl, "sch", "apply", "--plan", "-")
	if code != 0 || strings.Count(out, "created") != 2 {
		t.Fatalf("apply: %d %q %q", code, out, errs)
	}
	if strings.Contains(out, "ignore-scripts") || strings.Contains(out, "This file sets nothing") {
		t.Fatalf("output shows content: %q", out)
	}
	if st, ok := tr.Stat("/home/u/.npmrc"); !ok || st.Uid != testfs.UID || uint32(st.Mode)&0o777 != 0o600 {
		t.Fatal("user file not the user's")
	}
	if st, ok := tr.Stat("/etc/profile.d/supply-chain-hardening.sh"); !ok || st.Uid != 0 {
		t.Fatal("root file missing")
	}
	code, out, _ = runSch(pl, "sch", "apply", "--plan", "-")
	if code != 0 || strings.Count(out, "unchanged") != 2 {
		t.Fatalf("re-apply: %d %q", code, out)
	}
	// A refused step makes the exit status 1.
	bad := strings.Replace(pl, "/etc/profile.d/supply-chain-hardening.sh", "/etc/profile.d/evil.sh", 1)
	if code, out, _ := runSch(bad, "sch", "apply", "--plan", "-"); code != 1 || !strings.Contains(out, "not on the root allowlist") {
		t.Fatalf("refused: %d %q", code, out)
	}
	if tr.Exists("/etc/profile.d/evil.sh") {
		t.Fatal("refused step written")
	}
	// Not started by sudo: the user step is refused, the root step still applies.
	t.Setenv("SUDO_UID", "")
	os.Remove(tr.Path("/home/u/.npmrc"))
	code, out, _ = runSch(pl, "sch", "apply", "--plan", "-")
	if code != 1 || !strings.Contains(out, "SUDO_UID names none") || !strings.Contains(out, "unchanged") || tr.Exists("/home/u/.npmrc") {
		t.Fatalf("no SUDO_UID: %d %q", code, out)
	}
}

// Root runs user steps only for the account that ran sudo.
func TestRootUserStepsOnlyForTheInvoker(t *testing.T) {
	calls := 0
	inner := func(uid int, steps []plan.Step) ([]plan.Result, error) {
		calls++
		return make([]plan.Result, len(steps)), nil
	}
	steps := []plan.Step{{}}
	for _, c := range []struct {
		sudo string
		uid  int
		ok   bool
	}{
		{"", 1000, false}, {"0", 1000, false}, {"x", 1000, false}, {"-5", 1000, false},
		{"1000", 65534, false}, {"1000", 1, false},
		{"1000", 1000, true}, // CONTROL
	} {
		calls = 0
		_, err := onlyInvoker(inner, c.sudo)(c.uid, steps)
		if (err == nil) != c.ok || (calls == 1) != c.ok {
			t.Errorf("SUDO_UID=%q uid %d: err %v, %d calls", c.sudo, c.uid, err, calls)
		}
	}
}
