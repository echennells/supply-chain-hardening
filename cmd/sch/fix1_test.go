//go:build linux || darwin || windows

package main

import (
	"fmt"
	"io"
	"os"
	filepath "path"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// S3C2-2 (check before write, v2 parity): sch apply checks both halves before it
// writes anything, and one refusal in either means nothing is written, the
// other half included. Root as the invoker (both halves in this process).
// On 4ac513c the user half and every other root file were written around the
// refusal. CONTROL: with the foreign file gone, the same apply writes both.
func TestApplyRefusalInEitherHalfWritesNothing(t *testing.T) {
	for _, c := range []struct{ name, path, content string }{
		{"root half", root.PipConfigDir + "/pip.conf", "[global]\nindex-url = https://corp.example/simple\n"},
		// User-half file not overlapped with root's allowlisted sudo-coverage files
		// (/root/.yarnrc.yml is owned by rootHalf under D3 Kept semantics, P2C1-4).
		{"user half", "/var/roothome/.bunfig.toml", "token = \"SECRET-1\"\n"},
	} {
		tr := fakeHost(t)
		clearPrivEnv(t)
		tr.Dirs("/etc")
		tr.File(c.path, c.content, 0, 0, 0o644)
		before := tr.Snapshot()
		code, out, errs := runSch("", withEnvLayer("sch", "apply")...)
		tr.SameSnapshot(before)
		if code != 1 || !strings.Contains(out, "checked only, nothing was changed") || !strings.Contains(errs, "nothing was changed") ||
			strings.Contains(out+errs, "SECRET") {
			t.Fatalf("%s: %d\n%s%s", c.name, code, out, errs)
		}
		if !strings.Contains(out, "refused") || !strings.Contains(out, filepath.Base(c.path)) {
			t.Fatalf("%s: the refusal is not shown:\n%s", c.name, out)
		}
		// CONTROL: nothing to refuse, both halves written.
		os.Remove(tr.Path(c.path))
		code, out, errs = runSch("", withEnvLayer("sch", "apply")...)
		if code != 0 || !tr.Exists("/var/roothome/.npmrc") || !tr.Exists("/etc/npmrc") || !tr.Exists(root.PipConfigDir+"/pip.conf") {
			t.Fatalf("%s: CONTROL: %d\n%s%s", c.name, code, out, errs)
		}
	}
}

// TestHelperRunAsUserRootRefuses is TestHelperRunAsUser with a root half that
// refuses a step when it checks (sudo sch root-apply --dry-run) and says so
// TestHelperRunAsUserRootRefuses simulates Decision 25 single-sudo root-apply:
// root-apply's own internal dry-run refuses /etc/pip.conf on the single call
// (dry=false) without writing anything, and the caller must NOT write user files
// or invoke sudo a second time.
func TestHelperRunAsUserRootRefuses(t *testing.T) {
	args := testfs.ChildArgs(t)
	newResolver = func() (*trust.Resolver, error) { return trust.Open(args[0]) }
	homeOf = func(int) (homes, error) { return homes{dir: "/home/u", jvm: "/home/u"}, nil }
	calls := 0
	runRootHelper = func(sch string, o root.Options, dry bool, stdout, _ io.Writer) error {
		calls++
		fmt.Printf("ROOT-HELPER-CALL %d dry=%v\n", calls, dry)
		fmt.Fprintln(stdout, "refused       write_file      /etc/pip.conf: exists and is not in root's record")
		return fmt.Errorf("exit status 1")
	}
	selfExe = func() (*trust.Handle, error) { return nil, fmt.Errorf("none") }
	selfPath = func() (string, error) { return args[1], nil }
	code, out, errs := runSch("", append([]string{"sch"}, args[2:]...)...)
	fmt.Printf("EXIT %d\n%s%s", code, out, errs)
}

// S3C2-2 + Decision 25 through sudo: root-apply runs ONCE (dry=false) and its
// internal dry-run refuses /etc/pip.conf; the user half writes nothing and sudo
// is never called a second time.
// CONTROL: TestApplyAsTheUser, the same apply with a root half that accepts,
// calls sudo ONCE (dry=false) and writes the user's files.
func TestApplySudoRootRefusalWritesNothing(t *testing.T) {
	tr := fakeHost(t)
	tr.Dirs("/etc")
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	before := tr.Snapshot()
	out, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUserRootRefuses", tr.Root, "/usr/local/bin/sch", "apply")
	tr.SameSnapshot(before)
	if !strings.Contains(out, "EXIT 1") || !strings.Contains(out, "ROOT-HELPER-CALL 1 dry=false") ||
		strings.Contains(out, "ROOT-HELPER-CALL 2") ||
		!strings.Contains(out, "refused       write_file      /etc/pip.conf") || !strings.Contains(out, "checked only, nothing was changed") {
		t.Fatalf("%s", out)
	}
	// CONTROL: the same helper is reached once (dry=false) when root succeeds.
	out, _ = testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUser", tr.Root, "/usr/local/bin/sch", "apply")
	if !strings.Contains(out, "EXIT 0") || !strings.Contains(out, "ROOT-HELPER sch=/usr/local/bin/sch dry=false") ||
		strings.Contains(out, "ROOT-HELPER sch=/usr/local/bin/sch dry=true") || !tr.Exists("/home/u/.npmrc") {
		t.Fatalf("CONTROL:\n%s", out)
	}
}

// S3C2-8 (Z22): npm's global config that the user's npm names but root may
// not write (anything but /usr/etc/npmrc and /usr/local/etc/npmrc) is not
// passed to root: it gets a note, and the options still validate (Validate
// refuses such a path, which ends the run with exit 2). CONTROL: an
// allowlisted one is passed, with no note.
// S3C2-7: the npm versions root gets are the X.Y.Z ones in the probe's order,
// not its raw lines (a pre-release line is dropped, as v2 does, and Validate
// would refuse it); root's policy then gives the same versions.
func TestEnrichRootOptionsAllowlistAndVersions(t *testing.T) {
	lines := []string{"11.10.0-rc.1", "11.5.0", "11.5.0", "11.4"}
	vers := policy.NpmVersionsFromProbe(lines)
	for _, c := range []struct {
		path, want string
		note       bool
	}{
		{"/opt/node/etc/npmrc", "", true},
		{"/usr/local/etc/npmrc", "/usr/local/etc/npmrc", false}, // CONTROL
	} {
		o := root.Options{ReleaseAgeHours: 48}
		pr := probe.Result{Probed: true, NpmGlobalConfig: c.path, NpmVersionLines: lines, NpmVersions: vers}
		note := enrichRootOptions(&o, pr, false)
		if o.NpmGlobalPath != c.want || (note != "") != c.note || c.note && !strings.Contains(note, c.path) {
			t.Fatalf("%s: path %q, note %q", c.path, o.NpmGlobalPath, note)
		}
		if err := o.Validate(); err != nil {
			t.Fatalf("%s: %v", c.path, err)
		}
		if strings.Join(o.NpmVersions, " ") != "11.5.0" {
			t.Fatalf("%s: npm versions %q", c.path, o.NpmVersions)
		}
		got := policy.NpmVersionsFromProbe(o.NpmVersions)
		if len(got) != 1 || got[0].String() != "11.5.0" || policy.NpmWritesAllowGit(got) != policy.NpmWritesAllowGit(vers) {
			t.Fatalf("%s: root reads %v", c.path, got)
		}
	}
}

// S3C2-9 (D8, DECISION FOR ERIC): root as the invoker runs no tool, so its
// npmrc files get both version-tier keys; the run says so. CONTROL: the
// user's run, whose npm the probe asks, has no such note.
func TestRootInvokerNpmNote(t *testing.T) {
	tr := fakeHost(t)
	clearPrivEnv(t)
	tr.Dirs("/etc")
	code, out, errs := runSch("", "sch", "preflight")
	if code != 0 || !strings.Contains(out, "npm version not known: sch runs no tool as root") {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	// Root is also told which per-user files it never writes (EF1-4).
	if !strings.Contains(out, "maven, gradle and nuget: sch runs no tool as root") {
		t.Fatalf("no note about the tool files root does not write:\n%s%s", out, errs)
	}
	f, ok := parseFlags("preflight", nil, io.Discard, false)
	r, err := trust.Open(tr.Root)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	defer r.Close()
	_, notes, err := buildUserPlan(r, trust.User(testfs.UID), testfs.UID, testfs.UserGID, "/home/u", "/home/u", f, probe.Result{Probed: true})
	if err != nil || strings.Contains(strings.Join(notes, "\n"), "npm version not known") || strings.Contains(strings.Join(notes, "\n"), "sch runs no tool as root") {
		t.Fatalf("CONTROL: %v %q", err, notes)
	}
}

// TestHelperRunAsUserRefusedOnWrite exercises Decision 25 single-sudo with both:
// (a) a pre-existing foreign ~/.yarnrc.yml (user dry-run refuses -> 0 sudo calls),
// and (b) a file changed in betweenCheckAndWrite (user write refuses cleanly without
// leaking SECRET and exits 1).
func TestHelperRunAsUserRefusedOnWrite(t *testing.T) {
	args := testfs.ChildArgs(t)
	newResolver = func() (*trust.Resolver, error) { return trust.Open(args[0]) }
	homeOf = func(int) (homes, error) { return homes{dir: "/home/u", jvm: "/home/u"}, nil }
	runRootHelper = func(sch string, o root.Options, dry bool, stdout, _ io.Writer) error {
		fmt.Printf("ROOT-HELPER dry=%v\n", dry) // every call, whatever sch apply prints
		return nil
	}
	betweenCheckAndWrite = func() {
		os.WriteFile(filepath.Join(args[0], "home/u/.yarnrc.yml"), []byte("npmAuthToken: SECRET-1\n"), 0o600)
	}
	selfExe = func() (*trust.Handle, error) { return nil, fmt.Errorf("none") }
	selfPath = func() (string, error) { return args[1], nil }
	code, out, errs := runSch("", append([]string{"sch"}, args[2:]...)...)
	fmt.Printf("EXIT %d\n%s%s", code, out, errs)
}

// Decision 25 + S3C2R2-7:
//  1. When the user dry-run refuses a foreign ~/.yarnrc.yml, sudo is NEVER invoked
//     (0 ROOT-HELPER calls) and nothing is written.
//  2. Under bare-root (no sudo), a mid-apply race in betweenCheckAndWrite skips
//     the root half completely (tested below).
//  3. Under non-root single-sudo, a mid-apply race in betweenCheckAndWrite still
//     refuses the foreign ~/.yarnrc.yml cleanly without leaking SECRET and exits 1.
func TestApplyUserRefusedOnWriteSkipsRoot(t *testing.T) {
	// 1. User dry-run refusal -> 0 sudo calls, nothing written.
	tr0 := fakeHost(t)
	tr0.Dirs("/etc")
	tr0.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr0.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	tr0.File("/home/u/.yarnrc.yml", "npmAuthToken: SECRET-0\n", testfs.UID, testfs.UserGID, 0o600)
	snap0 := tr0.Snapshot()
	out0, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUserRefusedOnWrite", tr0.Root, "/usr/local/bin/sch", "apply")
	tr0.SameSnapshot(snap0)
	if !strings.Contains(out0, "EXIT 1") || strings.Contains(out0, "ROOT-HELPER") ||
		!strings.Contains(out0, "== root's files: skipped (a step of yours was refused; nothing was changed)") ||
		!strings.Contains(out0, ".yarnrc.yml") || strings.Contains(out0, "SECRET") {
		t.Fatalf("user dry-run refusal should invoke 0 sudo calls:\n%s", out0)
	}

	// 2. Bare-root mid-apply race -> root half is skipped.
	trRoot := fakeHost(t)
	clearPrivEnv(t)
	origHook := betweenCheckAndWrite
	betweenCheckAndWrite = func() {
		os.WriteFile(filepath.Join(trRoot.Root, "var/roothome/.bunfig.toml"), []byte("token = \"SECRET-R\"\n"), 0o600)
	}
	t.Cleanup(func() { betweenCheckAndWrite = origHook })
	codeR, outR, _ := runSch("", "sch", "apply")
	if codeR != 1 || !strings.Contains(outR, "== root's files: skipped (a step of yours was refused while it was applied)") ||
		trRoot.Exists(root.PipConfigDir+"/pip.conf") || strings.Contains(outR, "SECRET") {
		t.Fatalf("bare-root race should skip root half: code=%d\n%s", codeR, outR)
	}
	betweenCheckAndWrite = origHook

	// 3. Non-root single-sudo mid-apply race -> refuses cleanly without leaking secret.
	tr := fakeHost(t)
	tr.Dirs("/etc")
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	out, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUserRefusedOnWrite", tr.Root, "/usr/local/bin/sch", "apply")
	if !strings.Contains(out, "EXIT 1") || !strings.Contains(out, "ROOT-HELPER dry=false") ||
		strings.Contains(out, "ROOT-HELPER dry=true") ||
		!strings.Contains(out, ".yarnrc.yml") || strings.Contains(out, "SECRET") {
		t.Fatalf("%s", out)
	}
}
