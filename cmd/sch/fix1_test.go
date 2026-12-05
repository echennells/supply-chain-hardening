//go:build linux || darwin

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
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
		{"root half", "/etc/pip.conf", "[global]\nindex-url = https://corp.example/simple\n"},
		{"user half", "/var/roothome/.yarnrc.yml", "npmAuthToken: SECRET-1\n"},
	} {
		tr := fakeHost(t)
		t.Setenv("SUDO_UID", "")
		tr.Dirs("/etc")
		tr.File(c.path, c.content, 0, 0, 0o644)
		before := tr.Snapshot()
		code, out, errs := runSch("", "sch", "apply", "--env-layer")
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
		code, out, errs = runSch("", "sch", "apply", "--env-layer")
		if code != 0 || !tr.Exists("/var/roothome/.npmrc") || !tr.Exists("/etc/npmrc") || !tr.Exists("/etc/pip.conf") {
			t.Fatalf("%s: CONTROL: %d\n%s%s", c.name, code, out, errs)
		}
	}
}

// TestHelperRunAsUserRootRefuses is TestHelperRunAsUser with a root half that
// refuses a step when it checks (sudo sch root-apply --dry-run) and says so
// if it is ever asked to apply.
func TestHelperRunAsUserRootRefuses(t *testing.T) {
	args := testfs.ChildArgs(t)
	newResolver = func() (*trust.Resolver, error) { return trust.Open(args[0]) }
	homeOf = func(int) (homes, error) { return homes{dir: "/home/u", jvm: "/home/u"}, nil }
	runRootHelper = func(sch string, o root.Options, dry bool, stdout, _ io.Writer) error {
		if dry {
			fmt.Fprintln(stdout, "refused       write_file      /etc/pip.conf: exists and is not in root's record")
			return fmt.Errorf("exit status 1")
		}
		fmt.Fprintln(stdout, "ROOT-HELPER-APPLIED")
		return nil
	}
	selfExe = func() (*trust.Handle, error) { return nil, fmt.Errorf("none") }
	selfPath = func() (string, error) { return args[1], nil }
	code, out, errs := runSch("", append([]string{"sch"}, args[2:]...)...)
	fmt.Printf("EXIT %d\n%s%s", code, out, errs)
}

// S3C2-2 through sudo: the root half's check (sudo sch root-apply --dry-run)
// refuses, so the user half writes nothing and root is never asked to apply.
// CONTROL: TestApplyAsTheUser, the same apply with a root half that accepts,
// writes the user's files and asks root to apply.
func TestApplySudoRootRefusalWritesNothing(t *testing.T) {
	tr := fakeHost(t)
	tr.Dirs("/etc")
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	before := tr.Snapshot()
	out, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUserRootRefuses", tr.Root, "/usr/local/bin/sch", "apply")
	tr.SameSnapshot(before)
	if !strings.Contains(out, "EXIT 1") || strings.Contains(out, "ROOT-HELPER-APPLIED") ||
		!strings.Contains(out, "refused       write_file      /etc/pip.conf") || !strings.Contains(out, "checked only, nothing was changed") {
		t.Fatalf("%s", out)
	}
	// CONTROL: the same helper is reached when its check passes.
	out, _ = testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUser", tr.Root, "/usr/local/bin/sch", "apply")
	if !strings.Contains(out, "EXIT 0") || !strings.Contains(out, "ROOT-HELPER sch=/usr/local/bin/sch dry=false") || !tr.Exists("/home/u/.npmrc") {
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
	t.Setenv("SUDO_UID", "")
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

// TestHelperRunAsUserRefusedOnWrite is TestHelperRunAsUser with a file of the
// user's changed after both checks passed and before the user half writes:
// a foreign ~/.yarnrc.yml, which the user half refuses as it writes.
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

// S3C2R2-7: a step of the user half refused as it writes, after both checks
// passed (a file changed in between), means root's half is not applied: root
// is asked only for its check (dry=true), never to apply, and the run fails.
// Review 2's mutant C06 (the guard removed) survived every test. CONTROL:
// TestApplySudoRootRefusalWritesNothing's control, the same apply with no
// change in between, asks root to apply (dry=false).
func TestApplyUserRefusedOnWriteSkipsRoot(t *testing.T) {
	tr := fakeHost(t)
	tr.Dirs("/etc")
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	out, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUserRefusedOnWrite", tr.Root, "/usr/local/bin/sch", "apply")
	if !strings.Contains(out, "EXIT 1") || !strings.Contains(out, "ROOT-HELPER dry=true") || strings.Contains(out, "ROOT-HELPER dry=false") ||
		!strings.Contains(out, "== root's files: skipped (a step of yours was refused while it was applied)") ||
		!strings.Contains(out, ".yarnrc.yml") || strings.Contains(out, "SECRET") {
		t.Fatalf("%s", out)
	}
}
