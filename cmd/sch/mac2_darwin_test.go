//go:build darwin

package main

// Phase 2D end-state round, MAC2-2 (review-2d-macos-acl2-1; Eric chose
// option (a)): a per-user record that would be refused for the ACL entries it
// would inherit is a refusal of the user half, judged in the dry run before
// anything is written. Without --skip-refused nothing is written (the files
// were written with no record before, and a later record listed them as
// "preexisting", so sch remove could never take them back). With it, the
// other files are written, the record is not, and the run exits 1. MAC2-1 for
// the case where the record is the only such refusal: it lists the
// directories the run made that pass the entry on, each with chmod -N; after
// every printed command, an unrecorded write still blocks retry and a 0600 file
// another tool makes in those directories carries no entry past its mode.
//
// It uses only what cbc61de had, so it runs there as the CONTROL, where it
// fails: the plain apply exits 0 and writes every file with no record.

import (
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

const mac2Rec = "/home/u/.config/supply-chain-hardening/record.json"

var (
	mac2RecordLine = regexp.MustCompile(`(?m)^refused +record +` + regexp.QuoteMeta(mac2Rec) + `: (.*)$`)
	mac2AnyWayOut  = regexp.MustCompile(`chmod (-a# \d+|-N) ('[^']*'|\$'[^']*'|[^\s;]+)`)
	mac2DirWayOut  = regexp.MustCompile(`chmod -N ('[^']*'|\$'[^']*'|[^\s;]+)`)

	// END1-7: a result line, and the summary's three counts.
	end17Line    = regexp.MustCompile(`(?m)^(created|replaced|unchanged|updated|refused|skipped|kept|would [a-z]+) +([a-z_]+) +/`)
	end17Summary = regexp.MustCompile(`(?m)^sch: (?:apply finished with refusals|dry run complete) \((\d+) files checked, (\d+) (?:would change|changed), (\d+) refused\)$`)
)

// end17Counts: the summary counts every refused line as refused, and every
// line but a directory's as checked: the record's refusal is a file sch did
// not write, as a refused file is (END1-7: it was counted as refused only).
func end17Counts(t *testing.T, out string) {
	t.Helper()
	m := end17Summary.FindStringSubmatch(out)
	if m == nil {
		t.Errorf("END1-7: no summary line:\n%s", out)
		return
	}
	checked, refused := 0, 0
	for _, l := range end17Line.FindAllStringSubmatch(out, -1) {
		if l[2] != "ensure_dir" && l[2] != "remove_dir" {
			checked++
		}
		if l[1] == "refused" {
			refused++
		}
	}
	if m[1] != fmt.Sprint(checked) || m[3] != fmt.Sprint(refused) {
		t.Errorf("END1-7: the summary says %s checked and %s refused; the lines give %d and %d:\n%s", m[1], m[3], checked, refused, out)
	}
}

// TestHelperMAC2User runs sch as the account it is started as, with the root
// half stubbed out (as TestHelperXR1User does on Linux).
func TestHelperMAC2User(t *testing.T) {
	args := testfs.ChildArgs(t)
	newResolver = func() (*trust.Resolver, error) { return trust.Open(args[0]) }
	homeOf = func(int) (homes, error) { return homes{dir: "/home/u", jvm: "/home/u"}, nil }
	runRootHelper = func(string, root.Options, bool, io.Writer, io.Writer) error { return nil }
	runRootRemoveHelper = func(string, bool, []string, io.Writer, io.Writer) error { return nil }
	selfExe = func() (*trust.Handle, error) { return nil, fmt.Errorf("none") }
	selfPath = func() (string, error) { return "/usr/local/bin/sch", nil }
	nowUTC = func() time.Time { return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC) }
	code, out, errs := runSch("", append([]string{"sch"}, args[1:]...)...)
	fmt.Printf("EXIT %d\n%s%s", code, out, errs)
}

// TestHelperMAC2OtherTool runs as uid 1000, as another tool would: in each
// directory it is given it makes a 0600 secret.
func TestHelperMAC2OtherTool(t *testing.T) {
	for _, d := range testfs.ChildArgs(t) {
		if err := os.WriteFile(filepath.Join(d, "tool-secret"), []byte("TOOL_TOKEN\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func mac2Host(t *testing.T) *testfs.Tree {
	t.Helper()
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	tr.Dirs("/etc")
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	// The review's case: ~/.config carries the entry, the home does not.
	tr.Dir("/home/u/.config", testfs.UID, testfs.UserGID, 0o700)
	if out, err := osexec.Command("/bin/chmod", "+a", "user:daemon allow read,file_inherit,directory_inherit", tr.Path("/home/u/.config")).CombinedOutput(); err != nil {
		t.Fatalf("chmod +a: %v %s", err, out)
	}
	return tr
}

func mac2RunUser(t *testing.T, tr *testfs.Tree, args ...string) string {
	t.Helper()
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperMAC2User", append([]string{tr.Root}, args...)...)
	if err != nil {
		t.Fatalf("sch %v: %v\n%s", args, err, out)
	}
	return out
}

// Without --skip-refused: the dry run and the apply both refuse the record,
// and the apply writes nothing.
func TestMAC2_2RecordRefusedWritesNothingDarwin(t *testing.T) {
	tr := mac2Host(t)
	before := tr.Snapshot()

	out := mac2RunUser(t, tr, "apply", "--home-only", "--dry-run")
	if !strings.Contains(out, "EXIT 1") || !mac2RecordLine.MatchString(out) {
		t.Errorf("MAC2-2: the dry run does not refuse the record:\n%s", out)
	}
	end17Counts(t, out)
	if m := mac2RecordLine.FindStringSubmatch(out); m != nil && !strings.Contains(m[1], "refused before anything is written") {
		t.Errorf("END1-7: the dry run's record refusal: %q", m[1])
	}
	tr.SameSnapshot(before)

	out = mac2RunUser(t, tr, "apply", "--home-only")
	if !strings.Contains(out, "EXIT 1") || !strings.Contains(out, "nothing was changed") || !mac2RecordLine.MatchString(out) {
		t.Errorf("MAC2-2: the apply does not refuse the record before writing:\n%s", out)
	}
	if m := mac2RecordLine.FindStringSubmatch(out); m != nil && !strings.Contains(m[1], "chmod -a# 0 /home/u/.config") {
		t.Errorf("MAC2-2: the record's refusal gives no way out on ~/.config: %q", m[1])
	}
	tr.SameSnapshot(before)

	// With no partial installation, fixing the inherited ACL is sufficient.
	if o, err := osexec.Command("/bin/chmod", "-a#", "0", tr.Path("/home/u/.config")).CombinedOutput(); err != nil {
		t.Fatalf("repair ACL: %v %s", err, o)
	}
	out = mac2RunUser(t, tr, "apply", "--home-only")
	if !strings.Contains(out, "EXIT 0") || !tr.Exists(mac2Rec) {
		t.Errorf("apply after ACL repair did not write the record:\n%s", out)
	}
}

// With --skip-refused: the other files are written, the record is not, the
// run exits 1, and the record's refusal lists the directories the run made
// (MAC2-1). Repairing the ACL cannot restore the missing history.
func TestMAC2_2RecordRefusedSkipRefusedDarwin(t *testing.T) {
	tr := mac2Host(t)

	out := mac2RunUser(t, tr, "apply", "--home-only", "--skip-refused")
	if !strings.Contains(out, "EXIT 1") {
		t.Errorf("MAC2-2: --skip-refused with the record refused exits 0:\n%s", out)
	}
	for _, p := range []string{"/home/u/.npmrc", "/home/u/.config/pip/pip.conf", "/home/u/.config/uv/uv.toml"} {
		if !tr.Exists(p) {
			t.Errorf("--skip-refused did not write %s:\n%s", p, out)
		}
	}
	if tr.Exists(mac2Rec) || tr.Exists(filepath.Dir(mac2Rec)) {
		t.Errorf("the record or its directory was written:\n%s", out)
	}
	m := mac2RecordLine.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("MAC2-2: no refusal line for the record:\n%s", out)
	}
	detail := m[1]
	if !strings.Contains(detail, "chmod -a# 0 /home/u/.config") {
		t.Errorf("missing parent ACL repair instruction: %q", detail)
	}
	// END1-7: the files not refused were written, so the record's refusal
	// does not say it came before anything was written.
	if strings.Contains(detail, "before anything is written") || !strings.Contains(detail, "not written; the files not refused were (--skip-refused)") {
		t.Errorf("END1-7: the record's refusal in a --skip-refused run that wrote files: %q", detail)
	}
	end17Counts(t, out)
	// pnpm and Poetry read theirs in sessions with XDG_CONFIG_HOME.
	made := []string{"/home/u/.config/pip", "/home/u/.config/pnpm", "/home/u/.config/pypoetry", "/home/u/.config/uv"}
	var listed []string
	for _, l := range mac2DirWayOut.FindAllStringSubmatch(detail, -1) {
		listed = append(listed, l[1])
	}
	slices.Sort(listed)
	if !slices.Equal(listed, made) {
		t.Errorf("MAC2-1: the record's refusal lists %v with chmod -N; want %v\n%s", listed, made, detail)
	}

	for _, c := range mac2AnyWayOut.FindAllStringSubmatch(detail, -1) {
		args := append(strings.Fields(c[1]), tr.Path(c[2]))
		if o, err := osexec.Command("/bin/chmod", args...).CombinedOutput(); err != nil {
			t.Fatalf("chmod %v: %v %s", args, err, o)
		}
	}
	before := tr.Snapshot()
	out = mac2RunUser(t, tr, "apply", "--home-only")
	if !strings.Contains(out, "EXIT 1") || !strings.Contains(out, "unfinished apply at /home/u/.sch-apply-pending") || tr.Exists(mac2Rec) {
		t.Errorf("retry after ACL repair must refuse the unrecorded installation:\n%s", out)
	}
	tr.SameSnapshot(before)

	var hosts []string
	for _, d := range made {
		hosts = append(hosts, tr.Path(d))
	}
	if o, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperMAC2OtherTool", hosts...); err != nil {
		t.Fatalf("the other tool: %v\n%s", err, o)
	}
	for _, h := range hosts {
		s := filepath.Join(h, "tool-secret")
		fd, err := unix.Open(s, unix.O_RDONLY|unix.O_NOFOLLOW, 0)
		if err != nil {
			t.Fatal(err)
		}
		why, _, err := trust.FileACL(fd, 0o600)
		unix.Close(fd)
		if err != nil || why != trust.ACLFine {
			ls, _ := osexec.Command("/bin/ls", "-le", s).CombinedOutput()
			t.Errorf("MAC2-1: %s carries an entry past its 0600 mode after every printed command:\n%s", s, ls)
		}
	}
}

// An inherited read grant at HOME would also expose the pending marker.
// Even --skip-refused must stop before writing any managed file here.
func TestHomeACLBlocksPendingMarkerDarwin(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0644)
	if o, err := osexec.Command("/bin/chmod", "+a", "user:daemon allow read,file_inherit,directory_inherit", tr.Path("/home/u")).CombinedOutput(); err != nil {
		t.Fatalf("chmod +a: %v %s", err, o)
	}
	before := tr.Snapshot()
	out := mac2RunUser(t, tr, "apply", "--home-only", "--skip-refused")
	if !strings.Contains(out, "EXIT 1") || !strings.Contains(out, ".sch-apply-pending") || !strings.Contains(out, "chmod -a# 0 /home/u") {
		t.Fatalf("missing marker refusal or ACL repair instruction:\n%s", out)
	}
	tr.SameSnapshot(before)
	if o, err := osexec.Command("/bin/chmod", "-a#", "0", tr.Path("/home/u")).CombinedOutput(); err != nil {
		t.Fatalf("repair ACL: %v %s", err, o)
	}
	if out := mac2RunUser(t, tr, "apply", "--home-only"); !strings.Contains(out, "EXIT 0") || !tr.Exists(mac2Rec) {
		t.Fatalf("apply after ACL repair failed:\n%s", out)
	}
}
