//go:build linux

package root

// Controls for review 2d-cleanup-1, CLN1-1 and CLN1-2, in the executor.
//
// CLN1-1: a remove
// interrupted at any step leaves a record that names everything still on
// disk, so the next remove finishes the job. On 50e5a8c an interrupt after
// the last file entry deleted the record, and the directories root had made
// (/etc/uv, ~root/.cargo, ...) stayed, named nowhere.

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// cancelAfter is a context whose Err turns to Canceled at the n+1th call:
// Remove asks it once before each step, so n is the number of steps that run.
type cancelAfter struct {
	context.Context
	n int
}

func (c *cancelAfter) Err() error {
	if c.n <= 0 {
		return context.Canceled
	}
	c.n--
	return nil
}

func TestCLN1_1RemoveInterruptedAtAnyStepKeepsWhatIsLeftRecorded(t *testing.T) {
	o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}
	// The steps: one per file entry and one per directory root made.
	tr, ex := hostTree(t)
	ex.Apply(context.Background(), o, Facts{})
	rec := readRecord(t, tr)
	steps := len(rec.Files) + len(rec.CreatedDirs)
	if len(rec.Files) == 0 || len(rec.CreatedDirs) == 0 {
		t.Fatalf("setup: the apply recorded %d files and directories %q; the sweep needs files and directories", len(rec.Files), rec.CreatedDirs)
	}
	for n := 0; n <= steps; n++ {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			tr, ex := hostTree(t)
			before := tr.Snapshot()
			ex.Apply(context.Background(), o, Facts{})
			ex.Remove(&cancelAfter{context.Background(), n})
			rs := ex.Remove(context.Background())
			for _, r := range rs {
				if r.Outcome == "refused" {
					t.Errorf("the remove after one interrupted after %d steps refused %s: %s", n, r.Dest, r.Detail)
				}
			}
			tr.SameSnapshot(before)
		})
	}
}

// TestHelperCLN1_2Remove runs root's remove in this process as root on the
// tree args[0], with --forget=args[1] (none when empty), after setting its
// own file size limit to args[2] bytes: a refusal that only the real step
// meets (writing the copy back), which the dry run does not foresee.
func TestHelperCLN1_2Remove(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		fmt.Println("OPEN:", err)
		return
	}
	ex := &Executor{Resolver: r, Allow: DefaultAllowlist()}
	if args[1] != "" {
		ex.Forget = []string{args[1]}
	}
	n, _ := strconv.ParseUint(args[2], 10, 64)
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: n, Max: n}); err != nil {
		fmt.Println("CANNOT SET:", err)
		return
	}
	for _, res := range ex.Remove(context.Background()) {
		fmt.Printf("ROW %s\t%s\t%s\n", res.Outcome, res.Dest, res.Detail)
	}
}

func cln12Row(out, dest string) (outcome, detail string) {
	for _, l := range strings.Split(out, "\n") {
		if f := strings.SplitN(strings.TrimPrefix(l, "ROW "), "\t", 3); strings.HasPrefix(l, "ROW ") && len(f) == 3 && f[1] == dest {
			outcome, detail = f[0], f[2]
		}
	}
	return outcome, detail
}

// CLN1-2: a refusal only the real step meets (on a host, EBUSY on a
// bind-mounted file, EPERM on an immutable one, EROFS; here a file size
// limit the copy's write back exceeds) is refused again by every remove. On
// 50e5a8c --forget was refused too ("remove does not refuse this file",
// from its dry run), so remove and --forget looped and the entry could not
// be dropped without changing the file. Now --forget drops it, and the file
// and its copy stay exactly as they are.
func TestCLN1_2ForgetAfterARefusalOnlyTheRealStepMeets(t *testing.T) {
	const pip = "/etc/pip.conf"
	const limit = 16 << 10
	tr, ex := hostTree(t)
	orig := "[global]\nindex-url = https://u:CLN12SECRET@pypi.corp.invalid/simple\n" +
		strings.Repeat("# a comment line that makes the original larger than the child's file size limit\n", 1024)
	tr.File(pip, orig, 0, 0, 0o640)
	for _, r := range ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true, AcceptOverwrite: []string{pip}}, Facts{}) {
		if r.Outcome == "refused" {
			t.Fatalf("setup: apply refused %s: %s", r.Dest, r.Detail)
		}
	}
	entry, ok := readRecord(t, tr).Files[pip]
	if !ok || entry.Backup == "" {
		t.Fatalf("setup: %s not recorded with a copy: %+v", pip, entry)
	}
	written, _ := tr.Read(pip)
	cp := filepath.Dir(pip) + "/" + entry.Backup
	// CONTROL: the dry run foresees no refusal.
	ex.DryRun = true
	for _, r := range ex.Remove(context.Background()) {
		if r.Dest == pip && r.Outcome != "would restore" {
			t.Fatalf("CONTROL: the dry run says %s %q", r.Outcome, r.Detail)
		}
	}
	ex.DryRun = false
	child := func(forget string) string {
		out, _ := testfs.RunAs(t, 0, 0, "TestHelperCLN1_2Remove", tr.Root, forget, strconv.Itoa(limit))
		return out
	}
	out := child("")
	if o, d := cln12Row(out, pip); o != "refused" || !strings.Contains(d, "file too large") {
		t.Fatalf("CONTROL: remove under the limit: %s %q\n%s", o, d, out)
	}
	before := tr.Snapshot()
	out = child(pip)
	o, d := cln12Row(out, pip)
	if o != Forgotten || !strings.HasPrefix(d, ForgottenDetail+"; remove refused it: ") || !strings.Contains(d, "file too large") || strings.Contains(d, "Way out") {
		t.Fatalf("CLN1-2: remove --forget=%s after a refusal only the real step meets: %s %q\n%s", pip, o, d, out)
	}
	// POL1-4: the line names the copy, and says the file still holds what
	// sch wrote, which no record names now.
	if !strings.Contains(d, "sch's copies of it: "+cp) || !strings.Contains(d, "it is still exactly what sch last wrote") {
		t.Errorf("POL1-4: the forgotten line does not name the copy %s, or does not say the file is still sch's: %q", cp, d)
	}
	if got, _ := tr.Read(pip); got != written {
		t.Errorf("the forget changed %s", pip)
	}
	if got, _ := tr.Read(cp); got != orig {
		t.Errorf("the forget changed the copy %s", cp)
	}
	after := tr.Snapshot()
	for k, v := range before {
		// The record directory goes with its last entry (and the link count
		// of the directory above it with it).
		if !strings.HasPrefix(k, RecordDir) && k != recordParent && after[k] != v {
			t.Errorf("the forget changed %s", k)
		}
	}
	if b, ok := tr.Read(recordAbs); ok && strings.Contains(b, `"`+pip+`"`) {
		t.Errorf("%s is still in the record", pip)
	}
}

// CLN1-2 and P2D2-2: --forget of an entry remove handles neither drops it
// nor is refused: remove handles it as usual and says --forget was not
// needed (a dry run says what --forget would do if the step is refused).
// Dropping it would leave sch's content in place unrecorded.
func TestCLN1_2ForgetOfAHealthyEntryIsHandledAsUsual(t *testing.T) {
	const pip = "/etc/pip.conf"
	tr, ex := hostTree(t)
	tr.File(pip, "[global]\ntimeout = 10\n", 0, 0, 0o640)
	before := tr.Snapshot()
	ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true, AcceptOverwrite: []string{pip}}, Facts{})
	ex.Forget = []string{pip}
	ex.DryRun = true
	snap := tr.Snapshot()
	for _, r := range ex.Remove(context.Background()) {
		if r.Dest == pip && (r.Outcome != "would restore" || !strings.HasSuffix(r.Detail, "; "+ForgetIfRefused)) {
			t.Fatalf("dry run: %s %q", r.Outcome, r.Detail)
		}
	}
	tr.SameSnapshot(snap)
	ex.DryRun = false
	for _, r := range ex.Remove(context.Background()) {
		if r.Dest == pip && (r.Outcome != "restored" || !strings.HasSuffix(r.Detail, "; "+ForgetNotNeeded)) {
			t.Fatalf("remove --forget of a healthy entry: %s %q", r.Outcome, r.Detail)
		}
	}
	// Every file back as it was, the original pip.conf included (the copy is
	// restored by rename, so its inode is the file's now: compare content).
	got, _ := tr.Read(pip)
	if got != "[global]\ntimeout = 10\n" || tr.Exists(recordAbs) {
		t.Fatalf("after remove --forget: %s = %q, record left: %v", pip, got, tr.Exists(recordAbs))
	}
	after := tr.Snapshot()
	for k := range before {
		if _, ok := after[k]; !ok {
			t.Errorf("gone: %s", k)
		}
	}
	for k := range after {
		if _, ok := before[k]; !ok {
			t.Errorf("appeared: %s", k)
		}
	}
}

// CLN1-6: a reason that ended in "; left as it is" (the rewrite checks: an
// ACL, a default ACL, an owner who may not read the file) read "...; left as
// it is; left alone. ..." in a refusal, and safefs's restore check added a
// bare "(backup kept at <name>)" before Refusal named every copy by its full
// path. Each refusal now says "left alone" once, and names a copy only by
// its full path.
func TestCLN1_6RefusalSaysLeftAloneOnce(t *testing.T) {
	entry := RecordEntry{Prior: PriorBackup, Backup: "pip.conf.1.2026-12-10@00:00:00~"}
	for _, what := range []string{
		"has an ACL, which a rewrite would not keep, so who may read it could change; left as it is",
		"changed while it was being checked; left alone",
		"changed since sch wrote it",
	} {
		d := Refusal("/etc/pip.conf", what, entry, nil)
		if strings.Count(d, "left alone") != 1 || strings.Contains(d, "left as it is") || strings.Contains(d, "backup kept at") {
			t.Errorf("%q gives %q", what, d)
		}
	}
}
