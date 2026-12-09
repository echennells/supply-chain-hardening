//go:build linux

package root

// Controls for review 2d-product-1 (P2D1-1 to P2D1-4, P2D1-6, P2D1-7), root
// half. Each fails on b187976 and passes after the fix, so this file uses
// only what b187976 already had. The way out every refusal names (sch remove
// --forget) is proven through the command, in cmd/sch/p2d2_control_test.go.

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"golang.org/x/sys/unix"
)

const p2d2Orig = "[global]\ntimeout = 10\n"

func p2d2Opts(h int) Options {
	return Options{ReleaseAgeHours: h, Configs: true, AcceptOverwrite: []string{"/etc/pip.conf"}}
}

func p2d2Apply(t *testing.T, ex *Executor, o Options, label string) {
	t.Helper()
	rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow})
	if report.AnyRefused(rs) {
		t.Fatalf("setup: %s refused:\n%s", label, xr1Outcomes(rs))
	}
}

func p2d2Copies(tr *testfs.Tree, dir, prefix string) []string {
	var out []string
	for _, n := range tr.Entries(dir) {
		if strings.HasPrefix(n, prefix) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func p2d2Row(rs []report.Result, dest string) report.Result {
	for _, r := range rs {
		if r.Dest == dest {
			return r
		}
	}
	return report.Result{}
}

func p2d2Sum(tr *testfs.Tree, p string) string {
	c, _ := tr.Read(p)
	s := sha256.Sum256([]byte(c))
	return hex.EncodeToString(s[:])
}

// P2D1-1 (b): the record is written as two files, one after the other. A
// crash between them, or a failed second write (RLIMIT_FSIZE, ENOSPC), left
// record.json from the apply before beside the private record of this one,
// and remove then refused every entry that needed a private hash, for good.
// Now the private record is the whole record, written first, and
// record.json is the copy others may read: remove goes by the private one,
// and is right for every entry.
func TestP2D2_1RecordJSONWriteLostRemoveStaysCorrect(t *testing.T) {
	for _, next := range []string{"remove", "apply then remove"} {
		t.Run(next, func(t *testing.T) {
			tr, ex := hostTree(t)
			tr.File("/etc/pip.conf", p2d2Orig, 0, 0, 0o640)
			p2d2Apply(t, ex, p2d2Opts(48), "apply 1")
			rec1, _ := tr.Read(recordAbs)
			p2d2Apply(t, ex, p2d2Opts(72), "apply 2")
			tr.File(recordAbs, rec1, 0, 0, 0o644) // apply 2's record.json was never written
			if next == "apply then remove" {
				p2d2Apply(t, ex, p2d2Opts(72), "apply 3")
			}
			rs := ex.Remove(context.Background())
			if report.AnyRefused(rs) {
				t.Fatalf("P2D1-1: remove after a lost record.json write refused:\n%s", xr1Outcomes(rs))
			}
			if got, _ := tr.Read("/etc/pip.conf"); got != p2d2Orig {
				t.Fatalf("P2D1-1: /etc/pip.conf after remove is %q", got)
			}
			if left := p2d2Copies(tr, "/etc", "pip.conf."); len(left) != 0 {
				t.Fatalf("P2D1-1: copies left: %v", left)
			}
			if tr.Exists(recordAbs) || tr.Exists(privAbs) {
				t.Fatalf("P2D1-1: a record is left after a clean remove")
			}
		})
	}
}

// P2D1-1 (b), first apply: the private record was written and record.json
// was not. Remove found no record and left everything sch wrote. It now
// goes by the private record.
func TestP2D2_1OnlyPrivateRecordWritten(t *testing.T) {
	tr, ex := hostTree(t)
	tr.File("/etc/pip.conf", p2d2Orig, 0, 0, 0o640)
	p2d2Apply(t, ex, p2d2Opts(48), "apply 1")
	if !tr.Exists(privAbs) {
		t.Fatal("setup: no private record")
	}
	if err := os.Remove(tr.Path(recordAbs)); err != nil {
		t.Fatal(err)
	}
	rs := ex.Remove(context.Background())
	if report.AnyRefused(rs) {
		t.Fatalf("P2D1-1: remove refused:\n%s", xr1Outcomes(rs))
	}
	if got, _ := tr.Read("/etc/pip.conf"); got != p2d2Orig {
		t.Fatalf("P2D1-1: remove with only the private record left /etc/pip.conf as %q\n%s", got, xr1Outcomes(rs))
	}
	if tr.Exists("/etc/npmrc") || tr.Exists(privAbs) {
		t.Fatalf("P2D1-1: files sch wrote, or its private record, are left:\n%s", xr1Outcomes(rs))
	}
}

// P2D1-2, P2D1-3, P2D1-7: remove restores or deletes a file only when it is
// exactly what sch last wrote and the copy it would put back verifies.
// Anything else is refused, and the refusal names every copy with its path
// and the one way out (sch remove --forget). Nothing on disk changes.
func TestP2D2_2RefusalsChangeNothingAndNameTheWayOut(t *testing.T) {
	const rc = "/etc/npmrc"
	for _, c := range []struct {
		name string
		// edit returns the file the person leaves before apply 2.
		edit   func(cur string) string
		before string // /etc/npmrc before apply 1 ("" = absent)
		// after remove 1 (refused), what the person does before remove 2.
		after func(tr *testfs.Tree, edited string)
	}{
		{name: "P2D1-2 edit inside sch's block",
			edit: func(cur string) string {
				return strings.Replace(cur, "\nignore-scripts=true\n", "\nignore-scripts=false\n", 1) + "//registry.corp.invalid/:_authToken=NEW_TOK\n"
			}},
		{name: "P2D1-3b begin line deleted",
			edit: func(cur string) string {
				_, rest, _ := strings.Cut(cur, "\n")
				return rest + "ignore-scripts=false\n//registry.corp.invalid/:_authToken=NEW_TOK\n"
			}},
		{name: "P2D1-3a edited version put back by hand",
			before: "ignore-scripts=false\nregistry=https://registry.corp.invalid/\n",
			edit: func(cur string) string {
				return cur + "ignore-scripts=false\n//registry.corp.invalid/:_authToken=NEW_TOK\n"
			},
			after: func(tr *testfs.Tree, edited string) { tr.File(rc, edited, 0, 0, 0o644) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, ex := hostTree(t)
			if c.before != "" {
				tr.File(rc, c.before, 0, 0, 0o644)
			}
			p2d2Apply(t, ex, Options{ReleaseAgeHours: 48, Configs: true}, "apply 1")
			cur, _ := tr.Read(rc)
			edited := c.edit(cur)
			tr.File(rc, edited, 0, 0, 0o644)
			h2 := 72
			if c.before != "" {
				h2 = 48
			}
			p2d2Apply(t, ex, Options{ReleaseAgeHours: h2, Configs: true}, "apply 2")
			rs := ex.Remove(context.Background())
			if c.after != nil {
				c.after(tr, edited)
				rs = ex.Remove(context.Background())
			}
			snap := tr.Snapshot()
			row := p2d2Row(rs, rc)
			if row.Outcome != report.Refused {
				got, _ := tr.Read(rc)
				t.Fatalf("%s: remove did %q (%s); want it refused. %s now:\n%s", c.name, row.Outcome, row.Detail, rc, got)
			}
			if !strings.Contains(row.Detail, "sch remove --forget="+rc) {
				t.Errorf("%s: the refusal names no way out: %q", c.name, row.Detail)
			}
			for _, n := range p2d2Copies(tr, "/etc", "npmrc.") {
				if !strings.Contains(row.Detail, "/etc/"+n) {
					t.Errorf("%s: the refusal does not say where copy /etc/%s is: %q", c.name, n, row.Detail)
				}
			}
			if rs2 := ex.Remove(context.Background()); p2d2Row(rs2, rc).Outcome != report.Refused {
				t.Fatalf("%s: a second remove did %q", c.name, p2d2Row(rs2, rc).Outcome)
			}
			tr.SameSnapshot(snap)
		})
	}
}

// P2D1-7: XF1-1's documented way out of the XR1-4 refusal (delete the
// edited copy; remove then restores the copy from before sch) did not work
// after a window change: remove kept refusing. That way out is gone: remove
// refuses the file however it ends up, and the refusal names the one way out
// that works after any window change (proved through the command in
// cmd/sch/p2d2_control_test.go, TestP2D2_RootWayOut).
func TestP2D2_7EditedThenWindowChangeNamesAWayOut(t *testing.T) {
	const pip = "/etc/pip.conf"
	tr, ex := hostTree(t)
	tr.File(pip, p2d2Orig, 0, 0, 0o640)
	p2d2Apply(t, ex, p2d2Opts(48), "apply 1")
	tr.File(pip, "[global]\nindex-url = https://pypi.corp.invalid/simple\n", 0, 0, 0o640)
	p2d2Apply(t, ex, p2d2Opts(72), "apply 2")
	var edited string
	for _, n := range p2d2Copies(tr, "/etc", "pip.conf.") {
		if c, _ := tr.Read("/etc/" + n); c != p2d2Orig {
			edited = n
		}
	}
	if edited == "" {
		t.Fatal("setup: apply 2 made no copy of the edit")
	}
	// The way out XF1-1 documented.
	if err := os.Remove(tr.Path("/etc/" + edited)); err != nil {
		t.Fatal(err)
	}
	snap := tr.Snapshot()
	rs := ex.Remove(context.Background())
	row := p2d2Row(rs, pip)
	if row.Outcome != report.Refused || !strings.Contains(row.Detail, "sch remove --forget="+pip) {
		t.Fatalf("P2D1-7: remove after the window change: %q %q; want refused, naming sch remove --forget=%s", row.Outcome, row.Detail, pip)
	}
	if got := p2d2Row(rs, "/etc/npmrc"); got.Outcome == report.Refused {
		t.Fatalf("setup: /etc/npmrc refused: %s", got.Detail)
	}
	if v := snap[pip]; tr.Snapshot()[pip] != v {
		t.Fatalf("P2D1-7: the refused remove changed %s", pip)
	}
}

// p2d2ACL is a POSIX ACL xattr value: user::rwx, user:<uid>:---, group::r-x,
// mask::r-x, other::r-x (mode 0755 with one account denied everything).
func p2d2ACL(uid uint32) []byte {
	es := [][3]uint32{{0x01, 7, 0xffffffff}, {0x02, 0, uid}, {0x04, 5, 0xffffffff}, {0x10, 5, 0xffffffff}, {0x20, 5, 0xffffffff}}
	b := make([]byte, 4+8*len(es))
	binary.LittleEndian.PutUint32(b, 2)
	for i, e := range es {
		binary.LittleEndian.PutUint16(b[4+8*i:], uint16(e[0]))
		binary.LittleEndian.PutUint16(b[6+8*i:], uint16(e[1]))
		binary.LittleEndian.PutUint32(b[8+8*i:], e[2])
	}
	return b
}

func p2d2SetACL(t *testing.T, tr *testfs.Tree, dir, name string) {
	t.Helper()
	if err := unix.Setxattr(tr.Path(dir), name, p2d2ACL(testfs.Nobody), 0); err != nil {
		t.Skipf("POSIX ACLs cannot be set here: %v", err)
	}
	if _, err := unix.Getxattr(tr.Path(dir), name, nil); err != nil {
		t.Fatalf("CONTROL: the ACL set on %s is not there: %v", dir, err)
	}
}

// P2D1-4: an ACL that denies one account a directory above a 0644 file left
// the file's hash in the 0644 record. Decision 28 now counts a file as
// private when it, or any directory above it, has a POSIX ACL (an access ACL,
// or a default one the file inherits): the mode bits do not describe who may
// read it.
func TestP2D2_4ACLKeepsHashPrivate(t *testing.T) {
	const dest = "/usr/local/etc/npmrc"
	for _, c := range []struct{ dir, acl string }{
		{"/usr/local/etc", "system.posix_acl_access"},
		{"/usr/local", "system.posix_acl_access"},
		{"/usr/local", "system.posix_acl_default"},
	} {
		t.Run(c.dir+" "+c.acl, func(t *testing.T) {
			tr, ex := hostTree(t)
			tr.Dirs("/usr/local/etc")
			tr.File(dest, xr1NpmrcPassword("hunter2"), 0, 0, 0o644)
			p2d2SetACL(t, tr, c.dir, c.acl)
			p2d2Apply(t, ex, Options{ReleaseAgeHours: 48, Configs: true, NpmGlobalPath: dest}, "apply")
			pub, _ := tr.Read(recordAbs)
			if strings.Contains(pub, p2d2Sum(tr, dest)) {
				t.Fatalf("P2D1-4: with %s on %s, the 0644 record holds the sha256 of %s", c.acl, c.dir, dest)
			}
			if priv, _ := tr.Read(privAbs); !strings.Contains(priv, p2d2Sum(tr, dest)) {
				t.Fatalf("CONTROL: the private record does not hold the sha256 of %s", dest)
			}
		})
	}
}

// P2D1-6: a directory closed after apply (0755 to 0700) left the file's hash
// in the 0644 record: a re-apply that changed no file did not write the
// record again. Privacy is judged on every apply now, and a change is saved.
func TestP2D2_6ChmodAfterApplyMovesHash(t *testing.T) {
	const dest = "/usr/local/etc/npmrc"
	tr, ex := hostTree(t)
	tr.Dirs("/usr/local/etc")
	tr.File(dest, xr1NpmrcPassword("hunter2"), 0, 0, 0o644)
	o := Options{ReleaseAgeHours: 48, Configs: true, NpmGlobalPath: dest}
	p2d2Apply(t, ex, o, "apply 1")
	if pub, _ := tr.Read(recordAbs); !strings.Contains(pub, p2d2Sum(tr, dest)) {
		t.Fatal("CONTROL: with /usr/local/etc 0755 the hash is not in the 0644 record")
	}
	if err := os.Chmod(tr.Path("/usr/local/etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	p2d2Apply(t, ex, o, "apply 2")
	if pub, _ := tr.Read(recordAbs); strings.Contains(pub, p2d2Sum(tr, dest)) {
		t.Fatalf("P2D1-6: after /usr/local/etc became 0700, the 0644 record still holds the sha256 of %s", dest)
	}
	if priv, _ := tr.Read(privAbs); !strings.Contains(priv, p2d2Sum(tr, dest)) {
		t.Fatalf("P2D1-6: the private record does not hold the sha256 of %s", dest)
	}
}
