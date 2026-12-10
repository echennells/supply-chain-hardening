//go:build darwin

package safefs

// 2d-macos-acl2 (review-2d-macos-acl-1). Decision 31: a new or rewritten file
// that would inherit an allow entry is refused only when its mode does not
// let everyone read it, or when an inherited entry grants a right beyond
// reading (MAC1-1); deny-only entries are kept, and a file that carries them
// converges (MAC1-2); every refusal names the entry and a command that
// removes it, and the command works (MAC1-4). These tests use only what
// f12dc00 already had (CreateOrReplace, ReadFile, CopyBesideDedup), so they
// run against it as the CONTROL: each fails there.

import (
	"crypto/sha256"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// macBase: a fresh directory under /tmp, owned by the caller, its resolver,
// and the caller's policy.
func macBase(t *testing.T) (string, *trust.Resolver, trust.Policy) {
	t.Helper()
	b, err := os.MkdirTemp("/tmp", "sch-acl2-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("/bin/chmod", "-R", "-N", b).Run()
		os.RemoveAll(b)
	})
	if err := os.Chmod(b, 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := trust.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	p := trust.Root()
	if os.Geteuid() != 0 {
		p = trust.User(os.Geteuid())
	}
	return b, r, p
}

// macDir makes b+rel (0755) and gives it the entries, in order.
func macDir(t *testing.T, b, rel string, aces ...string) {
	t.Helper()
	if err := os.Mkdir(b+rel, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(b+rel, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, a := range aces {
		chmodPlusA(t, a, b+rel)
	}
}

func macOpen(t *testing.T, r *trust.Resolver, rel string, p trust.Policy) *trust.Handle {
	t.Helper()
	h, err := r.OpenDir(rel, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

// lsIndex is the index ls -le gives the first entry of path's ACL that
// contains want (-1: none), and the listing.
func lsIndex(t *testing.T, path, want string) (int, string) {
	t.Helper()
	out, err := exec.Command("/bin/ls", "-led", path).CombinedOutput()
	if err != nil {
		t.Fatalf("ls -led %s: %v %s", path, err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		n, rest, ok := strings.Cut(strings.TrimSpace(l), ": ")
		if i, err := strconv.Atoi(n); ok && err == nil && strings.Contains(rest, want) {
			return i, string(out)
		}
	}
	return -1, string(out)
}

// As root the command starts with sudo: root's files are root's to change.
var wayOut = regexp.MustCompile(`see it with: ls -led? (\S+); remove that entry with: ((?:sudo )?chmod -a# (\d+) (\S+))`)

// runWayOut finds the command a refusal gives, checks that it names entry
// want of the directory's ACL as ls -le numbers it, and runs it. The
// refusal names the directory as the resolver sees it (path; the real path
// when the resolver's root is /, as in sch), so the command runs on host,
// where the test's resolver root puts it.
func runWayOut(t *testing.T, refusal, path, host, want string) {
	t.Helper()
	m := wayOut.FindStringSubmatch(refusal)
	if m == nil {
		t.Fatalf("no way out in %q", refusal)
	}
	if strings.HasPrefix(m[2], "sudo ") != (os.Geteuid() == 0) {
		t.Errorf("euid %d: %q; want sudo exactly when root runs it", os.Geteuid(), m[2])
	}
	at, listing := lsIndex(t, host, want)
	if m[1] != path || m[4] != path || m[3] != strconv.Itoa(at) {
		t.Fatalf("way out %q names %s entry %s; ls -le numbers %q in %s %d:\n%s", m[2], m[4], m[3], want, path, at, listing)
	}
	cmd := "chmod -a# " + m[3] + " " + host
	if out, err := exec.Command("/bin/sh", "-c", cmd).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v %s", cmd, err, out)
	}
}

// MAC1-1: the three cases decision 31 names, a real write and its dry run
// agreeing on each (the dry run is what promises "nothing written on a
// refusal"), and a directory with no entries as the CONTROL.
func TestDarwinDecision31NewFiles(t *testing.T) {
	b, r, p := macBase(t)
	macDir(t, b, "/read", "user:daemon allow read,file_inherit")
	macDir(t, b, "/write")
	macDir(t, b, "/plain")
	hw := macOpen(t, r, "/write", p)
	// After the walk judged it: an entry that grants writing makes the
	// directory itself untrusted, which is not the case under test.
	chmodPlusA(t, "user:daemon allow write,file_inherit", b+"/write")
	for _, c := range []struct {
		dir  string
		mode fs.FileMode
		ok   bool
	}{
		{"/read", 0o644, true},   // (a) everyone may read it already
		{"/read", 0o600, false},  // (a) the entry would let daemon read past the mode
		{"/read", 0o640, false},  // (a)
		{"/write", 0o644, false}, // (b) a write right, at any mode
		{"/plain", 0o600, true},  // CONTROL
	} {
		h := hw
		if c.dir != "/write" {
			h = macOpen(t, r, c.dir, p)
		}
		name := "f" + strconv.FormatUint(uint64(c.mode), 8)
		before := names(t, b+c.dir)
		_, derr := CreateOrReplace(h, name, []byte("x=1\n"), Options{UID: -1, GID: -1, Mode: c.mode, DryRun: true})
		_, werr := CreateOrReplace(h, name, []byte("x=1\n"), Options{UID: -1, GID: -1, Mode: c.mode})
		if c.ok {
			if derr != nil || werr != nil {
				t.Errorf("euid %d %s %04o: dry run %v, write %v; want both to pass", os.Geteuid(), c.dir, c.mode, derr, werr)
				continue
			}
			if st, err := os.Stat(b + c.dir + "/" + name); err != nil || st.Mode().Perm() != c.mode {
				t.Errorf("euid %d %s %04o: %v %v; want the file at its mode", os.Geteuid(), c.dir, c.mode, st, err)
			}
			continue
		}
		if derr == nil || werr == nil {
			t.Errorf("euid %d %s %04o: dry run %v, write %v; want both refused", os.Geteuid(), c.dir, c.mode, derr, werr)
		}
		if after := names(t, b+c.dir); !slices.Equal(before, after) {
			t.Errorf("euid %d %s %04o: entries %v -> %v; want nothing left behind", os.Geteuid(), c.dir, c.mode, before, after)
		}
	}
}

// MAC1-4: the refusal names the directory's entry as ls -le numbers it, and
// the command it gives removes that entry and nothing else; the file is then
// written. An entry before it (a stock-style deny) makes the index matter.
func TestDarwinRefusalWayOutWorks(t *testing.T) {
	b, r, p := macBase(t)
	macDir(t, b, "/rd", "user:nobody deny delete", "user:daemon allow read,file_inherit")
	macDir(t, b, "/wr", "user:nobody deny delete")
	hw := macOpen(t, r, "/wr", p)
	chmodPlusA(t, "user:daemon allow write,file_inherit", b+"/wr") // after the walk, as above
	for _, c := range []struct {
		dir, want string
		h         *trust.Handle
		mode      fs.FileMode
	}{
		{"/rd", "daemon allow", macOpen(t, r, "/rd", p), 0o600},
		{"/wr", "daemon allow", hw, 0o644},
	} {
		for _, dry := range []bool{true, false} {
			_, err := CreateOrReplace(c.h, "f", []byte("x=1\n"), Options{UID: -1, GID: -1, Mode: c.mode, DryRun: dry})
			if err == nil {
				t.Fatalf("euid %d %s dry=%v: written; want refused", os.Geteuid(), c.dir, dry)
			}
			if !strings.Contains(err.Error(), "would inherit entry 1 ") {
				t.Errorf("euid %d %s dry=%v: %v; want the reason to name entry 1", os.Geteuid(), c.dir, dry, err)
			}
		}
		_, err := CreateOrReplace(c.h, "f", []byte("x=1\n"), Options{UID: -1, GID: -1, Mode: c.mode})
		runWayOut(t, err.Error(), c.dir, b+c.dir, c.want)
		if at, listing := lsIndex(t, b+c.dir, "nobody deny delete"); at != 0 {
			t.Errorf("%s: the way out took the wrong entry:\n%s", c.dir, listing)
		}
		if _, err := CreateOrReplace(c.h, "f", []byte("x=1\n"), Options{UID: -1, GID: -1, Mode: c.mode}); err != nil {
			t.Errorf("euid %d %s after the way out: %v", os.Geteuid(), c.dir, err)
		}
	}
}

// MAC1-2: a file that carries only the deny entries its directory passes on
// is no reason to refuse; a rewrite gets them again, so a second run changes
// nothing, and a third with new content replaces it. A file with an entry of
// its own beside them is still refused (a rewrite would drop it).
func TestDarwinDenyInheritConverges(t *testing.T) {
	b, r, p := macBase(t)
	macDir(t, b, "/deny", "user:daemon deny read,file_inherit,directory_inherit")
	h := macOpen(t, r, "/deny", p)
	one, two := []byte("x=1\n"), []byte("x=2\n")
	opts := Options{UID: -1, GID: -1, Mode: 0o644}
	if out, err := CreateOrReplace(h, "f", one, opts); err != nil || out != Created {
		t.Fatalf("first write: %s %v", out, err)
	}
	if out, err := CreateOrReplace(h, "own", one, opts); err != nil || out != Created {
		t.Fatalf("first write: %s %v", out, err)
	}
	chmodPlusA(t, "user:nobody deny write", b+"/deny/own")
	ent, _, err := ReadFile(h, "f", 0)
	if err != nil || ent.ACL || ent.DirDefaultACL {
		t.Errorf("euid %d: f, which carries only the inherited deny: ACL %v DirDefaultACL %v %v; want neither", os.Geteuid(), ent.ACL, ent.DirDefaultACL, err)
	}
	if ent, _, err := ReadFile(h, "own", 0); err != nil || !ent.ACL {
		t.Errorf("euid %d: own, with an entry of its own (CONTROL): ACL %v %v; want true", os.Geteuid(), ent.ACL, err)
	}
	if out, err := CreateOrReplace(h, "f", one, opts); err != nil || out != Unchanged {
		t.Errorf("second write: %s %v; want unchanged", out, err)
	}
	prev := sha256.Sum256(one)
	opts.Prev = &prev
	if out, err := CreateOrReplace(h, "f", two, opts); err != nil || out != Replaced {
		t.Errorf("new content: %s %v; want replaced", out, err)
	}
	if ent, _, err := ReadFile(h, "f", 0); err != nil || ent.ACL {
		t.Errorf("after the rewrite: ACL %v %v; want false (the deny came back)", ent.ACL, err)
	}
	if at, listing := lsIndex(t, b+"/deny/f", "daemon inherited deny read"); at != 0 {
		t.Errorf("the rewritten file lost the inherited deny:\n%s", listing)
	}
}

// After the way out on a directory (its read entry removed), a 0644 file made
// under the entry still carries it, as an inherited entry the directory no
// longer passes on. Dropping a read grant on a file everyone may read changes
// no reader, so it is rewritten (MEASURED in the e2e probe: /etc/environment
// was refused on the run after the way out). A deny entry left the same way
// is still refused: dropping it would let daemon read (CONTROL).
func TestDarwinStaleInheritedEntryAfterWayOut(t *testing.T) {
	b, r, p := macBase(t)
	macDir(t, b, "/r", "user:daemon allow read,file_inherit")
	macDir(t, b, "/d", "user:daemon deny read,file_inherit")
	one, two := []byte("x=1\n"), []byte("x=2\n")
	prev := sha256.Sum256(one)
	for _, c := range []struct {
		dir     string
		refused bool
	}{{"/r", false}, {"/d", true}} {
		h := macOpen(t, r, c.dir, p)
		if _, err := CreateOrReplace(h, "f", one, Options{UID: -1, GID: -1, Mode: 0o644}); err != nil {
			t.Fatalf("%s: %v", c.dir, err)
		}
		if out, err := exec.Command("/bin/chmod", "-a#", "0", b+c.dir).CombinedOutput(); err != nil {
			t.Fatalf("chmod -a# 0 %s: %v %s", c.dir, err, out)
		}
		ent, _, err := ReadFile(h, "f", 0)
		if err != nil {
			t.Fatal(err)
		}
		if ent.ACL != c.refused {
			t.Errorf("euid %d %s: ACL %v; want %v", os.Geteuid(), c.dir, ent.ACL, c.refused)
		}
		if c.refused {
			continue
		}
		if out, err := CreateOrReplace(h, "f", two, Options{UID: -1, GID: -1, Mode: 0o644, Prev: &prev}); err != nil || out != Replaced {
			t.Errorf("%s rewrite: %s %v", c.dir, out, err)
		}
		if at, listing := lsIndex(t, b+c.dir+"/f", "daemon"); at != -1 {
			t.Errorf("%s: the rewrite still carries the entry:\n%s", c.dir, listing)
		}
	}
}

// A 0600 copy of a token file is reused only when nothing reaches past its
// mode: one that has gained an allow entry is not, and a new copy is made.
func TestDarwinCopyReuseSkipsExposed(t *testing.T) {
	b, r, p := macBase(t)
	macDir(t, b, "/plain")
	if err := os.WriteFile(b+"/plain/old", []byte("//r.example/:_authToken=COPY_TOKEN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := macOpen(t, r, "/plain", p)
	cp1, reused, err := CopyBesideDedup(h, "old")
	if err != nil || reused {
		t.Fatalf("first copy: %q %v %v", cp1, reused, err)
	}
	if cp, reused, err := CopyBesideDedup(h, "old"); err != nil || !reused || cp != cp1 {
		t.Fatalf("CONTROL: second copy %q reused %v %v; want %q reused", cp, reused, err, cp1)
	}
	chmodPlusA(t, "user:daemon allow read", b+"/plain/"+filepath.Base(cp1)) // cp1 is the path as the resolver sees it
	cp3, reused, err := CopyBesideDedup(h, "old")
	if err != nil || reused || cp3 == cp1 {
		t.Errorf("euid %d: copy after daemon was let read %s: %q reused %v %v; want a new copy", os.Geteuid(), cp1, cp3, reused, err)
	}
}

// A new directory that would take an entry granting a write right is not
// made (the walk would refuse it, so it would stay behind for nothing), dry
// run or not; the way out works; one that takes a read-only entry is made.
func TestDarwinNewDirWriteInherit(t *testing.T) {
	b, r, p := macBase(t)
	macDir(t, b, "/dw", "user:nobody deny delete")
	macDir(t, b, "/dr", "user:daemon allow list,search,directory_inherit")
	hw := macOpen(t, r, "/dw", p)
	chmodPlusA(t, "user:daemon allow add_file,directory_inherit", b+"/dw") // after the walk
	for _, dry := range []bool{true, false} {
		if _, err := EnsureDir(hw, "sub", Options{UID: -1, GID: -1, Mode: 0o700, DryRun: dry}); err == nil || !strings.Contains(err.Error(), "would inherit entry 1 ") {
			t.Errorf("euid %d dry=%v: %v; want refused naming entry 1", os.Geteuid(), dry, err)
		}
	}
	if got := names(t, b+"/dw"); len(got) != 0 {
		t.Errorf("/dw holds %v; want nothing", got)
	}
	_, err := EnsureDir(hw, "sub", Options{UID: -1, GID: -1, Mode: 0o700})
	if err == nil {
		t.Fatal("made")
	}
	runWayOut(t, err.Error(), "/dw", b+"/dw", "daemon allow")
	if _, err := EnsureDir(hw, "sub", Options{UID: -1, GID: -1, Mode: 0o700}); err != nil {
		t.Errorf("after the way out: %v", err)
	}
	if _, err := EnsureDir(macOpen(t, r, "/dr", p), "sub", Options{UID: -1, GID: -1, Mode: 0o700}); err != nil {
		t.Errorf("CONTROL, a read-only entry: %v", err)
	}
}
