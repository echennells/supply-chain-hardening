//go:build darwin

package safefs

// The macOS ACL round (2d-macos-acl). An APFS entry with file_inherit is
// copied into every file made in its directory, and the mode bits do not
// mask it: a new 0600 file there was readable by the entry's account, and
// fchmod did not change that (MEASURED on macos-15 for the runner account and
// for root, run 48429699934). Nothing here needs root: the caller owns the
// tree and /bin/chmod +a sets the entries.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func chmodPlusA(t *testing.T, ace string, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if out, err := exec.Command("/bin/chmod", "+a", ace, p).CombinedOutput(); err != nil {
			t.Fatalf("chmod +a %q %s: %v %s", ace, p, err, out)
		}
	}
}

// aclTree: /inherit (new files inherit "daemon may read"), /inheritdeny (they
// inherit "daemon may not read"), /plain; each holds a 0600 "old" made before
// the entries, and /plain also "aclfile", which has an entry of its own.
func aclTree(t *testing.T) (string, *trust.Resolver, trust.Policy) {
	t.Helper()
	b, err := os.MkdirTemp("/tmp", "sch-acl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("/bin/chmod", "-R", "-N", b).Run()
		os.RemoveAll(b)
	})
	for _, d := range []string{"", "/inherit", "/inheritdeny", "/plain"} {
		if d != "" {
			if err := os.Mkdir(b+d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(b+d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"/inherit/old", "/inheritdeny/old", "/plain/old", "/plain/aclfile"} {
		if err := os.WriteFile(b+f, []byte("//r.example/:_authToken=SAFEFS_ACL_TOKEN\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chmod(b+f, 0o600)
	}
	chmodPlusA(t, "user:daemon allow read,file_inherit", b+"/inherit")
	chmodPlusA(t, "user:daemon deny read,file_inherit", b+"/inheritdeny")
	chmodPlusA(t, "user:daemon deny read", b+"/plain/aclfile")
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

func names(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// ReadFile reports, to any caller, a file whose ACL a rewrite would not keep
// (the merges refuse it before writing anything), with the reason. What a
// directory passes to new files is judged when one is made, at its mode
// (decision 31), so DirDefaultACL is never set on macOS (2d-macos-acl2).
func TestDarwinReadFileSeesACLs(t *testing.T) {
	_, r, p := aclTree(t)
	for _, c := range []struct {
		dir, name   string
		acl, dirACL bool
	}{
		{"/inherit", "old", false, false},
		{"/inheritdeny", "old", false, false},
		{"/plain", "old", false, false},
		{"/plain", "aclfile", true, false},
	} {
		h, err := r.OpenDir(c.dir, p)
		if err != nil {
			t.Fatal(err)
		}
		ent, _, err := ReadFile(h, c.name, 0)
		h.Close()
		if err != nil {
			t.Fatalf("%s/%s: %v", c.dir, c.name, err)
		}
		if ent.ACL != c.acl || ent.DirDefaultACL != c.dirACL || (ent.ACLRefusal != "") != c.acl {
			t.Errorf("euid %d %s/%s: ACL %v DirDefaultACL %v %q; want %v %v", os.Geteuid(), c.dir, c.name, ent.ACL, ent.DirDefaultACL, ent.ACLRefusal, c.acl, c.dirACL)
		}
	}
}

// MAC1-4: a file refused for its own ACL is told why, with a command that
// clears it; after the command, ReadFile no longer refuses it.
func TestDarwinFileRefusalWayOutWorks(t *testing.T) {
	b, r, p := aclTree(t)
	for _, f := range []string{"/plain/allow", "/plain/allow644"} {
		if err := os.WriteFile(b+f, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	os.Chmod(b+"/plain/allow644", 0o644)
	chmodPlusA(t, "user:daemon allow read", b+"/plain/allow", b+"/plain/allow644")
	h, err := r.OpenDir("/plain", p)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	read := func(name string) Entry {
		t.Helper()
		ent, _, err := ReadFile(h, name, 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return ent
	}
	// A read entry on a 0644 file reaches no further than its mode, but a
	// rewrite would drop it: refused as an entry of its own (CONTROL for the
	// mode rule).
	if ent := read("allow644"); !ent.ACL || !strings.Contains(ent.ACLRefusal, "has ACL entries of its own") {
		t.Errorf("allow644: ACL %v %q; want refused for an entry of its own", ent.ACL, ent.ACLRefusal)
	}
	ent := read("allow")
	if !ent.ACL || !strings.Contains(ent.ACLRefusal, "has entry 0 in its ACL, which allows reading, and its mode (0600)") {
		t.Fatalf("allow: ACL %v %q; want refused, naming entry 0", ent.ACL, ent.ACLRefusal)
	}
	runWayOut(t, ent.ACLRefusal, "/plain/allow", b+"/plain/allow", "daemon allow read")
	if ent := read("allow"); ent.ACL {
		t.Errorf("allow after the way out: still refused: %s", ent.ACLRefusal)
	}
	ent = read("aclfile")
	clear := "if they are not needed, remove them with: chmod -N /plain/aclfile"
	if os.Geteuid() == 0 {
		clear = "if they are not needed, remove them with: sudo chmod -N /plain/aclfile"
	}
	if !ent.ACL || !strings.Contains(ent.ACLRefusal, clear) {
		t.Fatalf("aclfile: ACL %v %q; want %q", ent.ACL, ent.ACLRefusal, clear)
	}
	if out, err := exec.Command("/bin/chmod", "-N", b+"/plain/aclfile").CombinedOutput(); err != nil {
		t.Fatalf("chmod -N: %v %s", err, out)
	}
	if ent := read("aclfile"); ent.ACL {
		t.Errorf("aclfile after chmod -N: still refused: %s", ent.ACLRefusal)
	}
}

// CheckCopy is the dry run's word on a 0600 copy: refused where a new one
// would inherit a read entry, unless a copy that can be reused is there.
func TestDarwinCheckCopy(t *testing.T) {
	b, r, p := aclTree(t)
	if err := os.Mkdir(b+"/inh2", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b+"/inh2/old", []byte("//r.example/:_authToken=CHECKCOPY_TOKEN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := r.OpenDir("/inh2", p)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	cp, err := CopyBeside(h, "old") // before the directory's entry
	if err != nil {
		t.Fatal(err)
	}
	chmodPlusA(t, "user:daemon allow read,file_inherit", b+"/inh2")
	if err := CheckCopy(h, "old"); err != nil {
		t.Errorf("with a reusable copy: %v", err)
	}
	if got, reused, err := CopyBesideDedup(h, "old"); err != nil || !reused || got != cp {
		t.Errorf("copy with a reusable one: %q %v %v; want %q reused", got, reused, err, cp)
	}
	if err := os.Remove(b + "/inh2/" + filepath.Base(cp)); err != nil {
		t.Fatal(err)
	}
	if err := CheckCopy(h, "old"); err == nil || !errors.Is(err, ErrInheritedACL) {
		t.Errorf("with no copy: %v; want refused for the inherited ACL", err)
	}
}

// No 0600 file this package makes may come out with an entry that lets
// another account read it (decision 31): a 0600 copy of a token file, or a
// new 0600 file, in /inherit is refused and nothing is left behind. A
// directory whose new files inherit only deny entries, and a plain one, are
// the CONTROLS.
func TestDarwinNewFilesInheritNoGrant(t *testing.T) {
	b, r, p := aclTree(t)
	for _, c := range []struct {
		dir     string
		refused bool
	}{{"/inherit", true}, {"/inheritdeny", false}, {"/plain", false}} {
		h, err := r.OpenDir(c.dir, p)
		if err != nil {
			t.Fatal(err)
		}
		before := names(t, b+c.dir)
		cp, cerr := CopyBeside(h, "old")
		_, werr := CreateOrReplace(h, "made", []byte("ignore-scripts=true\n"), Options{UID: -1, GID: -1, Mode: 0o600})
		h.Close()
		after := names(t, b+c.dir)
		if c.refused {
			if cerr == nil || werr == nil {
				t.Errorf("euid %d %s: copy %q %v, new file %v; want both refused", os.Geteuid(), c.dir, cp, cerr, werr)
			}
			if !slices.Equal(before, after) {
				t.Errorf("euid %d %s: entries %v -> %v; want nothing left behind", os.Geteuid(), c.dir, before, after)
			}
			for _, e := range []error{cerr, werr} {
				if e != nil && !strings.Contains(e.Error(), "ACL") {
					t.Errorf("euid %d %s: %v; want the reason to name the ACL", os.Geteuid(), c.dir, e)
				}
			}
			continue
		}
		if cerr != nil || werr != nil {
			t.Errorf("euid %d %s (CONTROL): copy %v, new file %v", os.Geteuid(), c.dir, cerr, werr)
		}
	}
}
