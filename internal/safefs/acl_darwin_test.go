//go:build darwin

package safefs

// The macOS ACL round (2d-macos-acl). An APFS entry with file_inherit is
// copied into every file made in its directory, and the mode bits do not
// mask it: a new 0600 file there was readable by the entry's account, and
// fchmod did not change that (MEASURED on macos-15 for the runner account and
// for root, run 48429699934). Nothing here needs root: the caller owns the
// tree and /bin/chmod +a sets the entries.

import (
	"os"
	"os/exec"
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

// ReadFile reports the file's own ACL and its directory's inheritable one to
// any caller (the merges refuse on either before writing anything).
func TestDarwinReadFileSeesACLs(t *testing.T) {
	_, r, p := aclTree(t)
	for _, c := range []struct {
		dir, name   string
		acl, dirACL bool
	}{
		{"/inherit", "old", false, true},
		{"/inheritdeny", "old", false, true},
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
		if ent.ACL != c.acl || ent.DirDefaultACL != c.dirACL {
			t.Errorf("euid %d %s/%s: ACL %v DirDefaultACL %v; want %v %v", os.Geteuid(), c.dir, c.name, ent.ACL, ent.DirDefaultACL, c.acl, c.dirACL)
		}
	}
}

// No file this package makes may come out with an entry that grants another
// account anything: a 0600 copy of a token file, or a new file, in /inherit
// is refused and nothing is left behind. A directory whose new files inherit
// only deny entries, and a plain one, are the CONTROLS.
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
