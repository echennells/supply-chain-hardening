//go:build linux || darwin

package trust_test

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// I2: a directory the caller may search but not list (0711) is walked
// through, as the kernel's own lookup does (Linux: O_PATH). Run as uid 1000:
// root reads every directory anyway.
func TestTraverseOnlyDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("macOS has no O_PATH: a directory on the way must be readable")
	}
	tr := testfs.New(t)
	tr.Dir("/a", 0, 0, 0o711)
	tr.Dir("/a/u", u, u, 0o755)
	tr.File("/a/u/f", "x", u, u, 0o644)
	out, err := testfs.RunAs(t, u, u, "TestHelperOpenAsUser", tr.Root, "/a/u", "/a/u/f")
	if err != nil || !strings.Contains(out, "OPENED /a/u") || !strings.Contains(out, "OPENED /a/u/f") {
		t.Fatalf("as uid 1000 under a 0711 directory: %v\n%s", err, out)
	}
	// CONTROL: a directory it may not even search is still refused.
	tr.Dir("/b", 0, 0, 0o700)
	tr.Dir("/b/u", u, u, 0o755)
	out, _ = testfs.RunAs(t, u, u, "TestHelperOpenAsUser", tr.Root, "/b/u")
	if !strings.Contains(out, "REFUSED /b/u") || !strings.Contains(out, "permission denied") {
		t.Fatalf("0700 directory: %s", out)
	}
}

// TestHelperOpenAsUser runs as RunAs's child: it opens each path under the
// user policy and prints the verdict.
func TestHelperOpenAsUser(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range args[1:] {
		h, err := r.OpenDir(p, trust.User(os.Getuid()))
		if err != nil {
			h, err = r.OpenFile(p, trust.User(os.Getuid()))
		}
		if err != nil {
			println("REFUSED", p, err.Error())
			continue
		}
		println("OPENED", p)
		h.Close()
	}
}

// Decision 4: a user's private group may have its write bit set.
func TestPrivateGroup(t *testing.T) {
	testfs.RequireRoot(t)
	setup := func(t *testing.T, passwd, group string) (*testfs.Tree, *trust.Resolver) {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/home")
		tr.File("/etc/passwd", passwd, 0, 0, 0o644)
		tr.File("/etc/group", group, 0, 0, 0o644)
		tr.Dir("/home/u", u, u, 0o775)
		tr.File("/home/u/f", "", u, u, 0o664)
		tr.Dir("/home/shared", 0, 4242, 0o775) // another group's write bit
		return tr, resolver(t, tr)
	}
	passwd := "root:x:0:0::/root:/bin/sh\nu:x:1000:1000::/home/u:/bin/sh\n"
	cases := []struct {
		name, passwd, group string
		upg                 bool
	}{
		{"private group", passwd, "root:x:0:\nu:x:1000:\n", true},
		{"lists only the user", passwd, "u:x:1000:u\n", true},
		{"another member", passwd, "u:x:1000:u,mallory\n", false},
		{"a second group line with the gid", passwd, "u:x:1000:\nalias:x:1000:mallory\n", false},
		{"another account's primary group", passwd + "m:x:1001:1000::/home/m:/bin/sh\n", "u:x:1000:\n", false},
		{"no group entry", passwd, "root:x:0:\n", false},
		{"no passwd entry", "root:x:0:0::/root:/bin/sh\n", "u:x:1000:\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, r := setup(t, c.passwd, c.group)
			p, err := trust.PrivateGroup(r, u, u)
			if c.upg != (err == nil) || (p.PrivateGroup() == u) != c.upg {
				t.Fatalf("PrivateGroup: %v %v", p, err)
			}
			h, err := r.OpenFile("/home/u/f", p)
			if c.upg {
				accepted(t, h, err, "/home/u/f")
			} else {
				refused(t, h, err, "/home/u", "writable by group", u, 0o775)
			}
			// Another group's write bit is never accepted.
			h, err = r.OpenDir("/home/shared", p)
			refused(t, h, err, "/home/shared", "writable by group", 0, 0o775)
			// Root's policy is unchanged.
			h, err = r.OpenFile("/home/u/f", trust.Root())
			refused(t, h, err, "/home/u", "not owned by root", u, 0o775)
		})
	}
}

// L3: a file root would run or copy into place must not sit on a nosuid
// mount (every user mount is); configuration paths there are still fine.
func TestExecRefusesNosuidMounts(t *testing.T) {
	testfs.RequireRoot(t)
	if runtime.GOOS != "linux" {
		t.Skip("needs a nosuid mount the test can write; Linux's /dev/shm is one")
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs("/dev/shm", &st); err != nil || st.Flags&0x2 == 0 { // ST_NOSUID
		t.Skip("/dev/shm is missing or not mounted nosuid here")
	}
	base, err := os.MkdirTemp("/dev/shm", "sch-test-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(base)
	os.Chmod(base, 0o755)
	root := filepath.Join(base, "root")
	os.Mkdir(root, 0o755)
	os.Chmod(root, 0o755)
	os.WriteFile(filepath.Join(root, "tool"), []byte("x"), 0o755)
	os.Chmod(filepath.Join(root, "tool"), 0o755)
	r, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	h, err := r.OpenExec("/tool", trust.Root())
	if err == nil || !strings.Contains(err.Error(), "mounted nosuid") {
		if h != nil {
			h.Close()
		}
		t.Fatalf("nosuid exec: %v", err)
	}
	h, err = r.OpenFile("/tool", trust.Root()) // CONTROL: as a file it is trusted
	if err != nil {
		t.Fatal(err)
	}
	h.Close()
	// CONTROL: the same file on the test tree's own filesystem passes.
	tr := testfs.New(t)
	tr.File("/tool", "x", 0, 0, 0o755)
	tr.File("/data", "x", 0, 0, 0o644)
	rr := resolver(t, tr)
	if h, err := rr.OpenExec("/tool", trust.Root()); err != nil {
		if strings.Contains(err.Error(), "nosuid") {
			t.Skip("the test tree itself is on a nosuid mount here")
		}
		t.Fatal(err)
	} else {
		h.Close()
	}
	h, err = rr.OpenExec("/data", trust.Root())
	refused(t, h, err, "/data", "not executable", 0, 0o644)
}

// L4 parser: an ACL entry that permits a write right is refused; deny
// entries and "no ACL" are not; anything unparseable is refused.
func TestACLParser(t *testing.T) {
	build := func(order binary.ByteOrder, count uint32, aces ...[2]uint32) []byte {
		b := make([]byte, 44+24*len(aces))
		order.PutUint32(b, 0x012cc16d)
		order.PutUint32(b[36:], count)
		for i, a := range aces {
			order.PutUint32(b[44+24*i+16:], a[0])
			order.PutUint32(b[44+24*i+20:], a[1])
		}
		return b
	}
	const permit, deny = 1, 2
	const addFile, deleteChild, readData, generic = 1 << 2, 1 << 6, 1 << 1, 1 << 23
	for _, c := range []struct {
		name        string
		b           []byte
		permits, ok bool
	}{
		{"permit add_file", build(binary.BigEndian, 1, [2]uint32{permit, addFile}), true, true},
		{"permit delete_child, little-endian", build(binary.LittleEndian, 1, [2]uint32{permit, deleteChild}), true, true},
		{"permit generic write", build(binary.BigEndian, 1, [2]uint32{permit, generic}), true, true},
		{"inherited permit write", build(binary.BigEndian, 2, [2]uint32{deny, readData}, [2]uint32{permit | 1<<4, addFile}), true, true},
		{"deny delete (home directories)", build(binary.BigEndian, 1, [2]uint32{deny, 1 << 4}), false, true},
		{"permit read only", build(binary.BigEndian, 1, [2]uint32{permit, readData}), false, true},
		{"no ACL", build(binary.BigEndian, 0xffffffff), false, true},
		{"empty ACL", build(binary.BigEndian, 0), false, true},
		{"bad magic", append([]byte{1, 2, 3, 4}, make([]byte, 40)...), false, false},
		{"truncated", build(binary.BigEndian, 3, [2]uint32{permit, readData}), false, false},
		{"short", []byte{1, 2}, false, false},
	} {
		permits, ok := trust.ACLPermitsWrite(c.b)
		if permits != c.permits || ok != c.ok {
			t.Errorf("%s: permits %v ok %v; want %v %v", c.name, permits, ok, c.permits, c.ok)
		}
	}
}
