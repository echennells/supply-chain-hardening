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
		{"permit generic_all", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 21}), true, true},
		{"permit write_security", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 12}), true, true},
		{"permit take_ownership", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 13}), true, true},
		{"permit delete", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 4}), true, true},
		{"permit append/add_subdirectory", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 5}), true, true},
		{"permit write_attributes", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 8}), true, true},
		{"permit write_extattributes", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 10}), true, true},
		{"permit every read right", build(binary.BigEndian, 1, [2]uint32{permit, 1<<1 | 1<<3 | 1<<7 | 1<<9 | 1<<11 | 1<<20}), false, true},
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

// S3C2R2-4, macOS: HasACL counts any entry, allow or deny (a rewrite drops a
// deny entry too, and whoever it denied could then read the file); "no ACL"
// and an empty one count none; anything unparseable counts as an ACL.
func TestACLEntries(t *testing.T) {
	build := func(order binary.ByteOrder, count uint32, n int) []byte {
		b := make([]byte, 44+24*n)
		order.PutUint32(b, 0x012cc16d)
		order.PutUint32(b[36:], count)
		return b
	}
	for _, c := range []struct {
		name string
		b    []byte
		n    int
		ok   bool
	}{
		{"one entry", build(binary.BigEndian, 1, 1), 1, true},
		{"two entries, little-endian", build(binary.LittleEndian, 2, 2), 2, true},
		{"no ACL", build(binary.BigEndian, 0xffffffff, 0), 0, true},
		{"empty ACL", build(binary.BigEndian, 0, 0), 0, true},
		{"truncated", build(binary.BigEndian, 3, 1), 0, false},
		{"bad magic", append([]byte{1, 2, 3, 4}, make([]byte, 40)...), 0, false},
		{"short", []byte{1, 2}, 0, false},
	} {
		if n, ok := trust.ACLEntries(c.b); n != c.n || ok != c.ok {
			t.Errorf("%s: %d %v; want %d %v", c.name, n, ok, c.n, c.ok)
		}
	}
}

// 2d-macos-acl: which entries a new file in a directory inherits (any with
// file_inherit, allow or deny; only_inherit too; an entry already inherited
// whose file_inherit is clear is not passed on), and whether a file's ACL
// grants anything (any allow entry refuses a 0600 file, decision 31). The
// flag values are what macos-15
// reported (run 48429699934): 0x21 allow+file_inherit, 0x121 with
// only_inherit, 0x22 deny+file_inherit, 0x41 allow+directory_inherit, 0x11
// an allow entry a new file inherited. Unparseable counts as both.
func TestACLInheritsAndGrants(t *testing.T) {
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
	const read = 1 << 1
	for _, c := range []struct {
		name                     string
		b                        []byte
		inherits, grants, parsed bool
	}{
		{"allow, file_inherit", build(binary.LittleEndian, 1, [2]uint32{0x21, read}), true, true, true},
		{"allow, file_inherit, only_inherit", build(binary.LittleEndian, 1, [2]uint32{0x121, read}), true, true, true},
		{"deny, file_inherit", build(binary.LittleEndian, 1, [2]uint32{0x22, read}), true, false, true},
		{"allow, directory_inherit only", build(binary.LittleEndian, 1, [2]uint32{0x41, 0xe}), false, true, true},
		{"inherited allow (a new file's)", build(binary.LittleEndian, 1, [2]uint32{0x11, read}), false, true, true},
		{"deny delete (home directories)", build(binary.BigEndian, 1, [2]uint32{0x2, 1 << 4}), false, false, true},
		{"deny then inheriting allow, big-endian", build(binary.BigEndian, 2, [2]uint32{0x2, read}, [2]uint32{0x21, read}), true, true, true},
		{"no ACL", build(binary.LittleEndian, 0xffffffff), false, false, true},
		{"empty ACL", build(binary.LittleEndian, 0), false, false, true},
		{"truncated", build(binary.LittleEndian, 2, [2]uint32{0x21, read}), false, false, false},
		{"bad magic", append([]byte{1, 2, 3, 4}, make([]byte, 40)...), false, false, false},
	} {
		inh, ok1 := trust.ParseACLInherits(c.b)
		why, _ := trust.ACLJudgeFile(c.b, 0o600)
		gr, ok2 := why == trust.ACLReads || why == trust.ACLWrites, why != trust.ACLUnparsed
		if inh != c.inherits || gr != c.grants || ok1 != c.parsed || ok2 != c.parsed {
			t.Errorf("%s: inherits %v grants %v parsed %v %v; want %v %v %v", c.name, inh, gr, ok1, ok2, c.inherits, c.grants, c.parsed)
		}
	}
}

// I-a: freadlink is trapped only on a kernel that has it (macOS 13 = Darwin 22).
func TestFreadlinkGate(t *testing.T) {
	for rel, ok := range map[string]bool{"22.6.0": true, "23.0.0": true, "24.1.0": true, "25.0.0": true,
		"21.6.0": false, "20.1.0": false, "": false, "garbage": false, "2x.1": false} {
		if trust.FreadlinkSupported(rel) != ok {
			t.Errorf("%q: %v", rel, !ok)
		}
	}
}

// I-d: a passwd or group file read short (a line over 1 MiB) gives no
// private group: an account after that line would go unseen.
func TestPrivateGroupNeedsWholeFiles(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/home")
	long := "x:x:2000:2000:" + strings.Repeat("g", 2<<20) + ":/x:/bin/sh\n"
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n"+long+"m:x:1001:1000::/home/m:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	r := resolver(t, tr)
	if p, err := trust.PrivateGroup(r, u, u); err == nil || p.PrivateGroup() != -1 {
		t.Fatalf("a short read gave %v %v", p, err)
	}
	// CONTROL: the same files without the long line (and without m) qualify.
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	if p, err := trust.PrivateGroup(r, u, u); err != nil || p.PrivateGroup() != u {
		t.Fatalf("CONTROL: %v %v", p, err)
	}
}

// pad16MiB is short, well-formed lines (each under the 1 MiB line limit)
// filling exactly 16 MiB, so that a read cut at 16 MiB still parses cleanly
// and only the size check can refuse.
func pad16MiB(t *testing.T, head, line, pre, suf string) string {
	var b strings.Builder
	b.WriteString(head)
	for b.Len()+len(line)+len(pre)+len(suf)+2000 <= 16<<20 {
		b.WriteString(line)
	}
	b.WriteString(pre + strings.Repeat("g", 16<<20-b.Len()-len(pre)-len(suf)) + suf)
	if b.Len() != 16<<20 {
		t.Fatalf("setup: %d bytes", b.Len())
	}
	return b.String()
}

// I3-a (review 4's TestPoC4PasswdOver16MiB, extended to /etc/group): an
// account or member past 16 MiB must not go unseen. "m" (primary group 1000)
// or a member "m" of group 1000 sits after 16 MiB of valid lines; read cut at
// 16 MiB, uid 1000 would wrongly get group 1000 as its private group.
func TestPrivateGroupRefusesFilesOver16MiB(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/home")
	r := resolver(t, tr)
	passwd := pad16MiB(t, "u:x:1000:1000::/home/u:/bin/sh\n", "p:x:3000:3000:"+strings.Repeat("g", 1000)+":/x:/bin/sh\n", "q:x:3001:3001:", ":/x:/bin/sh\n")
	group := pad16MiB(t, "u:x:1000:\n", "p"+strings.Repeat("g", 1000)+":x:3000:\n", "q", ":x:3001:\n")
	for _, c := range []struct{ name, passwd, group, want string }{
		{"passwd", passwd + "m:x:1001:1000::/home/m:/bin/sh\n", "u:x:1000:\n", "/etc/passwd exceeds 16777216 bytes"},
		{"group", "u:x:1000:1000::/home/u:/bin/sh\n", group + "u2:x:1000:m\n", "/etc/group exceeds 16777216 bytes"},
	} {
		tr.File("/etc/passwd", c.passwd, 0, 0, 0o644)
		tr.File("/etc/group", c.group, 0, 0, 0o644)
		if p, err := trust.PrivateGroup(r, u, u); err == nil || p.PrivateGroup() != -1 || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s past 16 MiB: %v %v; want %q", c.name, p, err, c.want)
		}
	}
	// CONTROL: the same files at exactly 16 MiB, without the account or
	// member after them, qualify; with them but unpadded, they are seen.
	tr.File("/etc/passwd", passwd, 0, 0, 0o644)
	tr.File("/etc/group", group, 0, 0, 0o644)
	if p, err := trust.PrivateGroup(r, u, u); err != nil || p.PrivateGroup() != u {
		t.Fatalf("CONTROL 16 MiB: %v %v", p, err)
	}
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\nm:x:1001:1000::/home/m:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	if _, err := trust.PrivateGroup(r, u, u); err == nil || !strings.Contains(err.Error(), "also the primary group") {
		t.Fatalf("CONTROL m: %v", err)
	}
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\nu2:x:1000:m\n", 0, 0, 0o644)
	if _, err := trust.PrivateGroup(r, u, u); err == nil || !strings.Contains(err.Error(), "lists another member") {
		t.Fatalf("CONTROL member: %v", err)
	}
}

// ResolveExec judges an execute-only binary (such as 04511/04111 /usr/bin/sudo
// on macOS and RHEL) as a non-root user without requiring read permission,
// while still enforcing owner, mode, execute bit and nosuid.
func TestResolveExecExecuteOnly(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/bin")
	tr.File("/usr/bin/sudo", "SUDO", 0, 0, 0o111)
	tr.File("/usr/bin/user-sudo", "SUDO", u, u, 0o111)
	tr.File("/usr/bin/noexec", "DATA", 0, 0, 0o000)
	out, err := testfs.RunAs(t, u, u, "TestHelperResolveExecAsUser", tr.Root,
		"/usr/bin/sudo", "/usr/bin/user-sudo", "/usr/bin/noexec", "/usr/bin")
	if err != nil {
		t.Fatalf("RunAs: %v\n%s", err, out)
	}
	if !strings.Contains(out, "OPENEXEC-ERR /usr/bin/sudo ") || !strings.Contains(out, "permission denied") {
		t.Fatalf("CONTROL: OpenExec should need read permission on 0111 binary:\n%s", out)
	}
	if !strings.Contains(out, "RESOLVED /usr/bin/sudo "+tr.Path("/usr/bin/sudo")) {
		t.Fatalf("ResolveExec failed on 0111 root binary:\n%s", out)
	}
	if !strings.Contains(out, "REFUSED /usr/bin/user-sudo ") || !strings.Contains(out, "not owned by root") {
		t.Fatalf("ResolveExec accepted user-owned 0111 binary:\n%s", out)
	}
	if !strings.Contains(out, "REFUSED /usr/bin/noexec ") || !strings.Contains(out, "not executable") {
		t.Fatalf("ResolveExec accepted 0000 file:\n%s", out)
	}
	if !strings.Contains(out, "REFUSED /usr/bin ") || !strings.Contains(out, "is a directory") {
		t.Fatalf("ResolveExec accepted directory:\n%s", out)
	}
}

// TestHelperResolveExecAsUser runs as RunAs's child for TestResolveExecExecuteOnly.
func TestHelperResolveExecAsUser(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if h, err := r.OpenExec(args[1], trust.Root()); err != nil {
		println("OPENEXEC-ERR", args[1], err.Error())
	} else {
		h.Close()
		println("OPENEXEC-OK", args[1])
	}
	for _, p := range args[1:] {
		got, err := r.ResolveExec(p, trust.Root())
		if err != nil {
			println("REFUSED", p, err.Error())
			continue
		}
		println("RESOLVED", p, got)
	}
}

// Measure ResolveExec against the host's real /usr/bin/sudo (04511 on macOS,
// 04111 on RHEL, 4755 on Debian/Ubuntu), including when running as non-root.
func TestResolveExecSystemSudo(t *testing.T) {
	if _, err := os.Stat("/usr/bin/sudo"); err != nil {
		t.Skip("no /usr/bin/sudo here")
	}
	r, err := trust.System()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, err := r.ResolveExec("/usr/bin/sudo", trust.Root())
	if err != nil {
		t.Fatalf("ResolveExec(/usr/bin/sudo) as uid %d: %v", os.Geteuid(), err)
	}
	if got != "/usr/bin/sudo" && got != "/private/usr/bin/sudo" {
		t.Logf("resolved /usr/bin/sudo -> %s", got)
	}
}

// N01b: ResolveExec refuses an execute-only binary on a nosuid mount (as uid 1000).
func TestResolveExecNosuid(t *testing.T) {
	testfs.RequireRoot(t)
	var st syscall.Statfs_t
	if runtime.GOOS != "linux" || syscall.Statfs("/dev/shm", &st) != nil || st.Flags&0x2 == 0 {
		t.Skip("no nosuid mount at /dev/shm here")
	}
	dir, err := os.MkdirTemp("/dev/shm", "sch-nosuid-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(dir)
	// I4-d: a setup step that fails must fail the test, not leave a file that
	// is refused for another reason.
	for _, err := range []error{
		os.Chmod(dir, 0o755),
		os.WriteFile(filepath.Join(dir, "sudo"), []byte("SUDO"), 0o111),
		os.Chmod(filepath.Join(dir, "sudo"), 0o111),
		os.WriteFile(filepath.Join(dir, "sch"), []byte("SCH"), 0o755),
		os.Chmod(filepath.Join(dir, "sch"), 0o755),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	out, err := testfs.RunAs(t, u, u, "TestHelperResolveExecAsUser", dir, "/sudo", "/sch")
	if err != nil {
		t.Fatalf("RunAs: %v\n%s", err, out)
	}
	for _, p := range []string{"/sudo", "/sch"} { // execute-only, and readable
		if l := resolveLine(out, p); !strings.Contains(l, "REFUSED "+p+" ") || !strings.Contains(l, "nosuid") {
			t.Fatalf("ResolveExec accepted %s on a nosuid mount:\n%s", p, out)
		}
	}
}

func resolveLine(out, path string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "REFUSED "+path+" ") || strings.HasPrefix(l, "RESOLVED "+path+" ") {
			return l
		}
	}
	return ""
}
