//go:build linux

package trust_test

import (
	"encoding/binary"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 40, on the shape of an agent VM's image (Hatch, measured
// 2026-12-05): root runs in a user namespace, and a tool's files belong to
// an id outside its map, which reads as the overflow id, 65534. So does the
// namespace's own nobody, which anyone who becomes it may write as. Only the
// kernel tells the two apart: asked to give the file that owner, it refuses
// (EPERM) for the first and does it for the second.
//
// The parent builds the tree and re-runs this test as root of a new user
// namespace (testfs.RunInUserNamespaceAs) whose map covers 0 to 65534 and
// leaves this namespace's uid 0 out. A file this namespace's root owns, with
// group testfs.NSRoot, reads there as 65534:0: the shape that passes. Each
// CONTROL differs from it in one thing.
func TestRootToolOwnerOutsideTheIDMap(t *testing.T) {
	testfs.RequireRoot(t)
	if root := os.Getenv("SCH_USERNS_TREE"); root != "" {
		ownerOutsideChild(t, root, os.Getenv("SCH_USERNS_CASE"), os.Getenv("SCH_USERNS_ACL") != "")
		return
	}
	const r0 = testfs.NSRoot
	tr := testfs.New(t)
	if err := os.Lchown(tr.Root, r0, r0); err != nil {
		t.Fatal(err)
	}
	tr.Dir("/opt", r0, r0, 0o755)
	for _, d := range []string{"/opt/img", "/opt/ro", "/opt/acl"} {
		tr.Dir(d, 0, r0, 0o755)
		tr.Dir(d+"/bin", 0, r0, 0o755)
		tr.File(d+"/bin/tool", "\x7fELF", 0, r0, 0o755)
	}
	tr.Link("/opt/img/bin/link", "tool", 0, r0)
	tr.Link("/opt/img/bin/nobodylink", "tool", testfs.NSNobody, r0)
	tr.File("/opt/img/bin/suid", "\x7fELF", 0, r0, 0o755)
	if err := syscall.Chmod(tr.Root+"/opt/img/bin/suid", syscall.S_ISUID|0o755); err != nil {
		t.Fatal(err)
	}
	tr.Dir("/opt/nobody", testfs.NSNobody, r0, 0o755)
	tr.File("/opt/nobody/tool", "\x7fELF", testfs.NSNobody, r0, 0o755)
	tr.Dir("/opt/both", 0, 0, 0o755)
	tr.File("/opt/both/tool", "\x7fELF", 0, 0, 0o755)
	tr.Dir("/opt/mine", r0, r0, 0o755)
	tr.File("/opt/mine/tool", "\x7fELF", r0, r0, 0o755)
	acl := "1"
	if err := unix.Setxattr(tr.Root+"/opt/acl/bin/tool", "system.posix_acl_access", userACL(r0+1000), 0); err != nil {
		if os.Getenv("SCH_REQUIRE_ROOT_TESTS") != "" {
			t.Fatalf("an ACL cannot be set on the test tree: %v", err)
		}
		t.Logf("no ACL control: %v", err)
		acl = ""
	}
	run := func(cred testfs.NSCred, c string) {
		t.Helper()
		out, err := testfs.RunInUserNamespaceAs(t, "TestRootToolOwnerOutsideTheIDMap", cred, "SCH_USERNS_TREE="+tr.Root, "SCH_USERNS_CASE="+c, "SCH_USERNS_ACL="+acl)
		t.Logf("%s:\n%s", c, out)
		if err != nil || !strings.Contains(out, "--- PASS: TestRootToolOwnerOutsideTheIDMap") {
			t.Fatalf("%s, as root of a user namespace: %v", c, err)
		}
	}
	run(testfs.NSCred{MountNS: true}, "main")
	// CONTROL: the same tree, with this process holding a group the map
	// leaves out, which reads as the overflow id there.
	run(testfs.NSCred{Kept: []int{testfs.NSOutside}}, "kept")

	// The child cannot see this: no question it asked changed an owner.
	for p, want := range map[string][2]uint32{
		"/opt/img/bin/tool": {0, r0}, "/opt/img/bin/link": {0, r0}, "/opt/img/bin/nobodylink": {testfs.NSNobody, r0},
		"/opt/nobody/tool": {testfs.NSNobody, r0}, "/opt/both/tool": {0, 0}, "/opt/ro/bin/tool": {0, r0}, "/opt/img/bin/suid": {0, r0},
	} {
		var st syscall.Stat_t
		if err := syscall.Lstat(tr.Root+p, &st); err != nil || st.Uid != want[0] || st.Gid != want[1] {
			t.Errorf("after the run %s is %d:%d (%v); want %d:%d", p, st.Uid, st.Gid, err, want[0], want[1])
		}
	}
	var st syscall.Stat_t
	if err := syscall.Stat(tr.Root+"/opt/img/bin/suid", &st); err != nil || st.Mode&syscall.S_ISUID == 0 {
		t.Errorf("after the run the setuid file lost its bit: %o %v", st.Mode, err)
	}
}

func ownerOutsideChild(t *testing.T, root, which string, haveACL bool) {
	if which == "main" {
		// A read-only bind of /opt/ro over itself, keeping the flags this
		// namespace may not drop.
		ro := root + "/opt/ro"
		var sfs unix.Statfs_t
		if err := unix.Statfs(ro, &sfs); err != nil {
			t.Fatal(err)
		}
		flags := uintptr(unix.MS_REMOUNT | unix.MS_BIND | unix.MS_RDONLY)
		for st, ms := range map[int64]uintptr{unix.ST_NOSUID: unix.MS_NOSUID, unix.ST_NODEV: unix.MS_NODEV, unix.ST_NOEXEC: unix.MS_NOEXEC, unix.ST_NOATIME: unix.MS_NOATIME, unix.ST_NODIRATIME: unix.MS_NODIRATIME, unix.ST_RELATIME: unix.MS_RELATIME} {
			if int64(sfs.Flags)&st != 0 {
				flags |= ms
			}
		}
		if err := unix.Mount(ro, ro, "", unix.MS_BIND, ""); err != nil {
			t.Fatalf("bind: %v", err)
		}
		if err := unix.Mount("", ro, "", flags, ""); err != nil {
			t.Fatalf("read-only: %v", err)
		}
	}
	r, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	judge := func(r *trust.Resolver, p string, pol trust.Policy) error {
		h, err := r.OpenExec(p, pol)
		if err == nil {
			h.Close()
		}
		return err
	}
	var st unix.Stat_t
	if err := unix.Stat(root+"/opt/img/bin/tool", &st); err != nil || st.Uid != 65534 || st.Gid != 0 {
		t.Fatalf("the tool reads as %d:%d here (%v); want 65534:0", st.Uid, st.Gid, err)
	}
	if which == "kept" {
		err := judge(r, "/opt/img/bin/tool", trust.RootTool())
		if err == nil || !strings.Contains(err.Error(), "own groups") {
			t.Errorf("CONTROL: holding a group that reads as the overflow id, want refused for it: %v", err)
		}
		return
	}
	if err := judge(r, "/opt/mine/tool", trust.Root()); err != nil {
		t.Fatalf("CONTROL: root's own tool is refused here: %v", err)
	}
	for _, p := range []string{"/opt/img/bin/tool", "/opt/img/bin/link"} {
		if err := judge(r, p, trust.RootTool()); err != nil {
			t.Errorf("decision 40: %s, owned outside the map, refused: %v", p, err)
		}
		for name, pol := range map[string]trust.Policy{"Root": trust.Root(), "RootCaller": trust.RootCaller(), "RootToolReadOnly": trust.RootToolReadOnly()} {
			if err := judge(r, p, pol); err == nil {
				t.Errorf("CONTROL: %s accepted %s", name, p)
			}
		}
	}
	if err := judge(r, "/opt/img/bin/tool", trust.RootToolReadOnly()); err == nil || !strings.Contains(err.Error(), "read-only and does not ask") {
		t.Errorf("CONTROL: a read-only command does not say why: %v", err)
	}
	for p, why := range map[string]string{
		"/opt/nobody/tool":        "the kernel let root set that owner",
		"/opt/img/bin/nobodylink": "the kernel let root set that owner",
		"/opt/both/tool":          "group reads as the overflow id too",
		"/opt/img/bin/suid":       "setuid",
		"/opt/ro/bin/tool":        "read-only mount",
	} {
		if err := judge(r, p, trust.RootTool()); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("CONTROL %s: want refused, %q: %v", p, why, err)
		}
	}
	if haveACL {
		if err := judge(r, "/opt/acl/bin/tool", trust.RootTool()); err == nil || !strings.Contains(err.Error(), "ACL") {
			t.Errorf("CONTROL: a tool with an ACL: %v", err)
		}
	}
	// One question per inode for a resolver: the control moves the ctime
	// (a change of nothing still updates it), so a second question would.
	ctime := func() int64 {
		var st unix.Stat_t
		if err := unix.Stat(root+"/opt/img/bin/tool", &st); err != nil {
			t.Fatal(err)
		}
		return st.Ctim.Nano()
	}
	before := ctime()
	time.Sleep(20 * time.Millisecond)
	if err := judge(r, "/opt/img/bin/tool", trust.RootTool()); err != nil {
		t.Fatal(err)
	}
	if ctime() != before {
		t.Errorf("the same resolver asked the kernel again")
	}
	r2, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	if err := judge(r2, "/opt/img/bin/tool", trust.RootToolReadOnly()); err == nil || ctime() != before {
		t.Errorf("CONTROL: a read-only command accepted the tool or moved its ctime")
	}
	if err := judge(r2, "/opt/img/bin/tool", trust.RootTool()); err != nil || ctime() == before {
		t.Errorf("CONTROL: a new resolver did not ask the kernel (%v)", err)
	}
}

// userACL is a POSIX access ACL with one named-user entry.
func userACL(uid int) []byte {
	b := make([]byte, 4, 4+6*8)
	binary.LittleEndian.PutUint32(b, 2)
	for _, e := range []struct {
		tag  uint16
		perm uint16
		id   uint32
	}{{1, 7, 0xffffffff}, {2, 5, uint32(uid)}, {4, 5, 0xffffffff}, {0x10, 5, 0xffffffff}, {0x20, 5, 0xffffffff}} {
		var x [8]byte
		binary.LittleEndian.PutUint16(x[0:], e.tag)
		binary.LittleEndian.PutUint16(x[2:], e.perm)
		binary.LittleEndian.PutUint32(x[4:], e.id)
		b = append(b, x[:]...)
	}
	return b
}
