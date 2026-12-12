//go:build linux

package trust_test

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Host ids of decision 44's test tree, as this namespace (the test's root)
// numbers them. The child namespaces map their 0.. to this namespace's 1..:
// hostOut (this namespace's root) is always outside the map, and so is
// hostNobody when the map leaves 65534 out (testfs.NSNoOverflow); with the
// default map hostNobody is the child's own uid 65534.
const (
	hostOut    = 0
	hostIn     = testfs.NSRoot // the child's root
	hostUser   = 1001          // the child's 1000, an ordinary user there
	hostNobody = 65535         // the child's 65534 under the default map
)

// Decision 44, against the kernel (reviews AVM2-1, AVM2-2): root counts a
// tool's file as root's when its owner reads as the overflow id AND the
// namespace's uid map leaves that id out; a group-writable part passes when
// its group does the same on the gid map. It asks the kernel nothing, so it
// needs no capability and changes nothing.
//
// The parent builds the tree, then re-runs this test as root of new user
// namespaces:
//   - "hatch": a map that leaves 65534 out (0..65533), the shape decision
//     44 can confirm: owner outside accepted, each CONTROL refused;
//   - "hatch-nocaps": the same without CAP_CHOWN and CAP_FOWNER: the same
//     answers (no capability is asked);
//   - "podman": the default map, which gives 65534 a number: every 65534
//     owner is refused, the namespace's own nobody included;
//   - "podman-nocaps": the same without CAP_CHOWN and CAP_FOWNER (review
//     AVM2-1's case: round 2 ran the namespace's own nobody's tool here);
//   - "kept": the hatch map, the child holding a group from outside it.
//
// Each child prints one line per judgement; the parent checks them, and
// checks from outside that nothing in the tree changed.
func TestRootToolDecision44(t *testing.T) {
	testfs.RequireRoot(t)
	if root := os.Getenv("SCH_USERNS_TREE"); root != "" {
		decision44Child(t, root, os.Getenv("SCH_USERNS_CASE"))
		return
	}
	tr := testfs.New(t)
	if err := os.Lchown(tr.Root, hostIn, hostIn); err != nil {
		t.Fatal(err)
	}
	tr.Dir("/opt", hostIn, hostIn, 0o755)
	// owner outside, group inside: the shape that passes in "hatch".
	for _, d := range []string{"/opt/img", "/opt/ro", "/opt/acl"} {
		tr.Dir(d, hostOut, hostIn, 0o755)
		tr.Dir(d+"/bin", hostOut, hostIn, 0o755)
		tr.File(d+"/bin/tool", "\x7fELF", hostOut, hostIn, 0o755)
	}
	tr.Link("/opt/img/bin/link", "tool", hostOut, hostOut)
	tr.Link("/opt/img/bin/userlink", "tool", hostUser, hostIn)
	tr.Link("/opt/img/bin/badlink", "../../user/tool", hostOut, hostOut)
	tr.File("/opt/img/bin/suid", "\x7fELF", hostOut, hostIn, 0o755)
	if err := syscall.Chmod(tr.Root+"/opt/img/bin/suid", syscall.S_ISUID|0o755); err != nil {
		t.Fatal(err)
	}
	// owner and group both outside (Hatch's npm link reads 65534:65534).
	tr.Dir("/opt/both", hostOut, hostOut, 0o755)
	tr.File("/opt/both/tool", "\x7fELF", hostOut, hostOut, 0o755)
	// group-writable: the group outside, and inside.
	tr.Dir("/opt/gw", hostOut, hostOut, 0o775)
	tr.File("/opt/gw/tool", "\x7fELF", hostOut, hostOut, 0o755)
	tr.Dir("/opt/gwin", hostOut, hostUser, 0o775)
	tr.File("/opt/gwin/tool", "\x7fELF", hostOut, hostIn, 0o755)
	tr.Dir("/opt/gwfile", hostOut, hostIn, 0o755)
	tr.File("/opt/gwfile/tool", "\x7fELF", hostOut, hostOut, 0o775)
	tr.File("/opt/gwfile/toolin", "\x7fELF", hostOut, hostUser, 0o775)
	// a link judged through its parent: one its group may write.
	tr.Dir("/opt/wlink", hostIn, hostUser, 0o775)
	tr.Link("/opt/wlink/link", "../img/bin/tool", hostIn, hostIn)
	tr.Dir("/opt/other", hostOut, hostIn, 0o757)
	tr.File("/opt/other/tool", "\x7fELF", hostOut, hostIn, 0o755)
	// the namespace's own nobody under the default map; outside under hatch's.
	tr.Dir("/opt/nobody", hostNobody, hostIn, 0o755)
	tr.File("/opt/nobody/tool", "\x7fELF", hostNobody, hostIn, 0o755)
	// an ordinary user's tool, and on a read-only bind.
	for _, d := range []string{"/opt/user", "/opt/rouser"} {
		tr.Dir(d, hostUser, hostIn, 0o755)
		tr.File(d+"/tool", "\x7fELF", hostUser, hostIn, 0o755)
	}
	tr.Dir("/opt/mine", hostIn, hostIn, 0o755)
	tr.File("/opt/mine/tool", "\x7fELF", hostIn, hostIn, 0o755)
	tr.Dir("/opt/idmsrc", hostIn, hostIn, 0o755)
	tr.Dir("/opt/idm", hostIn, hostIn, 0o755)
	acl := "1"
	if err := unix.Setxattr(tr.Root+"/opt/acl/bin/tool", "system.posix_acl_access", userACL(hostUser), 0); err != nil {
		if os.Getenv("SCH_REQUIRE_ROOT_TESTS") != "" {
			t.Fatalf("an ACL cannot be set on the test tree: %v", err)
		}
		t.Logf("no ACL control: %v", err)
		acl = ""
	}
	type state struct{ uid, gid, mode uint32 }
	snap := func() map[string]state {
		m := map[string]state{}
		filepath.Walk(tr.Root+"/opt", func(p string, fi os.FileInfo, err error) error {
			if err == nil {
				st := fi.Sys().(*syscall.Stat_t)
				m[p] = state{st.Uid, st.Gid, st.Mode}
			}
			return nil
		})
		return m
	}
	before := snap()
	ctime := func(p string) int64 {
		var st unix.Stat_t
		if err := unix.Lstat(tr.Root+p, &st); err != nil {
			t.Fatal(err)
		}
		return st.Ctim.Nano()
	}
	ct := ctime("/opt/img/bin/tool")
	run := func(c string, cred testfs.NSCred) map[string]string {
		t.Helper()
		cred.MountNS = true
		out, err := testfs.RunInUserNamespaceAs(t, "TestRootToolDecision44", cred, "SCH_USERNS_TREE="+tr.Root, "SCH_USERNS_CASE="+c, "SCH_USERNS_ACL="+acl)
		t.Logf("%s:\n%s", c, out)
		if err != nil || !strings.Contains(out, "--- PASS: TestRootToolDecision44") {
			t.Fatalf("%s, as root of a user namespace: %v", c, err)
		}
		got := map[string]string{}
		for _, l := range strings.Split(out, "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), " => "); ok && strings.HasPrefix(k, "J ") {
				got[strings.TrimPrefix(k, "J ")] = v
			}
		}
		return got
	}
	type want struct {
		path, verdict, why string
	}
	check := func(c string, got map[string]string, ws []want) {
		t.Helper()
		for _, w := range ws {
			v, ok := got[w.path]
			switch {
			case !ok:
				t.Errorf("%s: %s was not judged", c, w.path)
			case w.verdict == "ok" && v != "ok":
				t.Errorf("%s: %s refused, want accepted: %s", c, w.path, v)
			case w.verdict == "no" && (v == "ok" || !strings.Contains(v, w.why)):
				t.Errorf("%s: %s: %s; want refused, saying %q", c, w.path, v, w.why)
			}
		}
	}
	const notMapped = "gives 65534 a number of its own"
	hatch := []want{
		{"RootTool /opt/img/bin/tool", "ok", ""},
		{"RootTool /opt/img/bin/link", "ok", ""},
		{"RootTool /opt/both/tool", "ok", ""},
		{"RootTool /opt/gw/tool", "ok", ""},
		{"RootTool /opt/gwfile/tool", "ok", ""},
		{"RootTool /opt/nobody/tool", "ok", ""}, // 65535 here is outside this map too
		{"RootTool /opt/ro/bin/tool", "ok", ""},
		{"RootTool /opt/mine/tool", "ok", ""},
		{"Root /opt/mine/tool", "ok", ""},
		{"Root /opt/img/bin/tool", "no", "not owned by root"},
		{"RootCaller /opt/img/bin/tool", "no", "not owned by root"},
		{"RootTool /opt/user/tool", "no", "not owned by root"},
		{"RootTool /opt/rouser/tool", "no", "not owned by root"},
		{"RootTool /opt/gwin/tool", "no", "writable by group"},
		{"RootTool /opt/gwfile/toolin", "no", "writable by group"},
		{"RootTool /opt/wlink/link", "no", "/opt/wlink: writable by group"},
		{"RootTool /opt/img/bin/userlink", "no", "a link not owned by root"},
		{"RootTool /opt/img/bin/badlink", "no", "/opt/user: not owned by root"},
		{"RootTool /opt/other/tool", "no", "writable by others"},
		{"RootTool /opt/img/bin/suid", "no", "setuid"},
		{"RootTool /opt/idm/tool", "no", "idmapped mount"},
		{"RootTool idmsrc /opt/idmsrc/tool", "no", "not owned by root"},
		{"RootTool tmpfs-uid_map /opt/img/bin/tool", "no", "cannot read this process's uid map"},
		{"RootTool odd-uid_map /opt/img/bin/tool", "no", "cannot read this process's uid map"},
		{"RootTool overflowN /opt/sixty/tool", "no", "a number of its own"},
		{"RootTool overflowN /opt/img/bin/tool", "no", "not owned by root"},
	}
	if acl != "" {
		hatch = append(hatch, want{"RootTool /opt/acl/bin/tool", "no", "POSIX ACL"})
	}
	got := run("hatch", testfs.NSCred{Count: testfs.NSNoOverflow})
	check("hatch", got, hatch)
	if v := got["idmapped write"]; v != "written by uid 1000" {
		t.Logf("NOTE: the idmapped-mount demonstration did not write: %q", v)
	}
	got = run("hatch-nocaps", testfs.NSCred{Count: testfs.NSNoOverflow, DropCaps: "-chown,-fowner"})
	check("hatch-nocaps", got, []want{
		{"RootTool /opt/img/bin/tool", "ok", ""},
		{"RootTool /opt/img/bin/link", "ok", ""},
		{"RootTool /opt/gw/tool", "ok", ""},
		{"RootTool /opt/user/tool", "no", "not owned by root"},
		{"RootTool /opt/gwin/tool", "no", "writable by group"},
	})
	if got["CapEff has CHOWN or FOWNER"] != "no" {
		t.Errorf("hatch-nocaps: the child still holds CAP_CHOWN or CAP_FOWNER: %q", got["CapEff has CHOWN or FOWNER"])
	}
	podman := []want{
		{"RootTool /opt/nobody/tool", "no", notMapped},
		{"RootTool /opt/img/bin/tool", "no", notMapped},
		{"RootTool /opt/img/bin/link", "no", notMapped},
		{"RootTool /opt/gw/tool", "no", notMapped},
		{"RootTool /opt/mine/tool", "ok", ""},
	}
	check("podman", run("podman", testfs.NSCred{}), podman)
	got = run("podman-nocaps", testfs.NSCred{DropCaps: "-chown,-fowner"})
	check("podman-nocaps", got, podman)
	if got["CapEff has CHOWN or FOWNER"] != "no" {
		t.Errorf("podman-nocaps: the child still holds CAP_CHOWN or CAP_FOWNER: %q", got["CapEff has CHOWN or FOWNER"])
	}
	check("kept", run("kept", testfs.NSCred{Count: testfs.NSNoOverflow, Kept: []int{hostNobody}}), []want{
		{"RootTool /opt/gw/tool", "no", "own gids reads as that id"},
		{"RootTool /opt/img/bin/tool", "ok", ""}, // the owner test does not ask the groups
	})

	// From outside: the test changed no owner, group or mode, and moved no
	// ctime (it asks the kernel nothing).
	after := snap()
	for p, b := range before {
		if a, ok := after[p]; !ok || a != b {
			t.Errorf("after the runs %s is %+v (there: %v); was %+v", p, a, ok, b)
		}
	}
	if ctime("/opt/img/bin/tool") != ct {
		t.Errorf("the tool's ctime moved: something wrote to it")
	}
}

func decision44Child(t *testing.T, root, which string) {
	say := func(k, v string) { fmt.Printf("J %s => %s\n", k, v) }
	capeff := ""
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "CapEff:") {
				capeff = strings.TrimSpace(strings.TrimPrefix(l, "CapEff:"))
			}
		}
	}
	var ce uint64
	fmt.Sscanf(capeff, "%x", &ce)
	has := "no"
	if ce&(1<<unix.CAP_CHOWN|1<<unix.CAP_FOWNER) != 0 {
		has = "yes"
	}
	say("CapEff has CHOWN or FOWNER", has)
	m, _ := os.ReadFile("/proc/self/uid_map")
	fmt.Printf("%s: uid_map %q CapEff %s\n", which, m, capeff)
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatalf("private: %v", err)
	}
	for _, d := range []string{"/opt/ro", "/opt/rouser"} {
		if err := bindRO(root + d); err != nil {
			t.Fatalf("read-only bind of %s: %v", d, err)
		}
	}
	r, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	judge := func(label, p string, pol trust.Policy) {
		h, err := r.OpenExec(p, pol)
		if err == nil {
			h.Close()
			say(label+" "+p, "ok")
			return
		}
		say(label+" "+p, strings.ReplaceAll(err.Error(), "\n", " "))
	}
	pols := map[string]trust.Policy{"RootTool": trust.RootTool(), "Root": trust.Root(), "RootCaller": trust.RootCaller()}
	for _, p := range []string{"/opt/img/bin/tool", "/opt/img/bin/link", "/opt/img/bin/userlink", "/opt/img/bin/badlink", "/opt/img/bin/suid",
		"/opt/both/tool", "/opt/gw/tool", "/opt/gwin/tool", "/opt/gwfile/tool", "/opt/gwfile/toolin", "/opt/wlink/link", "/opt/other/tool",
		"/opt/nobody/tool", "/opt/user/tool", "/opt/rouser/tool", "/opt/ro/bin/tool", "/opt/mine/tool", "/opt/acl/bin/tool"} {
		for name, pol := range pols {
			judge(name, p, pol)
		}
	}
	if which != "hatch" {
		return
	}
	// An idmapped mount: a tmpfs this namespace owns, holding a tool its uid
	// 1000 owns, mounted again at /opt/idm through an id mapping that leaves
	// 1000 out, so the tool reads there as the overflow id. Through
	// /opt/idmsrc uid 1000 can still write it.
	src, dst := root+"/opt/idmsrc", root+"/opt/idm"
	if err := unix.Mount("tmpfs", src, "tmpfs", 0, "mode=0755"); err != nil {
		t.Fatalf("tmpfs: %v", err)
	}
	if err := os.WriteFile(src+"/tool", []byte("\x7fELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(src+"/tool", 1000, 0); err != nil {
		t.Fatal(err)
	}
	if err := idmapMount(src, dst); err != nil {
		say("RootTool /opt/idm/tool", "SETUP idmapped mount: "+err.Error())
		t.Errorf("an idmapped mount could not be made: %v", err)
	} else {
		var st unix.Stat_t
		unix.Stat(dst+"/tool", &st)
		fmt.Printf("through the idmapped mount the tool reads %d:%d\n", st.Uid, st.Gid)
		judge("RootTool", "/opt/idm/tool", trust.RootTool())
		judge("RootTool idmsrc", "/opt/idmsrc/tool", trust.RootTool())
		w := exec.Command("setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "sh", "-c", `printf x >> "$1" && echo "written by uid $(id -u)"`, "sh", src+"/tool")
		out, err := w.CombinedOutput()
		say("idmapped write", strings.TrimSpace(string(out))+errText(err))
	}
	// /proc/self/uid_map not procfs's, then procfs's but not a map.
	self := fmt.Sprintf("/proc/%d/uid_map", os.Getpid())
	fake := filepath.Join(t.TempDir(), "uid_map")
	os.WriteFile(fake, []byte("0 1 65534\n"), 0o644)
	for _, c := range []struct{ label, from string }{{"tmpfs-uid_map", fake}, {"odd-uid_map", "/proc/sys/kernel/overflowuid"}} {
		if err := unix.Mount(c.from, self, "", unix.MS_BIND, ""); err != nil {
			say("RootTool "+c.label+" /opt/img/bin/tool", "SETUP bind over the uid map: "+err.Error())
			continue
		}
		judge("RootTool "+c.label, "/opt/img/bin/tool", trust.RootTool())
		unix.Unmount(self, unix.MNT_DETACH)
	}
	// The overflow uid set inside the map: a procfs file that holds a small
	// number (vm.swappiness, say 60) bound over kernel.overflowuid; a tool
	// owned by the namespace's uid of that number then reads as "the
	// overflow id", and is the namespace's own.
	v, from := -1, ""
	for _, f := range []string{"/proc/sys/vm/swappiness", "/proc/sys/vm/overcommit_ratio", "/proc/sys/fs/lease-break-time", "/proc/sys/kernel/randomize_va_space"} {
		b, err := os.ReadFile(f)
		var n int
		if _, e := fmt.Sscanf(string(b), "%d\n", &n); err == nil && e == nil && n > 0 && n < 65534 {
			v, from = n, f
			break
		}
	}
	if v < 0 {
		say("RootTool overflowN /opt/sixty/tool", "SETUP no procfs file holds a number from 1 to 65533")
		return
	}
	os.MkdirAll(root+"/opt/sixty", 0o755)
	os.WriteFile(root+"/opt/sixty/tool", []byte("\x7fELF"), 0o755)
	os.Chown(root+"/opt/sixty/tool", v, 0)
	defer os.RemoveAll(root + "/opt/sixty")
	if err := unix.Mount(from, "/proc/sys/kernel/overflowuid", "", unix.MS_BIND, ""); err != nil {
		say("RootTool overflowN /opt/sixty/tool", "SETUP bind over overflowuid: "+err.Error())
		return
	}
	defer unix.Unmount("/proc/sys/kernel/overflowuid", unix.MNT_DETACH)
	b, _ := os.ReadFile("/proc/sys/kernel/overflowuid")
	fmt.Printf("overflowuid now reads %q (from %s)\n", b, from)
	judge("RootTool overflowN", "/opt/sixty/tool", trust.RootTool())
	judge("RootTool overflowN", "/opt/img/bin/tool", trust.RootTool())
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return " (" + err.Error() + ")"
}

// bindRO binds d read-only over itself, keeping the flags a user namespace
// may not drop.
func bindRO(d string) error {
	var sfs unix.Statfs_t
	if err := unix.Statfs(d, &sfs); err != nil {
		return err
	}
	flags := uintptr(unix.MS_REMOUNT | unix.MS_BIND | unix.MS_RDONLY)
	for st, ms := range map[int64]uintptr{unix.ST_NOSUID: unix.MS_NOSUID, unix.ST_NODEV: unix.MS_NODEV, unix.ST_NOEXEC: unix.MS_NOEXEC, unix.ST_NOATIME: unix.MS_NOATIME, unix.ST_NODIRATIME: unix.MS_NODIRATIME, unix.ST_RELATIME: unix.MS_RELATIME} {
		if int64(sfs.Flags)&st != 0 {
			flags |= ms
		}
	}
	if err := unix.Mount(d, d, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	return unix.Mount("", d, "", flags, "")
}

// idmapMount mounts src again at dst through the id mapping of a new user
// namespace that maps 0..999 to this namespace's 0..999 (so 1000 is left
// out), for users and groups.
func idmapMount(src, dst string) error {
	ns := exec.Command("sleep", "30")
	ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: 0, Size: 1000}}
	ns.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER, UidMappings: ids, GidMappings: ids}
	if err := ns.Start(); err != nil {
		return fmt.Errorf("the mapping's namespace: %v", err)
	}
	defer func() { ns.Process.Kill(); ns.Wait() }()
	nsfd, err := unix.Open(fmt.Sprintf("/proc/%d/ns/user", ns.Process.Pid), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(nsfd)
	tfd, err := unix.OpenTree(unix.AT_FDCWD, src, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		return fmt.Errorf("open_tree: %v", err)
	}
	defer unix.Close(tfd)
	if err := unix.MountSetattr(tfd, "", unix.AT_EMPTY_PATH, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_IDMAP, Userns_fd: uint64(nsfd)}); err != nil {
		return fmt.Errorf("mount_setattr: %v", err)
	}
	if err := unix.MoveMount(tfd, "", unix.AT_FDCWD, dst, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fmt.Errorf("move_mount: %v", err)
	}
	return nil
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
