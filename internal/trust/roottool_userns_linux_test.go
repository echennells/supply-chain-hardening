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

// Host ids of the test tree, as this namespace (the test's root) numbers
// them. The child namespaces map their 0.. to this namespace's 1..: hostOut
// (this namespace's root) is always outside the map, and so is hostNobody
// when the map leaves 65534 out (testfs.NSNoOverflow); with the default map
// hostNobody is the child's own uid 65534.
const (
	hostOut    = 0
	hostIn     = testfs.NSRoot // the child's root
	hostUser   = 1001          // the child's 1000, an ordinary user there
	hostNobody = 65535         // the child's 65534 under the default map
)

// Decision 56, against the kernel: root runs a tool only when the tool, its
// interpreter and every directory and link on the way belong to root and
// are not writable by group or others. There is no exception for an owner
// or a group outside the namespace's id map (decision 44's, removed): in a
// namespace whose map leaves 65534 out, where decision 44 took such an
// owner as root's, every such tool is refused, and so is a directory a
// group outside the map may write. The idmapped-mount refusal stays: a
// file uid 1000 owns, shown as root's through an idmapped mount, is
// refused there (Root() alone would take it: the CONTROL).
//
// The parent builds the tree, then re-runs this test as root of new user
// namespaces:
//   - "nooverflow": a map that leaves 65534 out (0..65533), where decision
//     44 accepted owners and groups outside it;
//   - "nooverflow-nocaps": the same without CAP_CHOWN and CAP_FOWNER;
//   - "podman": the default map, which gives 65534 a number.
//
// Each child prints one line per judgement; the parent checks them, and
// checks from outside that nothing in the tree changed.
func TestRootToolIsRootsAlone(t *testing.T) {
	testfs.RequireRoot(t)
	if root := os.Getenv("SCH_USERNS_TREE"); root != "" {
		rootToolChild(t, root, os.Getenv("SCH_USERNS_CASE"))
		return
	}
	tr := testfs.New(t)
	if err := os.Lchown(tr.Root, hostIn, hostIn); err != nil {
		t.Fatal(err)
	}
	tr.Dir("/opt", hostIn, hostIn, 0o755)
	// owned outside the map: what decision 44 took as root's.
	for _, d := range []string{"/opt/img", "/opt/ro"} {
		tr.Dir(d, hostOut, hostIn, 0o755)
		tr.Dir(d+"/bin", hostOut, hostIn, 0o755)
		tr.File(d+"/bin/tool", "\x7fELF", hostOut, hostIn, 0o755)
	}
	tr.Link("/opt/img/bin/link", "tool", hostOut, hostOut)
	tr.Dir("/opt/both", hostOut, hostOut, 0o755)
	tr.File("/opt/both/tool", "\x7fELF", hostOut, hostOut, 0o755)
	tr.Dir("/opt/nobody", hostNobody, hostIn, 0o755)
	tr.File("/opt/nobody/tool", "\x7fELF", hostNobody, hostIn, 0o755)
	// root's own, writable by a group outside the map (decision 44's group
	// half), and by an ordinary group inside it.
	tr.Dir("/opt/gw", hostIn, hostOut, 0o775)
	tr.File("/opt/gw/tool", "\x7fELF", hostIn, hostIn, 0o755)
	tr.Dir("/opt/gwfile", hostIn, hostIn, 0o755)
	tr.File("/opt/gwfile/tool", "\x7fELF", hostIn, hostOut, 0o775)
	tr.Dir("/opt/gwin", hostIn, hostUser, 0o775)
	tr.File("/opt/gwin/tool", "\x7fELF", hostIn, hostIn, 0o755)
	tr.Dir("/opt/wlink", hostIn, hostUser, 0o775)
	tr.Link("/opt/wlink/link", "../mine/tool", hostIn, hostIn)
	tr.Dir("/opt/other", hostIn, hostIn, 0o757)
	tr.File("/opt/other/tool", "\x7fELF", hostIn, hostIn, 0o755)
	// an ordinary user's tool, and on a read-only bind.
	for _, d := range []string{"/opt/user", "/opt/rouser"} {
		tr.Dir(d, hostUser, hostIn, 0o755)
		tr.File(d+"/tool", "\x7fELF", hostUser, hostIn, 0o755)
	}
	// root's own: the CONTROL; links in it owned outside the map and by a user.
	tr.Dir("/opt/mine", hostIn, hostIn, 0o755)
	tr.File("/opt/mine/tool", "\x7fELF", hostIn, hostIn, 0o755)
	tr.Link("/opt/mine/outlink", "tool", hostOut, hostOut)
	tr.Link("/opt/mine/userlink", "tool", hostUser, hostIn)
	tr.Dir("/opt/acl", hostIn, hostIn, 0o755)
	tr.File("/opt/acl/tool", "\x7fELF", hostIn, hostIn, 0o755)
	tr.Dir("/opt/idmsrc", hostIn, hostIn, 0o755)
	tr.Dir("/opt/idm", hostIn, hostIn, 0o755)
	acl := "1"
	if err := unix.Setxattr(tr.Root+"/opt/acl/tool", "system.posix_acl_access", userACL(hostUser), 0); err != nil {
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
		out, err := testfs.RunInUserNamespaceAs(t, "TestRootToolIsRootsAlone", cred, "SCH_USERNS_TREE="+tr.Root, "SCH_USERNS_CASE="+c, "SCH_USERNS_ACL="+acl)
		t.Logf("%s:\n%s", c, out)
		if err != nil || !strings.Contains(out, "--- PASS: TestRootToolIsRootsAlone") {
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
	all := []want{
		{"RootTool /opt/mine/tool", "ok", ""},
		{"Root /opt/mine/tool", "ok", ""},
		{"RootTool /opt/img/bin/tool", "no", "/opt/img: not owned by root"},
		{"RootTool /opt/img/bin/link", "no", "/opt/img: not owned by root"},
		{"RootTool /opt/both/tool", "no", "/opt/both: not owned by root"},
		{"RootTool /opt/nobody/tool", "no", "/opt/nobody: not owned by root"},
		{"RootTool /opt/ro/bin/tool", "no", "/opt/ro: not owned by root"},
		{"RootTool /opt/gw/tool", "no", "/opt/gw: writable by group"},
		{"RootTool /opt/gwfile/tool", "no", "/opt/gwfile/tool: writable by group"},
		{"RootTool /opt/gwin/tool", "no", "/opt/gwin: writable by group"},
		{"RootTool /opt/wlink/link", "no", "/opt/wlink: writable by group"},
		{"RootTool /opt/other/tool", "no", "/opt/other: writable by others"},
		{"RootTool /opt/user/tool", "no", "/opt/user: not owned by root"},
		{"RootTool /opt/rouser/tool", "no", "/opt/rouser: not owned by root"},
		{"RootTool /opt/mine/outlink", "no", "/opt/mine/outlink: a link not owned by root"},
		{"RootTool /opt/mine/userlink", "no", "/opt/mine/userlink: a link not owned by root"},
		{"Root /opt/img/bin/tool", "no", "not owned by root"},
		{"RootCaller /opt/img/bin/tool", "no", "not owned by root"},
	}
	if acl != "" {
		all = append(all, want{"RootTool /opt/acl/tool", "no", "/opt/acl/tool: writable by group"})
	}
	got := run("nooverflow", testfs.NSCred{Count: testfs.NSNoOverflow})
	check("nooverflow", got, append(all,
		want{"RootTool /opt/idm/tool", "no", "/opt/idm: on an idmapped mount"},
		want{"Root /opt/idm/tool", "ok", ""}, // CONTROL: through the idmapped mount it reads as root's
		want{"RootTool idmsrc /opt/idmsrc/tool", "no", "/opt/idmsrc: not owned by root"},
	))
	if v := got["idmapped write"]; v != "written by uid 1000" {
		t.Errorf("CONTROL: uid 1000 could not write the tool the idmapped mount shows as root's: %q", v)
	}
	got = run("nooverflow-nocaps", testfs.NSCred{Count: testfs.NSNoOverflow, DropCaps: "-chown,-fowner"})
	check("nooverflow-nocaps", got, all)
	if got["CapEff has CHOWN or FOWNER"] != "no" {
		t.Errorf("nooverflow-nocaps: the child still holds CAP_CHOWN or CAP_FOWNER: %q", got["CapEff has CHOWN or FOWNER"])
	}
	check("podman", run("podman", testfs.NSCred{}), all)

	// From outside: the test changed no owner, group or mode, and moved no
	// ctime.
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

func rootToolChild(t *testing.T, root, which string) {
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
	for _, p := range []string{"/opt/img/bin/tool", "/opt/img/bin/link", "/opt/both/tool", "/opt/nobody/tool", "/opt/ro/bin/tool",
		"/opt/gw/tool", "/opt/gwfile/tool", "/opt/gwin/tool", "/opt/wlink/link", "/opt/other/tool", "/opt/user/tool", "/opt/rouser/tool",
		"/opt/mine/tool", "/opt/mine/outlink", "/opt/mine/userlink", "/opt/acl/tool"} {
		for name, pol := range pols {
			judge(name, p, pol)
		}
	}
	if which != "nooverflow" {
		return
	}
	// An idmapped mount: a tmpfs this namespace owns, whose root directory
	// and tool its uid 1000 owns, mounted again at /opt/idm through an id
	// mapping that shows 1000 as 0, so there both read as root's. Through
	// /opt/idmsrc uid 1000 can still write the tool.
	src, dst := root+"/opt/idmsrc", root+"/opt/idm"
	if err := unix.Mount("tmpfs", src, "tmpfs", 0, "mode=0755"); err != nil {
		t.Fatalf("tmpfs: %v", err)
	}
	if err := os.WriteFile(src+"/tool", []byte("\x7fELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{src, src + "/tool"} {
		if err := os.Chown(p, 1000, 1000); err != nil {
			t.Fatal(err)
		}
	}
	if err := idmapMount(src, dst, 1000, 0); err != nil {
		say("RootTool /opt/idm/tool", "SETUP idmapped mount: "+err.Error())
		t.Errorf("an idmapped mount could not be made: %v", err)
		return
	}
	var st unix.Stat_t
	unix.Stat(dst+"/tool", &st)
	fmt.Printf("through the idmapped mount the tool reads %d:%d\n", st.Uid, st.Gid)
	judge("RootTool", "/opt/idm/tool", trust.RootTool())
	judge("Root", "/opt/idm/tool", trust.Root())
	judge("RootTool idmsrc", "/opt/idmsrc/tool", trust.RootTool())
	w := exec.Command("setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "sh", "-c", `printf x >> "$1" && echo "written by uid $(id -u)"`, "sh", src+"/tool")
	out, err := w.CombinedOutput()
	say("idmapped write", strings.TrimSpace(string(out))+errText(err))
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
// namespace that maps its id from to this namespace's id to (one id, for
// users and groups): there a file of from's reads as to's.
func idmapMount(src, dst string, from, to int) error {
	ns := exec.Command("sleep", "30")
	ids := []syscall.SysProcIDMap{{ContainerID: from, HostID: to, Size: 1}}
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

// userACL is a POSIX access ACL with one named-user entry that may write,
// and a mask that lets it: the group bits fstat shows are the mask's, rwx.
func userACL(uid int) []byte {
	b := make([]byte, 4, 4+6*8)
	binary.LittleEndian.PutUint32(b, 2)
	for _, e := range []struct {
		tag  uint16
		perm uint16
		id   uint32
	}{{1, 7, 0xffffffff}, {2, 7, uint32(uid)}, {4, 5, 0xffffffff}, {0x10, 7, 0xffffffff}, {0x20, 5, 0xffffffff}} {
		var x [8]byte
		binary.LittleEndian.PutUint16(x[0:], e.tag)
		binary.LittleEndian.PutUint16(x[2:], e.perm)
		binary.LittleEndian.PutUint32(x[4:], e.id)
		b = append(b, x[:]...)
	}
	return b
}
