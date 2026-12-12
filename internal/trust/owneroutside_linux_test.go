//go:build linux

package trust

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Decision 40: an owner that reads as the overflow id counts as root's only
// for a tool, and only when every part of the kernel test holds. With all of
// them the tool is accepted (the CONTROL); each case takes one part away,
// and every case must refuse, saying why.
func TestOwnerOutsideIDMapNeedsEveryPart(t *testing.T) {
	saveIDMapHooks(t)
	saveOwnerHooks(t)
	var asked, controls int
	inPlace := func() {
		idmapEUID = func() int { return 0 }
		uidMapIsIdentity = func() (bool, error) { return false, nil }
		overflowUID = func() (uint32, error) { return 65534, nil }
		overflowGID = func() (uint32, error) { return 65534, nil }
		ownIDs = func() ([]int, []int, error) { return []int{0, 0, 0}, []int{0, 0, 0}, nil }
		dirHasACL = func(int) (bool, error) { return false, nil }
		fileHasACL = func(int) (bool, error) { return false, nil }
		dirRemoteFS = func(int) (bool, error) { return false, nil }
		immutableOrAppend = func(int) (bool, error) { return false, nil }
		setOwnerTo = func(int, uint32) error { asked++; return unix.EPERM }
		setNothing = func(int) error { controls++; return nil }
	}
	tool := Info{Mode: unix.S_IFREG | 0o755, UID: 65534, GID: 0}
	inPlace()
	if ok, why := (*Resolver)(nil).checkOwnerOutside(-1, "/opt/img/bin/npm", tool, RootTool(), false); !ok || why != "" || asked != 1 || controls != 1 {
		t.Fatalf("CONTROL: with every part in place the tool must be accepted after one question and one control: %v %q %d %d", ok, why, asked, controls)
	}
	if err := RootTool().Judge("/opt/img/bin/npm", tool); err == nil {
		t.Fatal("CONTROL: Judge alone accepts an owner that is not root")
	}
	boom := errors.New("cannot be read")
	cases := []struct {
		name string
		pol  Policy
		info Info
		link bool
		take func()
		why  string
	}{
		{"root's plain policy", Root(), tool, false, func() {}, ""},
		{"root as the caller, for its HOME's files", RootCaller(), tool, false, func() {}, ""},
		{"a user policy", User(1000), tool, false, func() {}, ""},
		{"a read-only command (decision 21)", RootToolReadOnly(), tool, false, func() {}, "read-only"},
		{"this process is not root", RootTool(), tool, false, func() { idmapEUID = func() int { return 1000 } }, ""},
		{"an owner with a number of its own", RootTool(), Info{Mode: unix.S_IFREG | 0o755, UID: 1000, GID: 0}, false, func() {}, ""},
		{"writable by group as well", RootTool(), Info{Mode: unix.S_IFREG | 0o775, UID: 65534, GID: 0}, false, func() {}, ""},
		{"writable by others as well", RootTool(), Info{Mode: unix.S_IFREG | 0o757, UID: 65534, GID: 0}, false, func() {}, ""},
		{"the initial namespace", RootTool(), tool, false, func() { uidMapIsIdentity = func() (bool, error) { return true, nil } }, ""},
		{"the uid map cannot be read", RootTool(), tool, false, func() { uidMapIsIdentity = func() (bool, error) { return false, boom } }, ""},
		{"the overflow uid cannot be read", RootTool(), tool, false, func() { overflowUID = func() (uint32, error) { return 0, boom } }, ""},
		{"the overflow gid cannot be read", RootTool(), tool, false, func() { overflowGID = func() (uint32, error) { return 0, boom } }, "overflow gid"},
		{"its group reads as the overflow id too", RootTool(), Info{Mode: unix.S_IFREG | 0o755, UID: 65534, GID: 65534}, false, func() {}, "group reads as the overflow id"},
		{"this process's own uid is the overflow id", RootTool(), tool, false, func() { ownIDs = func() ([]int, []int, error) { return []int{0, 65534, 0}, []int{0}, nil } }, "own uid"},
		{"one of this process's groups is the overflow id", RootTool(), tool, false, func() { ownIDs = func() ([]int, []int, error) { return []int{0}, []int{0, 65534}, nil } }, "own groups"},
		{"this process's ids cannot be read", RootTool(), tool, false, func() { ownIDs = func() ([]int, []int, error) { return nil, nil, boom } }, "own ids"},
		{"setuid", RootTool(), Info{Mode: unix.S_IFREG | unix.S_ISUID | 0o755, UID: 65534, GID: 0}, false, func() {}, "setuid"},
		{"setgid", RootTool(), Info{Mode: unix.S_IFREG | unix.S_ISGID | 0o755, UID: 65534, GID: 0}, false, func() {}, "setuid or setgid"},
		{"the file has an ACL", RootTool(), tool, false, func() { fileHasACL = func(int) (bool, error) { return true, nil } }, "ACL"},
		{"the file's ACL cannot be read", RootTool(), tool, false, func() { fileHasACL = func(int) (bool, error) { return false, boom } }, "ACL"},
		{"the directory has an ACL", RootTool(), Info{Mode: unix.S_IFDIR | 0o755, UID: 65534, GID: 0}, false, func() { dirHasACL = func(int) (bool, error) { return true, nil } }, "ACL"},
		{"a network or userspace filesystem", RootTool(), tool, false, func() { dirRemoteFS = func(int) (bool, error) { return true, nil } }, "network or userspace"},
		{"the filesystem cannot be read", RootTool(), tool, false, func() { dirRemoteFS = func(int) (bool, error) { return false, boom } }, "network or userspace"},
		{"immutable or append-only", RootTool(), tool, false, func() { immutableOrAppend = func(int) (bool, error) { return true, nil } }, "immutable"},
		{"a read-only mount", RootTool(), tool, false, func() { setOwnerTo = func(int, uint32) error { return unix.EROFS } }, "read-only mount"},
		{"the kernel sets that owner", RootTool(), tool, false, func() { setOwnerTo = func(int, uint32) error { return nil } }, "let root set that owner"},
		{"the kernel answers something else", RootTool(), tool, false, func() { setOwnerTo = func(int, uint32) error { return unix.EINVAL } }, "not EPERM"},
		{"the kernel refuses the control too", RootTool(), tool, false, func() { setNothing = func(int) error { return unix.EPERM } }, "CONTROL"},
		{"a link the kernel lets root give that owner", RootTool(), Info{Mode: unix.S_IFLNK | 0o777, UID: 65534, GID: 0}, true, func() { setOwnerTo = func(int, uint32) error { return nil } }, "let root set that owner"},
	}
	for _, c := range cases {
		inPlace()
		c.take()
		ok, why := (*Resolver)(nil).checkOwnerOutside(-1, "/x", c.info, c.pol, c.link)
		if ok {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if !strings.Contains(why, c.why) {
			t.Errorf("%s: why = %q; want it to say %q", c.name, why, c.why)
		}
	}
	// A link takes neither the ACL nor the setuid part, and its own
	// permission bits (0777) do not count.
	inPlace()
	fileHasACL = func(int) (bool, error) { return true, nil }
	if ok, why := (*Resolver)(nil).checkOwnerOutside(-1, "/x", Info{Mode: unix.S_IFLNK | 0o777, UID: 65534, GID: 0}, RootTool(), true); !ok {
		t.Errorf("CONTROL: a link whose owner the kernel confirms is outside was refused: %s", why)
	}
}

// The test is asked once per inode while nothing about it changes, and the
// answer goes with the policy's read-only bit; any change asks again.
func TestOwnerOutsideIDMapIsMemoized(t *testing.T) {
	saveIDMapHooks(t)
	saveOwnerHooks(t)
	asked := 0
	idmapEUID = func() int { return 0 }
	uidMapIsIdentity = func() (bool, error) { return false, nil }
	overflowUID = func() (uint32, error) { return 65534, nil }
	overflowGID = func() (uint32, error) { return 65534, nil }
	ownIDs = func() ([]int, []int, error) { return []int{0}, []int{0}, nil }
	fileHasACL = func(int) (bool, error) { return false, nil }
	dirRemoteFS = func(int) (bool, error) { return false, nil }
	immutableOrAppend = func(int) (bool, error) { return false, nil }
	setOwnerTo = func(int, uint32) error { asked++; return unix.EPERM }
	setNothing = func(int) error { return nil }
	fd, err := unix.Open("/", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	r := &Resolver{}
	tool := Info{Mode: unix.S_IFREG | 0o755, UID: 65534, GID: 0, Dev: 1, Ino: 7}
	for i := 0; i < 3; i++ {
		if ok, why := r.checkOwnerOutside(fd, "/x", tool, RootTool(), false); !ok {
			t.Fatalf("refused: %s", why)
		}
	}
	if asked != 1 {
		t.Errorf("asked the kernel %d times for one inode; want 1", asked)
	}
	if ok, _ := r.checkOwnerOutside(fd, "/x", tool, RootToolReadOnly(), false); ok {
		t.Errorf("a read-only command took the answer an apply got")
	}
	other := tool
	other.Mode = unix.S_IFREG | 0o750
	r.checkOwnerOutside(fd, "/x", other, RootTool(), false)
	if asked != 2 {
		t.Errorf("a changed mode was not asked again (asked %d)", asked)
	}
}

func saveOwnerHooks(t *testing.T) {
	t.Helper()
	sMap, sOU, sOwn, sImm, sACL, sSet, sNothing := uidMapIsIdentity, overflowUID, ownIDs, immutableOrAppend, fileHasACL, setOwnerTo, setNothing
	t.Cleanup(func() {
		uidMapIsIdentity, overflowUID, ownIDs, immutableOrAppend, fileHasACL, setOwnerTo, setNothing = sMap, sOU, sOwn, sImm, sACL, sSet, sNothing
	})
}

// RootTool's string says what it takes; the read-only one too; Root's does
// not change.
func TestRootToolPolicies(t *testing.T) {
	if !RootTool().IsRootTool() || !RootToolReadOnly().IsRootTool() || Root().IsRootTool() || RootCaller().IsRootTool() || RootCallerReadOnly().IsRootTool() {
		t.Errorf("IsRootTool is wrong")
	}
	if RootTool().ReadOnly() || !RootToolReadOnly().ReadOnly() || !RootCallerReadOnly().ReadOnly() || RootCaller().ReadOnly() {
		t.Errorf("ReadOnly is wrong")
	}
	if Root().String() != "root" || !strings.Contains(RootTool().String(), "outside this user namespace") {
		t.Errorf("String: %q %q", Root().String(), RootTool().String())
	}
	if !RootTool().plain().IsRootTool() || !RootToolReadOnly().plain().ReadOnly() {
		t.Errorf("plain() drops decision 40 or the read-only bit")
	}
}
