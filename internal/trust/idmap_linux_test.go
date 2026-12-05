//go:build linux

package trust

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Decision 17: every part of the test must hold. With all of them the
// directory is accepted (the CONTROL); each case takes one part away, and
// every case must refuse.
func TestGroupOutsideIDMapNeedsEveryPart(t *testing.T) {
	saveIDMapHooks(t)
	inPlace := func() {
		idmapEUID = func() int { return 0 }
		gidMapIsIdentity = func() (bool, error) { return false, nil }
		overflowGID = func() (uint32, error) { return 65534, nil }
		dirHasACL = func(int) (bool, error) { return false, nil }
		setSameGroup = func(int, uint32) error { return unix.EPERM }
		setSameOwner = func(int, uint32) error { return nil }
	}
	home := Info{Mode: unix.S_IFDIR | 0o2770, UID: 0, GID: 65534}
	inPlace()
	if !Root().groupOutsideIDMap(-1, home) {
		t.Fatal("CONTROL: with every part in place the directory must be accepted")
	}
	if err := Root().Judge("/home/agent", home); err == nil {
		t.Fatal("CONTROL: Judge alone accepts a group-writable directory")
	}
	boom := errors.New("cannot be read")
	cases := []struct {
		name string
		pol  Policy
		info Info
		take func()
	}{
		{"a user policy", User(1000), home, func() {}},
		{"this process is not root", Root(), home, func() { idmapEUID = func() int { return 1000 } }},
		{"root does not own it", Root(), Info{Mode: unix.S_IFDIR | 0o2770, UID: 1000, GID: 65534}, func() {}},
		{"others may write it too", Root(), Info{Mode: unix.S_IFDIR | 0o2772, UID: 0, GID: 65534}, func() {}},
		{"a regular file", Root(), Info{Mode: unix.S_IFREG | 0o660, UID: 0, GID: 65534}, func() {}},
		{"the initial namespace", Root(), home, func() { gidMapIsIdentity = func() (bool, error) { return true, nil } }},
		{"the id map cannot be read", Root(), home, func() { gidMapIsIdentity = func() (bool, error) { return false, boom } }},
		{"the overflow id cannot be read", Root(), home, func() { overflowGID = func() (uint32, error) { return 65534, boom } }},
		{"the group has a number of its own", Root(), Info{Mode: unix.S_IFDIR | 0o2770, UID: 0, GID: 4242}, func() {}},
		{"the kernel sets the group", Root(), home, func() { setSameGroup = func(int, uint32) error { return nil } }},
		{"the kernel refuses for another reason: EACCES", Root(), home, func() { setSameGroup = func(int, uint32) error { return unix.EACCES } }},
		{"the kernel refuses for another reason: EROFS", Root(), home, func() { setSameGroup = func(int, uint32) error { return unix.EROFS } }},
		{"the kernel refuses for another reason: EBADF", Root(), home, func() { setSameGroup = func(int, uint32) error { return unix.EBADF } }},
		{"the overflow id has no number here either: EINVAL", Root(), home, func() { setSameGroup = func(int, uint32) error { return unix.EINVAL } }},
		{"the directory has an ACL", Root(), home, func() { dirHasACL = func(int) (bool, error) { return true, nil } }},
		{"the ACL cannot be read", Root(), home, func() { dirHasACL = func(int) (bool, error) { return false, boom } }},
		{"the kernel refuses the owner it already has too (immutable, append-only, a filter)", Root(), home, func() { setSameOwner = func(int, uint32) error { return unix.EPERM } }},
	}
	for _, c := range cases {
		inPlace()
		c.take()
		if c.pol.groupOutsideIDMap(-1, c.info) {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

// The group is asked about only for a directory that would otherwise be
// refused for its group write bit: a directory Judge accepts, and one it
// refuses for its owner, never reach the kernel.
func TestGroupOutsideIDMapAsksOnlyWhenNeeded(t *testing.T) {
	saveIDMapHooks(t)
	asked := 0
	idmapEUID = func() int { return 0 }
	gidMapIsIdentity = func() (bool, error) { asked++; return false, nil }
	overflowGID = func() (uint32, error) { asked++; return 65534, nil }
	dirHasACL = func(int) (bool, error) { asked++; return false, nil }
	setSameGroup = func(int, uint32) error { asked++; return unix.EPERM }
	setSameOwner = func(int, uint32) error { asked++; return nil }
	for _, info := range []Info{
		{Mode: unix.S_IFDIR | 0o755, UID: 0, GID: 65534},
		{Mode: unix.S_IFDIR | 0o2770, UID: 1000, GID: 65534},
		{Mode: unix.S_IFDIR | 0o2772, UID: 0, GID: 65534},
	} {
		Root().groupOutsideIDMap(-1, info)
	}
	if asked != 0 {
		t.Fatalf("the kernel was asked %d times for directories the group bit does not decide", asked)
	}
	// Outside a user namespace, and for a group with a number of its own, the
	// directory itself is never touched: no chown is tried.
	touched := 0
	setSameGroup = func(int, uint32) error { touched++; return unix.EPERM }
	setSameOwner = func(int, uint32) error { touched++; return nil }
	home := Info{Mode: unix.S_IFDIR | 0o2770, UID: 0, GID: 65534}
	gidMapIsIdentity = func() (bool, error) { return true, nil }
	Root().groupOutsideIDMap(-1, home)
	gidMapIsIdentity = func() (bool, error) { return false, nil }
	Root().groupOutsideIDMap(-1, Info{Mode: unix.S_IFDIR | 0o2770, UID: 0, GID: 50})
	dirHasACL = func(int) (bool, error) { return true, nil }
	Root().groupOutsideIDMap(-1, home)
	if touched != 0 {
		t.Fatalf("a chown was tried %d times where an earlier part already refused", touched)
	}
}

func saveIDMapHooks(t *testing.T) {
	t.Helper()
	sEUID, sMap, sOverflow, sACL, sGroup, sOwner := idmapEUID, gidMapIsIdentity, overflowGID, dirHasACL, setSameGroup, setSameOwner
	t.Cleanup(func() {
		idmapEUID, gidMapIsIdentity, overflowGID, dirHasACL, setSameGroup, setSameOwner = sEUID, sMap, sOverflow, sACL, sGroup, sOwner
	})
}

func TestIDMapIsIdentity(t *testing.T) {
	for _, c := range []struct {
		text string
		want bool
	}{
		{"         0          0 4294967295\n", true},
		{"0 131072 65536\n", false},
		{"         0       1000          1\n         1     100000      65536\n", false},
		{"0 0 1\n", false},
	} {
		got, err := idMapIsIdentity(c.text)
		if err != nil || got != c.want {
			t.Errorf("%q: %v %v; want %v", c.text, got, err, c.want)
		}
	}
	for _, text := range []string{"", "0 0\n", "0 0 x\n", "a b c\n"} {
		if got, err := idMapIsIdentity(text); err == nil || got {
			t.Errorf("%q: %v %v; want an error", text, got, err)
		}
	}
}

// The real files: this process's own map and the kernel's overflow id read
// without error, from procfs.
func TestReadsItsOwnIDMap(t *testing.T) {
	if _, err := readGIDMapIsIdentity(); err != nil {
		t.Fatal(err)
	}
	if og, err := readOverflowGID(); err != nil || og == 0 {
		t.Fatalf("overflow gid %d %v", og, err)
	}
	// CONTROL: a file that is not on procfs is refused.
	p := filepath.Join(t.TempDir(), "gid_map")
	if err := os.WriteFile(p, []byte("0 131072 65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := readProcFD(fd, p); err == nil {
		t.Fatalf("a file that is not on procfs was read: %q", b)
	}
}
