//go:build linux

package trust

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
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
		gidMapGives = func(uint32) (bool, error) { return true, nil }
		ownGroups = func() ([]int, error) { return []int{0, 0}, nil }
		dirHasACL = func(int) (bool, error) { return false, nil }
		dirRemoteFS = func(int) (bool, error) { return false, nil }
		setSameGroup = func(int, uint32) error { return unix.EPERM }
		setSameOwner = func(int, uint32) error { return nil }
	}
	home := Info{Mode: unix.S_IFDIR | 0o2770, UID: 0, GID: 65534}
	inPlace()
	if !RootCaller().groupOutsideIDMap(-1, home) {
		t.Fatal("CONTROL: with every part in place the directory must be accepted")
	}
	if err := RootCaller().Judge("/home/agent", home); err == nil {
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
		{"root's plain policy: the system half, and every executable", Root(), home, func() {}},
		{"the policy an executable is looked up with", RootCaller().plain(), home, func() {}},
		{"this process is not root", RootCaller(), home, func() { idmapEUID = func() int { return 1000 } }},
		{"root does not own it", RootCaller(), Info{Mode: unix.S_IFDIR | 0o2770, UID: 1000, GID: 65534}, func() {}},
		{"others may write it too", RootCaller(), Info{Mode: unix.S_IFDIR | 0o2772, UID: 0, GID: 65534}, func() {}},
		{"a regular file", RootCaller(), Info{Mode: unix.S_IFREG | 0o660, UID: 0, GID: 65534}, func() {}},
		{"the initial namespace", RootCaller(), home, func() { gidMapIsIdentity = func() (bool, error) { return true, nil } }},
		{"the id map cannot be read", RootCaller(), home, func() { gidMapIsIdentity = func() (bool, error) { return false, boom } }},
		{"the overflow id cannot be read", RootCaller(), home, func() { overflowGID = func() (uint32, error) { return 65534, boom } }},
		{"the group has a number of its own", RootCaller(), Info{Mode: unix.S_IFDIR | 0o2770, UID: 0, GID: 4242}, func() {}},
		{"the gid map gives the overflow id no number (chgrp to it is EINVAL)", RootCaller(), home, func() { gidMapGives = func(uint32) (bool, error) { return false, nil } }},
		{"the gid map cannot be read for the overflow id", RootCaller(), home, func() { gidMapGives = func(uint32) (bool, error) { return true, boom } }},
		{"read-only: the gid map gives the overflow id no number", RootCallerReadOnly(), home, func() { gidMapGives = func(uint32) (bool, error) { return false, nil } }},
		{"the kernel sets the group", RootCaller(), home, func() { setSameGroup = func(int, uint32) error { return nil } }},
		{"the kernel refuses for another reason: EACCES", RootCaller(), home, func() { setSameGroup = func(int, uint32) error { return unix.EACCES } }},
		{"the kernel refuses for another reason: EROFS", RootCaller(), home, func() { setSameGroup = func(int, uint32) error { return unix.EROFS } }},
		{"the kernel refuses for another reason: EBADF", RootCaller(), home, func() { setSameGroup = func(int, uint32) error { return unix.EBADF } }},
		{"the overflow id has no number here either: EINVAL", RootCaller(), home, func() { setSameGroup = func(int, uint32) error { return unix.EINVAL } }},
		{"this process kept a group from outside the map, or is in the namespace's group of that number", RootCaller(), home, func() { ownGroups = func() ([]int, error) { return []int{4, 65534, 0, 0}, nil } }},
		{"its effective gid reads as the overflow id", RootCaller(), home, func() { ownGroups = func() ([]int, error) { return []int{0, 65534}, nil } }},
		{"its own groups cannot be read", RootCaller(), home, func() { ownGroups = func() ([]int, error) { return nil, boom } }},
		{"one of its own groups is not a group id", RootCaller(), home, func() { ownGroups = func() ([]int, error) { return []int{-1}, nil } }},
		{"the directory has an ACL", RootCaller(), home, func() { dirHasACL = func(int) (bool, error) { return true, nil } }},
		{"the ACL cannot be read", RootCaller(), home, func() { dirHasACL = func(int) (bool, error) { return false, boom } }},
		{"the directory is on a network filesystem", RootCaller(), home, func() { dirRemoteFS = func(int) (bool, error) { return true, nil } }},
		{"the filesystem type cannot be read", RootCaller(), home, func() { dirRemoteFS = func(int) (bool, error) { return false, boom } }},
		{"the kernel refuses the owner it already has too (immutable, append-only, a filter)", RootCaller(), home, func() { setSameOwner = func(int, uint32) error { return unix.EPERM } }},
	}
	for _, c := range cases {
		inPlace()
		c.take()
		if c.pol.groupOutsideIDMap(-1, c.info) {
			t.Errorf("%s: accepted", c.name)
		}
	}
	// Decision 56: where the map gives the overflow id no number, the read-
	// only commands give apply's answer, without asking the kernel: no
	// chown is tried.
	inPlace()
	tried := 0
	setSameGroup = func(int, uint32) error { tried++; return unix.EPERM }
	gidMapGives = func(uint32) (bool, error) { return false, nil }
	if RootCallerReadOnly().groupOutsideIDMap(-1, home) || RootCaller().groupOutsideIDMap(-1, home) || tried != 0 {
		t.Errorf("a map without the overflow id: accepted, or a chown was tried (%d)", tried)
	}
	// The kernel's half alone holds the same parts: it does not rely on its
	// caller having judged the owner.
	inPlace()
	if !platformGroupOutsideIDMap(-1, home) {
		t.Fatal("CONTROL: the kernel's half accepts the home")
	}
	for _, info := range []Info{
		{Mode: unix.S_IFDIR | 0o2770, UID: 1000, GID: 65534},
		{Mode: unix.S_IFREG | 0o660, UID: 0, GID: 65534},
	} {
		if platformGroupOutsideIDMap(-1, info) {
			t.Errorf("the kernel's half accepted %+v", info)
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
	gidMapGives = func(uint32) (bool, error) { asked++; return true, nil }
	ownGroups = func() ([]int, error) { asked++; return []int{0, 0}, nil }
	dirHasACL = func(int) (bool, error) { asked++; return false, nil }
	dirRemoteFS = func(int) (bool, error) { asked++; return false, nil }
	setSameGroup = func(int, uint32) error { asked++; return unix.EPERM }
	setSameOwner = func(int, uint32) error { asked++; return nil }
	for _, info := range []Info{
		{Mode: unix.S_IFDIR | 0o755, UID: 0, GID: 65534},
		{Mode: unix.S_IFDIR | 0o2770, UID: 1000, GID: 65534},
		{Mode: unix.S_IFDIR | 0o2772, UID: 0, GID: 65534},
	} {
		RootCaller().groupOutsideIDMap(-1, info)
	}
	// Root's plain policy never asks, whatever the directory.
	Root().groupOutsideIDMap(-1, Info{Mode: unix.S_IFDIR | 0o2770, UID: 0, GID: 65534})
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
	RootCaller().groupOutsideIDMap(-1, home)
	gidMapIsIdentity = func() (bool, error) { return false, nil }
	RootCaller().groupOutsideIDMap(-1, Info{Mode: unix.S_IFDIR | 0o2770, UID: 0, GID: 50})
	dirHasACL = func(int) (bool, error) { return true, nil }
	RootCaller().groupOutsideIDMap(-1, home)
	// A process that is in a group reading as the overflow id: for it the
	// chown could be granted and change the directory's group (EF1-2).
	dirHasACL = func(int) (bool, error) { return false, nil }
	dirRemoteFS = func(int) (bool, error) { return true, nil }
	RootCaller().groupOutsideIDMap(-1, home)
	dirRemoteFS = func(int) (bool, error) { return false, nil }
	ownGroups = func() ([]int, error) { return []int{65534, 0, 0}, nil }
	RootCaller().groupOutsideIDMap(-1, home)
	// Decision 21: read-only preview (preflight / --dry-run) must never call fchownat.
	ownGroups = func() ([]int, error) { return []int{0, 0}, nil }
	if !RootCallerReadOnly().groupOutsideIDMap(-1, home) {
		t.Fatal("RootCallerReadOnly refused when all read-only preconditions hold")
	}
	if RootCallerReadOnly().plain().groupOutsideIDMap(-1, home) {
		t.Fatal("RootCallerReadOnly().plain() accepted group-writable dir")
	}
	if touched != 0 {
		t.Fatalf("a chown was tried %d times where an earlier part already refused or read-only was set", touched)
	}
}

// Decision 21: Resolver memoizes verified decision 17 probes by
// (dev, ino, uid, gid, mode, ctime), so repeated OpenDir calls in one run
// invoke fchownat once until the directory's metadata changes.
func TestResolverCachesOutsideIDMapProbe(t *testing.T) {
	saveIDMapHooks(t)
	d := t.TempDir()
	r, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	sub := filepath.Join(d, "home")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(sub)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	fakeInfo := Info{Dev: uint64(st.Dev), Ino: st.Ino, Mode: unix.S_IFDIR | 0o2770, UID: 0, GID: 65534}

	idmapEUID = func() int { return 0 }
	gidMapIsIdentity = func() (bool, error) { return false, nil }
	overflowGID = func() (uint32, error) { return 65534, nil }
	gidMapGives = func(uint32) (bool, error) { return true, nil }
	ownGroups = func() ([]int, error) { return []int{0, 0}, nil }
	dirHasACL = func(int) (bool, error) { return false, nil }
	dirRemoteFS = func(int) (bool, error) { return false, nil }
	groupCalls, ownerCalls := 0, 0
	setSameGroup = func(int, uint32) error { groupCalls++; return unix.EPERM }
	setSameOwner = func(int, uint32) error { ownerCalls++; return nil }

	for i := 0; i < 5; i++ {
		if !r.checkOutsideIDMap(int(f.Fd()), "/home", fakeInfo, RootCaller()) {
			t.Fatalf("call %d refused", i)
		}
	}
	if groupCalls != 1 || ownerCalls != 1 {
		t.Fatalf("expected 1 cached probe across 5 calls, got group=%d owner=%d", groupCalls, ownerCalls)
	}
	if got := r.OutsideAcceptedDirs(); len(got) != 1 || got[0] != "/home" {
		t.Fatalf("OutsideAcceptedDirs = %v; want [/home]", got)
	}
	// CONTROL: changing directory ctime (chmod to same mode) invalidates the cache.
	if err := unix.Fchmod(int(f.Fd()), 0o755); err != nil {
		t.Fatal(err)
	}
	// Ensure ctime actually moved if kernel tick is coarse.
	var st2 unix.Stat_t
	_ = unix.Fstat(int(f.Fd()), &st2)
	if st2.Ctim != st.Ctim {
		if !r.checkOutsideIDMap(int(f.Fd()), "/home", fakeInfo, RootCaller()) {
			t.Fatal("call after ctime change refused")
		}
		if groupCalls != 2 || ownerCalls != 2 {
			t.Fatalf("expected cache invalidation on ctime change, got group=%d owner=%d", groupCalls, ownerCalls)
		}
	}
	// Read-only mode records OutsideUnverifiedDirs without calling fchownat.
	r2, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	if !r2.checkOutsideIDMap(int(f.Fd()), "/home", fakeInfo, RootCallerReadOnly()) {
		t.Fatal("read-only preview refused")
	}
	if got := r2.OutsideUnverifiedDirs(); len(got) != 1 || got[0] != "/home" {
		t.Fatalf("OutsideUnverifiedDirs = %v; want [/home]", got)
	}
	// P1R2-2 (r2-p12-drop-delete-unverified): accepting on the same Resolver
	// clears the prior unverified entry.
	if !r2.checkOutsideIDMap(int(f.Fd()), "/home", fakeInfo, RootCaller()) {
		t.Fatal("real verify on same resolver refused")
	}
	if got := r2.OutsideUnverifiedDirs(); len(got) != 0 {
		t.Fatalf("OutsideUnverifiedDirs after accept = %v; want empty", got)
	}
	if got := r2.OutsideAcceptedDirs(); len(got) != 1 || got[0] != "/home" {
		t.Fatalf("OutsideAcceptedDirs after accept = %v; want [/home]", got)
	}
	// P1R3-2 (sub-p12-drop-delete-unverified-cachehit): when a read-only preview
	// marks the path unverified after idmapCache is already warm, a subsequent
	// cached RootCaller accept clears outsideUnverified without re-probing.
	if !r2.checkOutsideIDMap(int(f.Fd()), "/home", fakeInfo, RootCallerReadOnly()) {
		t.Fatal("second read-only preview refused")
	}
	if got := r2.OutsideUnverifiedDirs(); len(got) != 1 || got[0] != "/home" {
		t.Fatalf("OutsideUnverifiedDirs before cache-hit accept = %v; want [/home]", got)
	}
	prevGroup := groupCalls
	if !r2.checkOutsideIDMap(int(f.Fd()), "/home", fakeInfo, RootCaller()) {
		t.Fatal("cache-hit real verify refused")
	}
	if groupCalls != prevGroup {
		t.Fatalf("expected cache hit (groupCalls=%d); got %d", prevGroup, groupCalls)
	}
	if got := r2.OutsideUnverifiedDirs(); len(got) != 0 {
		t.Fatalf("OutsideUnverifiedDirs after cache-hit accept = %v; want empty", got)
	}
}

// P1R2-2 (r2-p10-drop-new-magics): verify every refused remote filesystem magic
// (including kAFS, 9p, NCP, FUSE) and local filesystem controls.
func TestIsRemoteFSMagic(t *testing.T) {
	for _, m := range []uint32{
		0x6969, 0xff534d42, 0x517b, 0xfe534d42,
		0x5346414f, 0x6b414653, 0x73757245, 0x00c36400,
		0x01021997, 0x564c, 0x65735546,
	} {
		if !isRemoteFSMagic(m) {
			t.Errorf("isRemoteFSMagic(0x%x) = false; want true", m)
		}
	}
	for _, local := range []uint32{0xef53, 0x794c7630, 0x01021994, 0x58465342} {
		if isRemoteFSMagic(local) {
			t.Errorf("CONTROL isRemoteFSMagic(0x%x) = true; want false", local)
		}
	}
}

func saveIDMapHooks(t *testing.T) {
	t.Helper()
	sEUID, sMap, sOverflow, sGives, sOwn, sACL, sRemote, sGroup, sOwner := idmapEUID, gidMapIsIdentity, overflowGID, gidMapGives, ownGroups, dirHasACL, dirRemoteFS, setSameGroup, setSameOwner
	t.Cleanup(func() {
		idmapEUID, gidMapIsIdentity, overflowGID, gidMapGives, ownGroups, dirHasACL, dirRemoteFS, setSameGroup, setSameOwner = sEUID, sMap, sOverflow, sGives, sOwn, sACL, sRemote, sGroup, sOwner
	})
}

// A group number fstat showed goes back to the kernel only when it stands
// for the group it names (GroupMayBeOutsideIDMap). In the initial namespace
// it always does; in a user namespace the overflow id does not.
func TestGroupMayBeOutsideIDMap(t *testing.T) {
	saveIDMapHooks(t)
	unreadable := errors.New("unreadable")
	for _, c := range []struct {
		name     string
		identity bool
		mapErr   error
		og       uint32
		ogErr    error
		gid      uint32
		want     bool
	}{
		{"CONTROL: the initial namespace, the overflow id", true, nil, 65534, nil, 65534, false},
		{"CONTROL: the initial namespace, another group", true, nil, 65534, nil, 42, false},
		{"CONTROL: the initial namespace, and the overflow id cannot be read", true, nil, 0, unreadable, 65534, false},
		{"a user namespace, the overflow id", false, nil, 65534, nil, 65534, true},
		{"CONTROL: a user namespace, a group that has a number", false, nil, 65534, nil, 42, false},
		{"a user namespace with another overflow id", false, nil, 60000, nil, 60000, true},
		{"CONTROL: a user namespace with another overflow id, where 65534 has a number", false, nil, 60000, nil, 65534, false},
		{"the id map cannot be read, the overflow id", false, unreadable, 65534, nil, 65534, true},
		{"CONTROL: the id map cannot be read, another group", false, unreadable, 65534, nil, 42, false},
		{"a user namespace, and the overflow id cannot be read", false, nil, 0, unreadable, 42, true},
		{"neither can be read", false, unreadable, 0, unreadable, 42, true},
	} {
		asked := 0
		gidMapIsIdentity = func() (bool, error) { return c.identity, c.mapErr }
		overflowGID = func() (uint32, error) { asked++; return c.og, c.ogErr }
		if got := GroupMayBeOutsideIDMap(c.gid); got != c.want {
			t.Errorf("%s: gid %d: %v; want %v", c.name, c.gid, got, c.want)
		}
		if c.identity && c.mapErr == nil && asked != 0 {
			t.Errorf("%s: the overflow id was read; in the initial namespace one read is enough", c.name)
		}
	}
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

// The kernel decides a group change by the gid a process acts with, which
// follows its effective gid, and by its supplementary groups. readOwnGroups
// must hold all of them, and the real gid. Review 2 of v3/env-fixes (EF2-5):
// every test process had its real and effective gid equal, so leaving either
// out passed. The child here has three different ones.
func TestOwnGroupsAreRealEffectiveAndSupplementary(t *testing.T) {
	testfs.RequireRoot(t)
	out, err := testfs.RunAsGroups(t, 0, 4141, []uint32{4040}, "TestOwnGroupsChild")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	_, line, ok := strings.Cut(out, "OWN ")
	if !ok {
		t.Fatalf("no answer from the child:\n%s", out)
	}
	line, _, _ = strings.Cut(line, "\n")
	for _, want := range []string{"real=4141", "effective=4242", "own=", " 4040 ", " 4141 ", " 4242 "} {
		if !strings.Contains(line, want) {
			t.Errorf("the child's groups: %q; want %q in it", line, want)
		}
	}
}

func TestOwnGroupsChild(t *testing.T) {
	testfs.ChildArgs(t)
	if err := syscall.Setegid(4242); err != nil {
		t.Fatal(err)
	}
	own, err := readOwnGroups()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, g := range own {
		fmt.Fprintf(&b, " %d", g)
	}
	fmt.Printf("OWN real=%d effective=%d own=%s \n", os.Getgid(), os.Getegid(), b.String())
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
	if own, err := readOwnGroups(); err != nil || len(own) < 2 || own[len(own)-1] != os.Getegid() || own[len(own)-2] != os.Getgid() {
		t.Fatalf("own groups %v %v", own, err)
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
