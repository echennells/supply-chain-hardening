//go:build linux

package testfs

import (
	"bytes"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

// The ids of this namespace that RunInUserNamespace's child sees, and one it
// does not.
const (
	// NSRoot is the uid and gid here that are 0 in the child.
	NSRoot = 1
	// NSNobody is the gid here that is 65534 in the child: a real group there,
	// inside its id map.
	NSNobody = 65535
	// NSOutside is a gid here that the child's id map leaves out. A file with
	// this group reads as the overflow id (65534) in the child, exactly like
	// NSNobody, and only the kernel tells the two apart.
	NSOutside = 65536
)

// RunInUserNamespace runs one test of this test binary again as uid 0 of a new
// user namespace that maps its ids 0 to 65534 to this namespace's ids 1 to
// 65535. That is the shape of an agent VM measured on 2026-12-05: root, with
// root's capabilities, in a user namespace where the overflow id is inside
// the map and some files belong to ids outside it. env is added to the
// child's environment.
//
// The map leaves out this namespace's uid 0: mapping it needs a capability
// that a rootless container does not grant (MEASURED in the Go test image).
// So the child sees this process's own files, and the test binary, as the
// overflow id's.
//
// The child has gid 0 and no supplementary group, as that VM's root has.
//
// Test-only: production code never makes a namespace.
func RunInUserNamespace(t testing.TB, test string, env ...string) (string, error) {
	t.Helper()
	return RunInUserNamespaceAs(t, test, NSCred{}, env...)
}

// NSCred is the groups RunInUserNamespaceAs's child, uid 0 of the new
// namespace, has there.
type NSCred struct {
	// GID and Groups are its gid and its supplementary groups, as ids of the
	// new namespace.
	GID    uint32
	Groups []uint32
	// Kept, when not nil, is used and Groups is not: the child makes no
	// setgroups call on its way in and keeps these groups of THIS namespace,
	// held before it entered. One that the map leaves out reads as the
	// overflow id in the child, and the kernel still grants what it grants.
	Kept []int
	// MountNS gives the child a mount namespace of its own, so it may bind
	// mount below its tree without the mount reaching this namespace.
	MountNS bool
	// Count, when not 0, is how many ids the map gives (from NSRoot here,
	// 0 there). The default, NSNobody, maps 0 to 65534, so the namespace has
	// a uid and gid 65534 of its own; NSNoOverflow maps 0 to 65533 and leaves
	// 65534 out, so only an id outside the map reads as 65534 (decision 44).
	Count int
	// DropCaps, when not "", is a setpriv --bounding-set list ("-chown,
	// -fowner"): the child starts through setpriv, which drops them from
	// its bounding set, so uid 0 there runs without them (review AVM2-1).
	DropCaps string
}

// NSNoOverflow is an NSCred.Count that leaves 65534 out of the map.
const NSNoOverflow = 65534

// RunInUserNamespaceAs is RunInUserNamespace with the child's groups chosen.
func RunInUserNamespaceAs(t testing.TB, test string, cred NSCred, env ...string) (string, error) {
	t.Helper()
	RequireRoot(t)
	size := NSNobody
	if cred.Count != 0 {
		size = cred.Count
	}
	ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: NSRoot, Size: size}}
	cmd := exec.Command("/proc/self/exe", "-test.run=^"+test+"$", "-test.count=1", "-test.v")
	if cred.DropCaps != "" {
		// setpriv runs the test binary through a descriptor (fd 3): its
		// path may sit below a directory the child cannot search, as
		// /proc/self/exe does not.
		self, err := os.Open("/proc/self/exe")
		if err != nil {
			t.Fatal(err)
		}
		defer self.Close()
		setpriv, err := exec.LookPath("setpriv")
		if err != nil {
			t.Skipf("no setpriv here to drop %s: %v", cred.DropCaps, err)
		}
		cmd = exec.Command(setpriv, "--bounding-set="+cred.DropCaps, "/proc/self/fd/3", "-test.run=^"+test+"$", "-test.count=1", "-test.v")
		cmd.ExtraFiles = []*os.File{self}
	}
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "SCH_REQUIRE_ROOT_TESTS=1"}, env...)
	cmd.Dir = "/"
	c := &syscall.Credential{Uid: 0, Gid: cred.GID, Groups: cred.Groups}
	if c.Groups == nil {
		c.Groups = []uint32{}
	}
	if cred.Kept != nil {
		// The child inherits this process's groups, so this process takes
		// them for as long as it takes to start the child.
		old, err := syscall.Getgroups()
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Setgroups(cred.Kept); err != nil {
			t.Fatalf("this process cannot take the groups %v: %v", cred.Kept, err)
		}
		defer func() {
			if err := syscall.Setgroups(old); err != nil {
				t.Fatalf("this process's groups were not put back: %v", err)
			}
		}()
		c.Groups, c.NoSetGroups = nil, true
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 syscall.CLONE_NEWUSER,
		UidMappings:                ids,
		GidMappings:                ids,
		GidMappingsEnableSetgroups: true,
		Credential:                 c,
	}
	if cred.MountNS {
		cmd.SysProcAttr.Unshareflags = syscall.CLONE_NEWNS
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}
