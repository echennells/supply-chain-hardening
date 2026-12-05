//go:build linux

package testfs

import (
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
// Test-only: production code never makes a namespace.
func RunInUserNamespace(t testing.TB, test string, env ...string) (string, error) {
	t.Helper()
	RequireRoot(t)
	ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: NSRoot, Size: NSNobody}}
	cmd := exec.Command("/proc/self/exe", "-test.run=^"+test+"$", "-test.count=1", "-test.v")
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "SCH_REQUIRE_ROOT_TESTS=1"}, env...)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 syscall.CLONE_NEWUSER,
		UidMappings:                ids,
		GidMappings:                ids,
		GidMappingsEnableSetgroups: true,
		Credential:                 &syscall.Credential{Uid: 0, Gid: 0, Groups: []uint32{}},
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}
