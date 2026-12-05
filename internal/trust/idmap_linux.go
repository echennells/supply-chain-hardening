//go:build linux

package trust

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Decision 17: the one exception to "not writable by group" for root. A
// directory whose group is outside the id map of the user namespace this
// process runs in is accepted: that group has no number inside the namespace,
// so no process in it can take the group, and the write bit gives nobody here
// anything.
//
// The test is positive, and every part must hold:
//   - this process is root, and root owns the directory;
//   - the process is in a user namespace: /proc/self/gid_map is not the
//     identity map. In the initial namespace every group has a number, so
//     none is outside the map;
//   - fstat shows the directory's group as the kernel's overflow id
//     (/proc/sys/kernel/overflowgid), which is how an id outside the map
//     reads;
//   - the directory has no POSIX ACL. With one, the group bits are the ACL's
//     mask, and an entry for a user or group inside the map could write;
//   - the kernel refuses, with EPERM, to set that same group on the
//     directory. For a group inside the map this call changes nothing and
//     succeeds, because an owner may always set the group a file already has;
//     for one outside it root has no capability over the inode at all;
//   - CONTROL: the kernel does set the owner the directory already has. So
//     the refusal above is about the group, not about the directory (the
//     immutable or append-only flag) or the call (a filter that refuses every
//     chown).
//
// Anything else refuses, and so does any part that cannot be read.
//
// MEASURED 2026-12-05 on an agent VM of this shape (home root:<outside> 2770,
// id maps "0 131072 65536": chgrp 65534 on a file there is EPERM, chgrp 0
// succeeds) and by internal/plan's TestRootHomeWithGroupOutsideTheIDMap, which
// runs in a user namespace with one home whose group is outside the map and
// one whose group is the namespace's own 65534.
//
// Side effect: a call that succeeds changes no owner or group but moves the
// directory's ctime. The calls are made only for a root-owned directory in a
// user namespace whose group reads as the overflow id.
//
// DECISION FOR ERIC (rule 1.11): v2's --home-only never applied the trust
// rule to the home. v3 applies it, with this exception.

// Hooks a test may replace.
var (
	idmapEUID        = effectiveUID
	gidMapIsIdentity = readGIDMapIsIdentity
	overflowGID      = readOverflowGID
	dirHasACL        = readDirACL
	setSameGroup     = fchownSameGroup
	setSameOwner     = fchownSameOwner
)

// effectiveUID matters here: only root's EPERM says anything about the group.
// Anyone else is refused the same call on a directory that is not theirs,
// whatever its group (a non-root caller judges with root's policy when it
// looks for a root-trusted sch to hand to sudo).
func effectiveUID() int { return os.Geteuid() }

// fchownSameGroup asks the kernel to set, on the directory fd is open on, the
// group fstat showed for it. fd is the trust walk's own descriptor (O_PATH),
// so no name is resolved.
func fchownSameGroup(fd int, gid uint32) error {
	return unix.Fchownat(fd, "", -1, int(gid), unix.AT_EMPTY_PATH)
}

// fchownSameOwner is the control: the same call for the owner fstat showed.
func fchownSameOwner(fd int, uid uint32) error {
	return unix.Fchownat(fd, "", int(uid), -1, unix.AT_EMPTY_PATH)
}

// readDirACL reports whether the directory fd is open on has a POSIX access
// ACL. The walk's descriptor is O_PATH, which cannot read an attribute, so the
// directory is opened again through it for reading.
func readDirACL(fd int) (bool, error) {
	rd, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer unix.Close(rd)
	return HasACL(rd)
}

func platformGroupOutsideIDMap(fd int, info Info) bool {
	if idmapEUID() != 0 || info.UID != 0 || !info.IsDir() {
		return false
	}
	// The two that touch nothing come first: on a host that is not in a user
	// namespace this ends at the first.
	identity, err := gidMapIsIdentity()
	if err != nil || identity {
		return false
	}
	og, err := overflowGID()
	if err != nil || info.GID != og {
		return false
	}
	if acl, err := dirHasACL(fd); err != nil || acl {
		return false
	}
	if !errors.Is(setSameGroup(fd, info.GID), unix.EPERM) {
		return false
	}
	return setSameOwner(fd, info.UID) == nil
}

// readProcFD reads a small file of /proc from fd, and closes it. The
// descriptor must be on procfs: a file someone left at that name on another
// filesystem is refused.
func readProcFD(fd int, name string) ([]byte, error) {
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		return nil, err
	}
	if sfs.Type != unix.PROC_SUPER_MAGIC {
		return nil, fmt.Errorf("%s is not on procfs", name)
	}
	buf := make([]byte, 4096)
	n, err := f.ReadAt(buf, 0)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if n == len(buf) {
		return nil, fmt.Errorf("%s is longer than expected", name)
	}
	return buf[:n], nil
}

func readGIDMapIsIdentity() (bool, error) {
	fd, err := unix.Open("/proc/self/gid_map", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	b, err := readProcFD(fd, "/proc/self/gid_map")
	if err != nil {
		return false, err
	}
	return idMapIsIdentity(string(b))
}

// idMapIsIdentity reports whether an id map (the text of /proc/self/gid_map)
// is the initial namespace's: one line mapping every id to itself.
func idMapIsIdentity(text string) (bool, error) {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) != 3 {
			return false, fmt.Errorf("an id map line with %d fields", len(f))
		}
		for _, s := range f {
			if _, err := strconv.ParseUint(s, 10, 32); err != nil {
				return false, fmt.Errorf("an id map field that is not a number: %v", err)
			}
		}
	}
	f := strings.Fields(lines[0])
	return len(lines) == 1 && f[0] == "0" && f[1] == "0" && f[2] == "4294967295", nil
}

func readOverflowGID() (uint32, error) {
	fd, err := unix.Open("/proc/sys/kernel/overflowgid", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	b, err := readProcFD(fd, "/proc/sys/kernel/overflowgid")
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32)
	return uint32(n), err
}
