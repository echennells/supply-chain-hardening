//go:build linux

package trust

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/mounttab"
	"golang.org/x/sys/unix"
)

// Decision 17: the one exception to "not writable by group", for root's own
// per-user files when root is the caller (RootCaller). A directory whose group
// is outside the id map of the user namespace this process runs in is
// accepted: that group has no number inside the namespace, so no process can
// take it there, and nothing in the account database can name it.
//
// What this cannot see: who else holds that group. A process keeps the groups
// it held when it entered the namespace, and the kernel grants it their
// access. Outside the namespace the group is an ordinary one: an account
// there that is in it, and can reach the directory, can write it too. sch can
// read only its own groups. So it refuses when it holds such a group itself,
// and for the rest it relies on nobody but root holding the group: no other
// process in the namespace, and no account outside it that can reach the
// directory. Whoever holds it can write root's home with or without sch.
// That is why the exception is kept to root's own files below its own home,
// and never reaches root's system half or an executable (reviews 1 and 2 of
// v3/env-fixes, EF1-1, EF2-2).
//
// The test is positive, and every part must hold:
//   - this process is root, and root owns the directory;
//   - the process is in a user namespace: /proc/self/gid_map is not the
//     identity map. In the initial namespace every group has a number, so
//     none is outside the map;
//   - fstat shows the directory's group as the kernel's overflow id
//     (/proc/sys/kernel/overflowgid), which is how an id outside the map
//     reads;
//   - the gid map gives the overflow id a number of its own. Otherwise the
//     kernel cannot be asked below: a chown to a gid the map leaves out is
//     EINVAL, so sch apply refuses the directory, and the read-only commands
//     (decision 21), which do not ask, refuse it too, so every command gives
//     the same answer (decision 56);
//   - none of this process's own groups (real gid, effective gid,
//     supplementary groups) reads as the overflow id. One that does is either
//     a group from outside the map that the process kept, or the namespace's
//     own group of that number; with the second, the question below would be
//     granted and would change the directory's group (EF1-2);
//   - the directory has no POSIX ACL, access or default. With an access ACL
//     the group bits are its mask, and an entry for a user or group inside
//     the map could write;
//   - the kernel refuses, with EPERM, to set on the directory the group
//     number it reads as. Where the kernel's own permission check decides the
//     call (MEASURED: a local filesystem shared in from outside the
//     namespace), nothing here can make it change the group: for a directory
//     whose group is inside the map it names the group the directory already
//     has, and succeeds; for one outside it root has no capability over the
//     inode, and an owner may only set a group it is in, which the part above
//     has ruled out. A filesystem whose server decides (NFS, FUSE, the
//     others in isRemoteFSMagic) is refused before the call. Not measured,
//     and it may not hold: such a filesystem missing from that list, or one
//     mounted inside the namespace. There the call may be granted: the
//     directory is then refused (not EPERM), but its group is changed
//     (review 2, EF2-6);
//   - CONTROL: the kernel does set the owner the directory already has. So
//     the refusal above is about the group, not about the directory (the
//     immutable or append-only flag) or the call (a filter that refuses every
//     chown). It cannot rule out a filter that refuses only a chown that
//     names a group.
//
// Anything else refuses, and so does any part that cannot be read.
//
// MEASURED 2026-12-05 on an agent VM of this shape (home root:<outside> 2770,
// id maps "0 131072 65536": chgrp 65534 on a file there is EPERM, chgrp 0
// succeeds) and by internal/plan's user-namespace tests, which run each part
// against the kernel: a home whose group is outside the map, one whose group
// is the namespace's own 65534, one with each kind of ACL, a process that
// kept an outside group, and a process that is in the namespace's 65534.
//
// Side effect: the control succeeds, changes no owner or group, and moves the
// directory's ctime.
//
// DECISION FOR ERIC (rule 1.11): v2's --home-only never applied the trust
// rule to the home. v3 applies it, with this exception.

// Hooks a test may replace.
var (
	idmapEUID        = effectiveUID
	gidMapIsIdentity = readGIDMapIsIdentity
	gidMapGives      = readGIDMapGives
	overflowGID      = readOverflowGID
	ownGroups        = readOwnGroups
	dirHasACL        = readDirACL
	dirRemoteFS      = isRemoteFS
	setSameGroup     = fchownSameGroup
	setSameOwner     = fchownSameOwner
)

// effectiveUID matters here: only root's EPERM says anything about the group.
// Anyone else is refused the same call on a directory that is not theirs,
// whatever its group (a non-root caller judges with root's policy when it
// looks for a root-trusted sch to hand to sudo).
func effectiveUID() int { return os.Geteuid() }

// readOwnGroups is every gid this process acts with: its supplementary
// groups, and its real and effective gid. The gid the kernel checks file
// access with follows the effective one: both are set at exec, and sch never
// sets one alone.
func readOwnGroups() ([]int, error) {
	gs, err := unix.Getgroups()
	if err != nil {
		return nil, err
	}
	return append(gs, os.Getgid(), os.Getegid()), nil
}

// fchownSameGroup asks the kernel to set, on the directory fd is open on, the
// group number fstat showed for it. fd is the trust walk's own descriptor
// (O_PATH), so no name is resolved.
func fchownSameGroup(fd int, gid uint32) error {
	return unix.Fchownat(fd, "", -1, int(gid), unix.AT_EMPTY_PATH)
}

// fchownSameOwner is the control: the same call for the owner fstat showed.
func fchownSameOwner(fd int, uid uint32) error {
	return unix.Fchownat(fd, "", int(uid), -1, unix.AT_EMPTY_PATH)
}

// readDirACL reports whether the directory fd is open on has a POSIX ACL,
// access or default. The walk's descriptor is O_PATH, which cannot read an
// attribute, so the directory is opened again through it for reading.
func readDirACL(fd int) (bool, error) {
	rd, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer unix.Close(rd)
	if acl, err := HasACL(rd); err != nil || acl {
		return acl, err
	}
	return hasDefaultACL(rd)
}

// GroupMayBeOutsideIDMap reports whether gid, a group number fstat showed for
// an existing file, may stand for a group outside the id map of the user
// namespace this process runs in. Such a number must not be handed back to
// the kernel: a group outside the map reads as the overflow id, and a chown
// to that number sets the namespace's own group of that number, which is
// another group. Its members would then have the access the old group had
// (review 2 of v3/env-fixes, EF2-3. MEASURED 2026-12-05 on b35617e, as root
// of a user namespace made by the Go tests in a rootless container: root's
// merge made a system npmrc root:<outside> 0640 readable to the namespace's
// group 65534).
//
// It asks nothing about the file itself. In the initial namespace every
// group has a number, so the answer is no. In a user namespace the overflow
// id is ambiguous: the namespace's own group of that number reads the same.
// The answer is yes for it, and the caller does not keep the group, which is
// narrower for a file that really has the namespace's own group and never
// wider. Where the id map cannot be read, the process may be in a user
// namespace, so the overflow id is treated the same way. Where the overflow
// id cannot be read either, the number an outside group reads as is not
// known, and the answer is yes for every group.
func GroupMayBeOutsideIDMap(gid uint32) bool {
	if identity, err := gidMapIsIdentity(); err == nil && identity {
		return false
	}
	og, err := overflowGID()
	return err != nil || gid == og
}

// isRemoteFS refuses known network and userspace filesystems (<linux/magic.h>)
// where a server, not the kernel, decides fchownat and could change the
// directory's group before sch refuses (EF2-6, decision 21). FUSE is refused
// whatever its mount options: default_permissions cannot be read from fstatfs.
// The Hatch VM's home is btrfs (FROM REPORTS, 2026-12-05 probe), so this does
// not refuse it.
func isRemoteFS(fd int) (bool, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return false, err
	}
	// Mask to uint32 so 32-bit architectures (where Statfs_t.Type is int32) do
	// not sign-extend 0xff534d42 / 0xfe534d42 (P1R1-10).
	return isRemoteFSMagic(uint32(st.Type)), nil
}

func isRemoteFSMagic(magic uint32) bool {
	switch magic {
	case 0x6969, // NFS_SUPER_MAGIC
		0xff534d42, // CIFS_SUPER_MAGIC
		0x517b,     // SMB_SUPER_MAGIC
		0xfe534d42, // SMB2_SUPER_MAGIC
		0x5346414f, // AFS_SUPER_MAGIC
		0x6b414653, // AFS_FS_MAGIC (in-kernel Linux kAFS)
		0x73757245, // CODA_SUPER_MAGIC
		0x00c36400, // CEPH_SUPER_MAGIC
		0x01021997, // V9FS_MAGIC (9p)
		0x564c,     // NCP_SUPER_MAGIC
		0x65735546: // FUSE_SUPER_MAGIC
		return true
	}
	return false
}

func statCtime(fd int) (int64, int64, bool) {
	if fd < 0 {
		return 0, 0, false
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, 0, false
	}
	return int64(st.Ctim.Sec), int64(st.Ctim.Nsec), true
}

// platformGroupOutsideIDMapReadOnly evaluates every non-mutating precondition
// of decision 17 (zero fchownat calls, zero ctime bump; decision 21).
func platformGroupOutsideIDMapReadOnly(fd int, info Info) bool {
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
	if gives, err := gidMapGives(og); err != nil || !gives {
		return false
	}
	// Before the kernel is asked anything about the directory: this process
	// holds no group that reads as the overflow id.
	own, err := ownGroups()
	if err != nil {
		return false
	}
	for _, g := range own {
		if g < 0 || uint64(g) == uint64(og) {
			return false
		}
	}
	if acl, err := dirHasACL(fd); err != nil || acl {
		return false
	}
	if remote, err := dirRemoteFS(fd); err != nil || remote {
		return false
	}
	return true
}

func platformGroupOutsideIDMap(fd int, info Info) bool {
	if !platformGroupOutsideIDMapReadOnly(fd, info) {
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
	buf := make([]byte, 16384) // an id map holds at most 340 lines of 33 bytes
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
	text, err := readGIDMapText()
	if err != nil {
		return false, err
	}
	return idMapIsIdentity(text)
}

// readGIDMapText is the text of this process's gid map, read from procfs.
func readGIDMapText() (string, error) {
	fd, err := unix.Open("/proc/self/gid_map", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	b, err := readProcFD(fd, "/proc/self/gid_map")
	return string(b), err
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

// readGIDMapGives reports whether this process's gid map gives id a number
// of its own (decision 17's precondition above).
func readGIDMapGives(id uint32) (bool, error) {
	text, err := readGIDMapText()
	if err != nil {
		return false, err
	}
	m, err := parseIDMap(text)
	if err != nil {
		return false, err
	}
	return idMapHas(m, uint64(id)), nil
}

// idRange is one line of an id map: this namespace's ids first to
// first+count-1 stand for the parent's lower to lower+count-1.
type idRange struct{ first, lower, count uint64 }

// maxIDMapLines is UID_GID_MAP_MAX_EXTENTS.
const maxIDMapLines = 340

// parseIDMap reads the text of /proc/self/gid_map, strictly: one to 340
// lines of three unsigned 32-bit numbers, each count at least one, no range
// past 2^32. Anything else is an error, not a map.
func parseIDMap(text string) ([]idRange, error) {
	if text == "" {
		return nil, fmt.Errorf("the id map is empty")
	}
	if !strings.HasSuffix(text, "\n") {
		return nil, fmt.Errorf("the id map does not end with a newline")
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) > maxIDMapLines {
		return nil, fmt.Errorf("the id map has %d lines, more than the kernel allows", len(lines))
	}
	out := make([]idRange, 0, len(lines))
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) != 3 {
			return nil, fmt.Errorf("id map line %d has %d fields, not 3", i+1, len(f))
		}
		var n [3]uint64
		for j, s := range f {
			v, err := strconv.ParseUint(s, 10, 32)
			if err != nil || s[0] == '+' {
				return nil, fmt.Errorf("id map line %d: %q is not an unsigned 32-bit number", i+1, s)
			}
			n[j] = v
		}
		if n[2] == 0 || n[0]+n[2] > 1<<32 || n[1]+n[2] > 1<<32 {
			return nil, fmt.Errorf("id map line %d: the range %d+%d is not one the kernel writes", i+1, n[0], n[2])
		}
		out = append(out, idRange{first: n[0], lower: n[1], count: n[2]})
	}
	return out, nil
}

// idMapHas: does the map give id a number in this namespace?
func idMapHas(m []idRange, id uint64) bool {
	for _, r := range m {
		if id >= r.first && id-r.first < r.count {
			return true
		}
	}
	return false
}

// onIdmappedMount is RootTool's mount question (trust.go, toolMount); a test
// may replace it.
var onIdmappedMount = readOnIdmappedMount

// readOnIdmappedMount reports whether what fd is open on sits on an idmapped
// mount: its mount id (statx STATX_MNT_ID, Linux 5.8) looked up in this
// process's mount table. fd pins the mount, so its id cannot pass to another
// mount meanwhile, and a mount is made idmapped only before it is attached;
// a mount the table no longer shows is an error.
func readOnIdmappedMount(fd int) (bool, error) {
	var stx unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &stx); err != nil {
		return false, err
	}
	if stx.Mask&unix.STATX_MNT_ID == 0 {
		return false, errors.New("the kernel gave no mount id (statx STATX_MNT_ID needs Linux 5.8)")
	}
	ms, err := mounttab.Read()
	if err != nil {
		return false, err
	}
	m, ok := mounttab.ByID(ms, stx.Mnt_id)
	if !ok {
		return false, fmt.Errorf("its mount (id %d) is not in this process's mount table", stx.Mnt_id)
	}
	return m.Idmapped, nil
}
