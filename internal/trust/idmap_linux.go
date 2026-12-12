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

// Decision 40: for a tool root runs as the caller of --home-only, its
// interpreter and the directories on the way (RootTool), a component owned by
// an id outside the id map of the user namespace sch runs in counts as root's.
// No process in the namespace can hold that id, so none can write the
// component as its owner; root's own capabilities do not reach it either (the
// kernel grants them only over ids the namespace maps). That is the shape of
// the Hatch VM's image, whose tools read as owned by nobody.
//
// The test is positive, in the style of decision 17's, and every part must
// hold:
//   - this process is root, and is in a user namespace: /proc/self/uid_map is
//     not the identity map;
//   - fstat shows the owner as the kernel's overflow uid
//     (/proc/sys/kernel/overflowuid), which is how an id outside the map
//     reads, and the group as a number other than the overflow gid. The
//     kernel refuses the question below when the owner OR the group is
//     outside the map, so with both reading as the overflow id a refusal
//     would not say which one it was (MEASURED: a file of the namespace's own
//     uid 65534 with a group outside the map is refused alike);
//   - none of this process's own ids (real, effective and saved uid; real,
//     effective and saved gid, supplementary groups) reads as the overflow id;
//   - not setuid or setgid (the control below would then try to clear the
//     bit), no POSIX ACL (a directory's access or default one, a file's
//     access one), not on a network or userspace filesystem
//     (isRemoteFSMagic: there a server answers), not immutable or
//     append-only (statx; the kernel refuses an owner change on such a file
//     whoever owns it);
//   - the command may ask the kernel (not preflight, verify or --dry-run:
//     decision 21);
//   - the kernel refuses, with EPERM, to set on it the owner it reads as. For
//     the namespace's own uid 65534 that call names the owner it already has
//     and succeeds (root has CAP_CHOWN over it); for an id outside the map
//     root has no capability over the inode and is not its owner;
//   - CONTROL: the kernel accepts a change of nothing (owner and group -1).
//     So the refusal is about the owner, not the mount (read-only: EROFS to
//     both), the filesystem or a filter that refuses every chown.
//
// Anything else refuses, and so does any part that cannot be read.
//
// MEASURED 2026-12-12 as root of a user namespace mapping 0..65534 to
// 1..65535 (localhost/sch-v220-privsep:pinned, rootless podman): owner
// outside and group inside: EPERM, then the control succeeds; both outside:
// EPERM; the namespace's own nobody with its group inside: the owner change
// succeeds; with its group outside: EPERM; a setuid file: EPERM to the
// control too; every one of them on a read-only bind: EROFS to both.
//
// What it cannot see: who owns the id outside the namespace. Whoever does
// can change the file from there, with or without sch, as decision 17's
// residual says of the group.
//
// Side effect: the control succeeds, changes no owner or group, and moves the
// component's ctime; on an overlay it copies the file up first.

// More hooks a test may replace.
var (
	uidMapIsIdentity  = readUIDMapIsIdentity
	overflowUID       = readOverflowUID
	ownIDs            = readOwnIDs
	immutableOrAppend = readImmutableOrAppend
	fileHasACL        = HasACL
	setOwnerTo        = fchownOwner
	setNothing        = fchownNothing
)

// readOwnIDs is every uid and gid this process acts with.
func readOwnIDs() (uids, gids []int, err error) {
	ru, eu, su := unix.Getresuid()
	rg, eg, sg := unix.Getresgid()
	gs, err := unix.Getgroups()
	if err != nil {
		return nil, nil, err
	}
	return []int{ru, eu, su}, append(gs, rg, eg, sg), nil
}

func readImmutableOrAppend(fd int) (bool, error) {
	var stx unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, 0, &stx); err != nil {
		return false, err
	}
	return stx.Attributes&(unix.STATX_ATTR_IMMUTABLE|unix.STATX_ATTR_APPEND) != 0, nil
}

// fchownOwner asks the kernel to set uid as the owner of what fd is open on
// (the walk's own descriptor, or one on a link itself), the group left alone.
func fchownOwner(fd int, uid uint32) error {
	return unix.Fchownat(fd, "", int(uid), -1, unix.AT_EMPTY_PATH)
}

// fchownNothing is the control: the same call, changing nothing.
func fchownNothing(fd int) error {
	return unix.Fchownat(fd, "", -1, -1, unix.AT_EMPTY_PATH)
}

func platformOwnerOutsideIDMap(fd int, info Info, isLink, readOnly bool) (bool, string) {
	if idmapEUID() != 0 {
		return false, ""
	}
	// The two that touch nothing come first: on a host that is not in a user
	// namespace this ends at the first, with the plain refusal.
	identity, err := uidMapIsIdentity()
	if err != nil || identity {
		return false, ""
	}
	ou, err := overflowUID()
	if err != nil || info.UID != ou {
		return false, ""
	}
	const head = "its owner reads as the overflow id, which an id outside this user namespace does, and so does the namespace's own uid %d; root counts it as root's only when the kernel confirms the first (decision 40), and here "
	no := func(why string) (bool, string) { return false, fmt.Sprintf(head, ou) + why }
	og, err := overflowGID()
	if err != nil {
		return no("the overflow gid cannot be read")
	}
	if info.GID == og {
		return no("its group reads as the overflow id too, so the kernel's refusal would not say that the owner is the one outside")
	}
	uids, gids, err := ownIDs()
	if err != nil {
		return no("this process's own ids cannot be read")
	}
	for _, u := range uids {
		if u < 0 || uint64(u) == uint64(ou) {
			return no("this process's own uid reads as the overflow id")
		}
	}
	for _, g := range gids {
		if g < 0 || uint64(g) == uint64(og) {
			return no("one of this process's own groups reads as the overflow id")
		}
	}
	if !isLink && info.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
		return no("it is setuid or setgid")
	}
	switch {
	case isLink:
	case info.IsDir():
		if acl, err := dirHasACL(fd); err != nil || acl {
			return no("it has an ACL, or its ACL cannot be read")
		}
	default:
		if acl, err := fileHasACL(fd); err != nil || acl {
			return no("it has an ACL, or its ACL cannot be read")
		}
	}
	if remote, err := dirRemoteFS(fd); err != nil || remote {
		return no("it is on a network or userspace filesystem (NFS, CIFS, FUSE and the like), where a server answers the kernel's question, or its filesystem cannot be read")
	}
	if fixed, err := immutableOrAppend(fd); err != nil || fixed {
		return no("it is immutable or append-only, or its attributes cannot be read")
	}
	if readOnly {
		return no("this command is read-only and does not ask the kernel (decision 21); sch apply --home-only does")
	}
	switch err := setOwnerTo(fd, ou); {
	case errors.Is(err, unix.EPERM):
	case errors.Is(err, unix.EROFS):
		return no("it is on a read-only mount, where the kernel refuses every ownership change before it looks at the owner (EROFS), so it cannot be asked")
	case err == nil:
		return no(fmt.Sprintf("the kernel let root set that owner, so it is the namespace's own uid %d", ou))
	default:
		return no(fmt.Sprintf("the kernel answered %v, not EPERM, when asked to set that owner", err))
	}
	if err := setNothing(fd); err != nil {
		return no(fmt.Sprintf("CONTROL: the kernel refused even a change of nothing (%v), so its refusal says nothing about the owner", err))
	}
	return true, ""
}

func readUIDMapIsIdentity() (bool, error) {
	fd, err := unix.Open("/proc/self/uid_map", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	b, err := readProcFD(fd, "/proc/self/uid_map")
	if err != nil {
		return false, err
	}
	return idMapIsIdentity(string(b))
}

func readOverflowUID() (uint32, error) {
	fd, err := unix.Open("/proc/sys/kernel/overflowuid", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	b, err := readProcFD(fd, "/proc/sys/kernel/overflowuid")
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32)
	return uint32(n), err
}

// linkOwnerOutside is checkOwnerOutside for a link: the link itself is
// opened again (O_PATH|O_NOFOLLOW), and must be the inode readLinkFD judged.
func (r *Resolver) linkOwnerOutside(dirfd int, name, path string, linfo Info, p Policy) (bool, string) {
	if !p.ownerOutside {
		return false, ""
	}
	fd, err := unix.Openat(dirfd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, ""
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, ""
	}
	if got := StatInfo(&st); !got.IsLink() || !got.SameFile(linfo) || got.UID != linfo.UID {
		return false, "it changed while being checked"
	}
	return r.checkOwnerOutside(fd, path, linfo, p, true)
}
