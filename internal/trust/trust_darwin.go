//go:build darwin

package trust

import (
	"errors"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// walkDirFlags: macOS has no O_PATH; directories on the way are opened
// O_RDONLY, so a directory the caller may search but not list is refused.
const walkDirFlags = unix.O_RDONLY

// checkExecLeaf judges a regular executable inside a trusted directory
// descriptor. It tries O_RDONLY first (succeeding for root — keeping ACL
// checks — and for readable binaries like /usr/local/bin/sch). On macOS,
// execute-only binaries such as 04511 /usr/bin/sudo return EACCES to non-root
// callers even with O_EVTONLY (MEASURED on macos-15 CI, 2026-12-01). When
// O_RDONLY returns EACCES for a non-root caller under the root policy (curfd
// is already verified root-owned and non-writable by group/others from /, and
// platformJudge is a no-op for non-root), judge via fstatat on curfd, require
// the same device (macOS has no file-level bind mounts), and check nosuid on
// curfd.
func checkExecLeaf(curfd int, name, path string, p Policy) error {
	fd, err := unix.Openat(curfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err == nil {
		defer unix.Close(fd)
		got, err := statJudge(frame{fd: fd, path: path}, p)
		if err != nil {
			return err
		}
		if !got.IsRegular() {
			return refuse(path, "changed while being checked", got)
		}
		return checkExecFD(fd, path, got)
	}
	if !errors.Is(err, unix.EACCES) || os.Geteuid() == 0 || p.UID() >= 0 {
		return lookupError(path, err)
	}
	var dirSt, st unix.Stat_t
	if derr := unix.Fstat(curfd, &dirSt); derr != nil {
		return failed(path, "its directory cannot be examined", derr)
	}
	if serr := unix.Fstatat(curfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); serr != nil {
		return lookupError(path, serr)
	}
	got := StatInfo(&st)
	if err := p.Judge(path, got); err != nil {
		return err
	}
	if !got.IsRegular() {
		return refuse(path, "changed while being checked", got)
	}
	if uint64(st.Dev) != uint64(dirSt.Dev) {
		return refuse(path, "sits on a different filesystem from its directory", got)
	}
	return checkExecFD(curfd, path, got)
}

// sysFreadlink is freadlink(2): read a link through a descriptor on the link
// itself. xnu has it as syscall 551 from macOS 13 (xnu-8792) on; x/sys has no
// wrapper, so it is called as a trap.
const sysFreadlink = 551

func probeFreadlink() bool {
	release, err := unix.Sysctl("kern.osrelease")
	return err == nil && freadlinkSupported(release)
}

// freadlinkOK checks the kernel once: the trap is made only where the kernel
// has the syscall, so an older macOS refuses with a line rather than crashing.
var freadlinkOK = sync.OnceValue(probeFreadlink)

// readLinkFD opens the link itself (O_SYMLINK), fstats that descriptor and
// reads the target through it with freadlink(2), so the owner judged and the
// target read are the same inode. A kernel without freadlink (before macOS
// 13) is refused, never worked around by name. (read(2) on an O_SYMLINK
// descriptor fails with EPERM on APFS: MEASURED on macos-15 CI, 11-30.)
func readLinkFD(dirfd int, name, path string) (string, Info, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_SYMLINK|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", Info{}, lookupError(path, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", Info{}, failed(path, "cannot be examined", err)
	}
	info := StatInfo(&st)
	if !info.IsLink() {
		return "", info, refuse(path, "changed while being checked", info)
	}
	if !freadlinkOK() {
		return "", info, failed(path, "this macOS (before 13) cannot read a link through its descriptor; refusing", nil)
	}
	buf := make([]byte, maxLinkTarget+1)
	n, _, errno := syscall.Syscall(sysFreadlink, uintptr(fd), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		if errno == syscall.ENOSYS {
			return "", info, failed(path, "this macOS cannot read a link through its descriptor (freadlink, macOS 13+); refusing", errno)
		}
		return "", info, lookupError(path, errno)
	}
	return linkTarget(path, buf, int(n), info)
}

const filesecXattr = "com.apple.system.Security"

// platformJudge refuses a macOS extended ACL with an entry that permits
// anyone to write: the mode bits do not show it. Deny entries only take rights
// away and are accepted (home directories carry "everyone deny delete").
// The ACL is read from the com.apple.system.Security xattr, which only root
// can read (others get EPERM, xnu vfs_syscalls.c), so the check runs when this
// process is root. A non-root process says nothing about ACLs, although it
// could read them another way (fstat_extended, getattrlist; review 4's I4-a,
// unverified, left for the Mac QA): the user half's judgement of sudo and of
// the sch it hands sudo does not see an ACL; root-apply's own check does.
func platformJudge(fd int, path string, info Info) error {
	if os.Geteuid() != 0 {
		return nil
	}
	buf := make([]byte, 64<<10)
	n, err := unix.Fgetxattr(fd, filesecXattr, buf)
	switch {
	case errors.Is(err, unix.ENOATTR), errors.Is(err, unix.ENOTSUP):
		return nil
	case err != nil:
		return failed(path, "its ACL cannot be read", err)
	}
	permits, ok := aclPermitsWrite(buf[:n])
	if !ok {
		return refuse(path, "has an ACL that cannot be parsed (treated as writable by others)", info)
	}
	if permits {
		return refuse(path, "has an ACL that lets others write (treated as writable by others)", info)
	}
	return nil
}

// HasACL reports whether the file under fd has an extended ACL with any
// entry, allow or deny: a rewrite that sets only owner, group and mode drops
// it and changes who may read the file (S3C2R2-4). Like platformJudge it reads
// com.apple.system.Security, which only root can: a non-root process reports
// no ACL, so the user half does not see one on a Mac (a known limit).
func HasACL(fd int) (bool, error) {
	if os.Geteuid() != 0 {
		return false, nil
	}
	buf := make([]byte, 64<<10)
	n, err := unix.Fgetxattr(fd, filesecXattr, buf)
	switch {
	case errors.Is(err, unix.ENOATTR), errors.Is(err, unix.ENOTSUP):
		return false, nil
	case err != nil:
		return false, err
	}
	entries, ok := aclEntries(buf[:n])
	return !ok || entries > 0, nil
}

// DirHasACL reports whether the directory under fd has an ACL (P2D1-4). On
// macOS that is HasACL: there are no POSIX default ACLs, and an inheritable
// entry is an entry of the same ACL.
func DirHasACL(fd int) (bool, error) { return HasACL(fd) }

// HasDefaultACL reports false on macOS: POSIX default ACLs are Linux-only.
// APFS inheritable ACLs live in com.apple.system.Security (root-readable only;
// non-root user-half inspection remains a documented known limit).
func HasDefaultACL(fd int) (bool, error) { return false, nil }

// onNosuidMount reports whether the file under fd is on a filesystem mounted
// nosuid (every user mount is).
func onNosuidMount(fd int) (bool, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return false, err
	}
	return st.Flags&unix.MNT_NOSUID != 0, nil
}

// platformGroupOutsideIDMap: macOS has no user namespaces, so no group is
// outside an id map (decision 17 is Linux only).
func platformGroupOutsideIDMapReadOnly(fd int, info Info) bool { return false }

func platformGroupOutsideIDMap(fd int, info Info) bool { return false }

func statCtime(fd int) (int64, int64, bool) { return 0, 0, false }

// GroupMayBeOutsideIDMap: no user namespaces here, so every group number
// stands for the group it names.
func GroupMayBeOutsideIDMap(gid uint32) bool { return false }
