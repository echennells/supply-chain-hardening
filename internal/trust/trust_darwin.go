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

// execStatFlags opens a regular file for metadata only (no read permission
// required), so a non-root caller can trust-check an execute-only binary such
// as macOS's 04511 /usr/bin/sudo.
const execStatFlags = unix.O_EVTONLY | unix.O_NONBLOCK

// sysFreadlink is freadlink(2): read a link through a descriptor on the link
// itself. xnu has it as syscall 551 from macOS 13 (xnu-8792) on; x/sys has no
// wrapper, so it is called as a trap.
const sysFreadlink = 551

// freadlinkOK checks the kernel once: the trap is made only where the kernel
// has the syscall, so an older macOS refuses with a line rather than crashing.
var freadlinkOK = sync.OnceValue(func() bool {
	release, err := unix.Sysctl("kern.osrelease")
	return err == nil && freadlinkSupported(release)
})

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
// Only root can read the ACL (others get EPERM, xnu vfs_syscalls.c), so the
// check runs when this process is root; a non-root process cannot see ACLs
// and says nothing about them.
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

// onNosuidMount reports whether the file under fd is on a filesystem mounted
// nosuid (every user mount is).
func onNosuidMount(fd int) (bool, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return false, err
	}
	return st.Flags&unix.MNT_NOSUID != 0, nil
}
