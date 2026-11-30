//go:build darwin

package trust

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// walkDirFlags: macOS has no O_PATH; directories on the way are opened
// O_RDONLY, so a directory the caller may search but not list is refused.
const walkDirFlags = unix.O_RDONLY

// readLinkFD opens the link itself (O_SYMLINK), fstats that descriptor and
// reads the target with read(2) on it, so the owner judged and the target
// read are the same inode. A filesystem where that read fails is refused,
// never worked around by name.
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
	buf := make([]byte, maxLinkTarget+1)
	n := 0
	for n < len(buf) {
		m, err := unix.Read(fd, buf[n:])
		if err != nil {
			return "", info, failed(path, "this filesystem cannot read a link through its descriptor; refusing", err)
		}
		if m == 0 {
			break
		}
		n += m
	}
	return linkTarget(path, buf, n, info)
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
