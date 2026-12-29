//go:build linux

package trust

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// walkDirFlags opens directories on the way for walking only: O_PATH needs
// search permission, not read permission, as the kernel's own lookup does.
// The directory a lookup returns is reopened O_RDONLY.
const walkDirFlags = unix.O_PATH

// checkExecLeaf judges a regular executable inside a trusted directory
// descriptor using O_PATH (no read permission required, so a non-root caller
// can verify execute-only binaries such as 04111 /usr/bin/sudo).
func checkExecLeaf(curfd int, name, path string, p Policy) error {
	fd, err := unix.Openat(curfd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return lookupError(path, err)
	}
	defer unix.Close(fd)
	// O_PATH cannot read ACLs. Only the private-group write exception
	// needs a readable descriptor. Judge it and require the same inode.
	var original Info
	if p.upgGID >= 0 {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return failed(path, "cannot be examined", err)
		}
		original = StatInfo(&st)
		if original.IsRegular() && p.needsGroupACL(original) {
			rd, err := unix.Openat(curfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
			if err != nil {
				return lookupError(path, err)
			}
			defer unix.Close(rd)
			fd = rd
		}
	}
	got, err := statJudge(frame{fd: fd, path: path}, p)
	if err != nil {
		return err
	}
	if p.upgGID >= 0 && !got.SameFile(original) {
		return refuse(path, "changed while being checked", got)
	}
	if !got.IsRegular() {
		return refuse(path, "changed while being checked", got)
	}
	return checkExecFD(fd, path, got)
}

// readLinkFD opens the link itself (O_PATH|O_NOFOLLOW), fstats that
// descriptor and reads the target through it (readlinkat with an empty
// path), so the owner judged and the target read are the same inode. A
// kernel without this (before 2.6.39) is refused, never worked around by name.
func readLinkFD(dirfd int, name, path string) (string, Info, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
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
	n, err := unix.Readlinkat(fd, "", buf)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EINVAL) {
			return "", info, failed(path, "this kernel cannot read a link through its descriptor; refusing", err)
		}
		return "", info, lookupError(path, err)
	}
	return linkTarget(path, buf, n, info)
}

func (p Policy) needsGroupACL(info Info) bool {
	return p.upgGID >= 0 && uint64(info.GID) == uint64(p.upgGID) && info.Mode&0o020 != 0
}

// With a POSIX access ACL, the apparent group bits describe the mask.
// They can permit a named user to write even when the group is private.
// Keep accepting ordinary group write when there is no access ACL.
func (p Policy) platformJudge(fd int, path string, info Info) error {
	if !p.needsGroupACL(info) {
		return nil
	}
	if info.IsDir() {
		rd, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return failed(path, "cannot check private group access", err)
		}
		defer unix.Close(rd)
		fd = rd
	}
	acl, err := HasACL(fd)
	if err != nil {
		return failed(path, "cannot check private group access", err)
	}
	if acl {
		return refuse(path, "group write with a POSIX access ACL", info)
	}
	return nil
}

// HasACL reports whether the file under fd has a POSIX access ACL. Linux
// stores one only when it grants more than the mode bits show (the group bits
// are then its mask), so a rewrite that sets only owner, group and mode would
// change who may read the file (S3C2R2-4).
func HasACL(fd int) (bool, error) {
	_, err := unix.Fgetxattr(fd, "system.posix_acl_access", nil)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.EOPNOTSUPP):
		return false, nil
	}
	return false, err
}

// DirHasACL reports whether the directory under fd, a handle the trust walk
// returned, has a POSIX ACL, access or default (P2D1-4: decision 28 counts a
// file under one as private). It asks through a descriptor it opens on the
// directory itself, readable, so it works whatever fd was opened with.
func DirHasACL(fd int) (bool, error) { return readDirACL(fd) }

// HasDefaultACL reports whether the directory under fd has a POSIX default
// ACL, which every entry created inside it inherits (S3C2R3-2). fd must be a
// readable directory descriptor (as returned by Resolver.OpenDir).
func HasDefaultACL(fd int) (bool, error) {
	return hasDefaultACL(fd)
}

// hasDefaultACL reports whether the directory under fd has a POSIX default
// ACL, which every entry made in it inherits.
func hasDefaultACL(fd int) (bool, error) {
	_, err := unix.Fgetxattr(fd, "system.posix_acl_default", nil)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.EOPNOTSUPP):
		return false, nil
	}
	return false, err
}

// onNosuidMount reports whether the file under fd is on a filesystem mounted
// nosuid. Every mount an unprivileged user can make (udisks, fstab "user")
// carries nosuid.
func onNosuidMount(fd int) (bool, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return false, err
	}
	return st.Flags&unix.ST_NOSUID != 0, nil
}

// mountInfo is the kernel's list of mounts, read below the resolver's root.
func mountInfo(rootfd int) string {
	fd, err := unix.Openat(rootfd, "proc/self/mountinfo", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return ""
	}
	f := os.NewFile(uintptr(fd), "mountinfo")
	defer f.Close()
	text, _ := io.ReadAll(io.LimitReader(f, 16<<20))
	return string(text)
}
