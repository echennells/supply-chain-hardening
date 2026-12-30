//go:build linux || darwin

// Package sys holds the system calls that the rest of sch makes, under the
// names and with the meaning they have on Linux and macOS. There each one is
// the kernel's own, from golang.org/x/sys/unix. On Windows (sys_windows.go)
// the same questions are asked through handles, owners and access lists, so
// that the walk (trust) and the writer (safefs) are one text for all three.
//
// The files that use it import it under the name unix.
package sys

import (
	"os"

	"golang.org/x/sys/unix"
)

type Stat_t = unix.Stat_t

const (
	O_RDONLY    = unix.O_RDONLY
	O_WRONLY    = unix.O_WRONLY
	O_RDWR      = unix.O_RDWR
	O_CREAT     = unix.O_CREAT
	O_EXCL      = unix.O_EXCL
	O_NOCTTY    = unix.O_NOCTTY
	O_NONBLOCK  = unix.O_NONBLOCK
	O_DIRECTORY = unix.O_DIRECTORY
	O_NOFOLLOW  = unix.O_NOFOLLOW
	O_CLOEXEC   = unix.O_CLOEXEC

	AT_SYMLINK_NOFOLLOW = unix.AT_SYMLINK_NOFOLLOW
	AT_REMOVEDIR        = unix.AT_REMOVEDIR
	AT_EACCESS          = unix.AT_EACCESS

	S_IFMT  = unix.S_IFMT
	S_IFREG = unix.S_IFREG
	S_IFDIR = unix.S_IFDIR
	S_IFLNK = unix.S_IFLNK
	S_IFCHR = unix.S_IFCHR

	X_OK = unix.X_OK
	W_OK = unix.W_OK

	F_DUPFD_CLOEXEC = unix.F_DUPFD_CLOEXEC

	LOCK_SH = unix.LOCK_SH
	LOCK_EX = unix.LOCK_EX
	LOCK_NB = unix.LOCK_NB

	EACCES      = unix.EACCES
	EBUSY       = unix.EBUSY
	EEXIST      = unix.EEXIST
	EINVAL      = unix.EINVAL
	EISDIR      = unix.EISDIR
	ELOOP       = unix.ELOOP
	ENOENT      = unix.ENOENT
	ENOTDIR     = unix.ENOTDIR
	ENOTSUP     = unix.ENOTSUP
	ENXIO       = unix.ENXIO
	ENOTEMPTY   = unix.ENOTEMPTY
	EPERM       = unix.EPERM
	EWOULDBLOCK = unix.EWOULDBLOCK
)

func Open(path string, flags int, mode uint32) (int, error) { return unix.Open(path, flags, mode) }

func Openat(dirfd int, name string, flags int, mode uint32) (int, error) {
	return unix.Openat(dirfd, name, flags, mode)
}

func Close(fd int) error { return unix.Close(fd) }

func Stat(path string, st *Stat_t) error { return unix.Stat(path, st) }

func Fstat(fd int, st *Stat_t) error { return unix.Fstat(fd, st) }

func Fstatat(dirfd int, name string, st *Stat_t, flags int) error {
	return unix.Fstatat(dirfd, name, st, flags)
}

func Readlinkat(dirfd int, name string, buf []byte) (int, error) {
	return unix.Readlinkat(dirfd, name, buf)
}

func Faccessat(dirfd int, name string, mode uint32, flags int) error {
	return unix.Faccessat(dirfd, name, mode, flags)
}

func Mkdirat(dirfd int, name string, mode uint32) error { return unix.Mkdirat(dirfd, name, mode) }

func Unlinkat(dirfd int, name string, flags int) error { return unix.Unlinkat(dirfd, name, flags) }

func Renameat(olddirfd int, oldname string, newdirfd int, newname string) error {
	return unix.Renameat(olddirfd, oldname, newdirfd, newname)
}

func Linkat(olddirfd int, oldname string, newdirfd int, newname string, flags int) error {
	return unix.Linkat(olddirfd, oldname, newdirfd, newname, flags)
}

func Fchmod(fd int, mode uint32) error { return unix.Fchmod(fd, mode) }

func Fchown(fd, uid, gid int) error { return unix.Fchown(fd, uid, gid) }

func Fsync(fd int) error { return unix.Fsync(fd) }

func Flock(fd, how int) error { return unix.Flock(fd, how) }

func FcntlInt(fd uintptr, cmd, arg int) (int, error) { return unix.FcntlInt(fd, cmd, arg) }

func Getgroups() ([]int, error) { return unix.Getgroups() }

func Geteuid() int { return os.Geteuid() }

func Getegid() int { return os.Getegid() }

// Native and FromNative translate a path between sch and the system. They are
// the same but on Windows.
func Native(p string) string { return p }

func FromNative(p string) string { return p }

// Text and JSONText are Native for each path in a text.
func Text(s string) string { return s }

func JSONText(s string) string { return s }
