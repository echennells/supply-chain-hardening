//go:build darwin

package trust

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// walkDirFlags: macOS has no O_PATH; directories on the way are opened
// O_RDONLY, so a directory the caller may search but not list is refused.
const walkDirFlags = unix.O_RDONLY

// oExec is O_EXEC (sys/fcntl.h, macOS 13 and later): open a file for
// execution only. golang.org/x/sys has no constant for it.
const oExec = 0x40000000

// oExecOK says whether this kernel has O_EXEC. It came with macOS 13 (Darwin
// 22, xnu-8792), as freadlink did, so it is the same release check. On macOS
// 12 (xnu-8020) open(2) does not reject the unknown bit and opens O_RDONLY
// (review 1 of 2d-macos-acl, MAC1-3, read in the xnu-8020.140.41 source; no
// macOS 12 runner, so NOT MEASURED). A variable so a test can take it away.
var oExecOK = func() bool { return freadlinkOK() }

// checkExecLeaf judges a regular executable inside a trusted directory
// descriptor through a descriptor on the file itself. It opens O_RDONLY
// first (root, and readable binaries like /usr/local/bin/sch). An
// execute-only binary such as 04511 /usr/bin/sudo returns EACCES to anyone
// else (MEASURED on macos-15 CI, 2026-12-01, also with O_EVTONLY); under the
// root policy that caller then opens it O_EXEC, for execution only, which it
// may do (MEASURED on macos-15, arm64 and Intel, for /usr/bin/sudo, run
// 48431242277), and the descriptor is judged as any other: owner, mode, ACL,
// nosuid. Before 2d-macos-acl this caller judged an fstatat result and saw no
// ACL. What it can open neither way is judged by unopenable. A macOS without
// O_EXEC (before 13) cannot read such a binary's ACL at all, so it is refused
// there: it may be one the caller can run, such as sudo (MAC1-3).
func checkExecLeaf(curfd int, name, path string, p Policy) error {
	const flags = unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY
	fd, err := unix.Openat(curfd, name, unix.O_RDONLY|flags, 0)
	if errors.Is(err, unix.EACCES) && os.Geteuid() != 0 && p.UID() < 0 {
		if !oExecOK() {
			return failed(path, "cannot be opened by this account, and this macOS (before 13) has no O_EXEC to open it for execution and read its ACL; refusing", err)
		}
		if fd, err = unix.Openat(curfd, name, oExec|flags, 0); errors.Is(err, unix.EACCES) {
			return unopenable(curfd, name, path, p)
		}
	}
	if err != nil {
		return lookupError(path, err)
	}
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

// unopenable judges, under the root policy, an executable that a caller other
// than root can open neither O_RDONLY nor O_EXEC on a macOS that has O_EXEC
// (13 and later): one the caller may not execute (0100, which only root may
// run, or one whose ACL denies it execute; O_EXEC and execve need the same
// right). As before 2d-macos-acl it goes by fstatat on curfd (already
// verified root-owned and not writable by group or others from /), requires
// the same device (macOS has no file-level bind mounts), and checks nosuid on
// curfd; it does not see the file's ACL. The caller cannot run such a file
// itself. Root, once started, judges the sch binary it was handed, ACL
// included, but never the sudo that started it (MAC1-7): sudo (04511) is
// judged by its caller, through its O_EXEC descriptor in checkExecLeaf.
func unopenable(curfd int, name, path string, p Policy) error {
	var dirSt, st unix.Stat_t
	if err := unix.Fstat(curfd, &dirSt); err != nil {
		return failed(path, "its directory cannot be examined", err)
	}
	if err := unix.Fstatat(curfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return lookupError(path, err)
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

// sysFgetattrlist is fgetattrlist(2), syscall 228 (xnu, since macOS 10.6).
// golang.org/x/sys has no wrapper for it, so like freadlink it is trapped
// directly.
const sysFgetattrlist = 228

// aclBufSize holds a reply with the largest ACL xnu keeps (128 entries of 24
// bytes, KAUTH_ACL_MAX_ENTRIES) many times over.
const aclBufSize = 16 << 10

// aclOf returns the ACL (a kauth_filesec, in the host's byte order) of the
// file under fd, nil when it has none. It asks fgetattrlist(2) for
// ATTR_CMN_EXTENDED_SECURITY, which the kernel answers for any caller that
// may stat the file. The com.apple.system.Security xattr that holds the same
// ACL on disk answers EPERM to everyone but root, so before 2d-macos-acl a
// process other than root saw no ACL at all; fgetattrlist gave the runner
// account the same entries, flags and rights as root's xattr read, on arm64
// and Intel (MEASURED on macos-15, runs 48429699934 and 48431242277).
// ATTR_CMN_RETURNED_ATTRS says whether the kernel returned an ACL;
// FSOPT_PACK_INVAL_ATTRS keeps the reply's layout fixed when it did not.
func aclOf(fd int) ([]byte, error) {
	al := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_RETURNED_ATTRS | unix.ATTR_CMN_EXTENDED_SECURITY}
	buf := make([]byte, aclBufSize)
	_, _, errno := syscall.Syscall6(sysFgetattrlist, uintptr(fd), uintptr(unsafe.Pointer(&al)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), unix.FSOPT_PACK_INVAL_ATTRS, 0)
	if errno != 0 {
		return nil, errno
	}
	return replyACL(buf)
}

// readACL is aclOf where a filesystem that has no ACLs (ENOTSUP) counts as
// none, as it did for root's xattr read.
func readACL(fd int) ([]byte, error) {
	b, err := aclOf(fd)
	if errors.Is(err, unix.ENOTSUP) {
		return nil, nil
	}
	return b, err
}

// platformJudge refuses a macOS extended ACL with an entry that permits
// anyone to write: the mode bits do not show it. Deny entries only take rights
// away and are accepted (home directories carry "everyone deny delete").
// It judges for every caller (aclOf): the user half's walk of its own files,
// and its check of sudo and of the sch it hands sudo, as root-apply's.
func platformJudge(fd int, path string, info Info) error {
	b, err := readACL(fd)
	if err != nil {
		return failed(path, "its ACL cannot be read", err)
	}
	if b == nil {
		return nil
	}
	at, ok := aclFirstWrite(b)
	if !ok {
		return refuse(path, "has an ACL that cannot be parsed (treated as writable by others); see it with: ls -led "+ShellWord(path), info)
	}
	if at >= 0 {
		// MAC2-4: the entry as ls -le numbers it, and the command that removes
		// it, as every other ACL refusal gives them. An only_inherit entry is
		// refused here too, though it does not apply to this directory itself.
		return refuse(path, fmt.Sprintf("has an ACL that lets others write (treated as writable by others): entry %d allows a write or security right; "+
			"see it with: ls -led %s; remove that entry with: %schmod -a# %d %s", at, ShellWord(path), sudoFor(info), at, ShellWord(path)), info)
	}
	return nil
}

// sudoFor is "sudo " when the person reading a refusal needs it to change
// what info describes: it is not theirs, or root (run through sudo) is the
// one that judged it.
func sudoFor(info Info) string {
	if euid := os.Geteuid(); euid == 0 || uint64(info.UID) != uint64(euid) {
		return "sudo "
	}
	return ""
}

// HasACL reports whether the file under fd has an extended ACL with any
// entry, allow or deny: a rewrite that sets only owner, group and mode drops
// it and changes who may read the file (S3C2R2-4). Any caller sees it (aclOf).
func HasACL(fd int) (bool, error) {
	b, err := readACL(fd)
	if err != nil || b == nil {
		return false, err
	}
	entries, ok := aclEntries(b)
	return !ok || entries > 0, nil
}

// DirHasACL reports whether the directory under fd has an ACL (P2D1-4). On
// macOS that is HasACL: there are no POSIX default ACLs, and an inheritable
// entry is an entry of the same ACL.
func DirHasACL(fd int) (bool, error) { return HasACL(fd) }

// HasDefaultACL reports whether the directory under fd has an ACL entry that
// every file made in it inherits (file_inherit), allow or deny: the macOS
// counterpart of a POSIX default ACL (S3C2R3-2; XR1-5: a stub said no, even to
// root). The mode bits do not mask an inherited entry: a new 0600 file in a
// directory with "allow read,file_inherit" was readable by that entry's
// account, also after fchmod (MEASURED on macos-15, run 48429699934).
// Unparseable counts as yes. What such an entry means for a file sch writes
// depends on that file's mode (decision 31), so safefs asks NewFileACL and
// FileACL instead.
func HasDefaultACL(fd int) (bool, error) {
	b, err := readACL(fd)
	if err != nil || b == nil {
		return false, err
	}
	inherits, ok := aclInherits(b)
	return !ok || inherits, nil
}

// FileACL applies decision 31 to the ACL of the file under fd, as a file of
// mode perm: whether an entry lets anyone in further than the mode shows, and
// the deciding entry's index in that ACL (what ls -le numbers and chmod -a#
// takes; -1 when none decides). A file with no ACL is ACLFine. For a file
// safefs has just made, every entry is one it inherited.
func FileACL(fd int, perm uint32) (ACLWhy, int, error) {
	b, err := readACL(fd)
	if err != nil || b == nil {
		return ACLFine, -1, err
	}
	why, i := aclJudgeFile(b, perm)
	return why, i, nil
}

// NewFileACL applies decision 31 to the entries a new file of mode perm made
// in the directory under dirfd would inherit (its file_inherit entries), with
// the deciding entry's index in the directory's ACL. It is what a dry run
// asks before the write that judges the new file itself (FileACL).
func NewFileACL(dirfd int, perm uint32) (ACLWhy, int, error) {
	return NewFileACLBelow(dirfd, perm, 0)
}

// NewDirACLBelow judges the entries a new directory levels new directories
// below the directory under dirfd (0: in it) would take: ACLWrites when one
// allows a right beyond reading, with its index in that directory's ACL.
func NewDirACLBelow(dirfd int, levels int) (ACLWhy, int, error) {
	b, err := readACL(dirfd)
	if err != nil || b == nil {
		return ACLFine, -1, err
	}
	why, i := aclJudgeNewDirBelow(b, levels)
	return why, i, nil
}

// NewFileACLBelow is NewFileACL for a new file levels new directories below
// the directory under dirfd (a run that makes those directories first).
func NewFileACLBelow(dirfd int, perm uint32, levels int) (ACLWhy, int, error) {
	b, err := readACL(dirfd)
	if err != nil || b == nil {
		return ACLFine, -1, err
	}
	why, i := aclJudgeNewFileBelow(b, perm, levels)
	return why, i, nil
}

// ACLKept reports whether a rewrite of the file of mode perm under fd, which
// safefs makes as a new file in the directory under dirfd, keeps who may read
// it (aclKept): the file has no entries, or exactly the entries a new file
// there inherits (MAC1-2: a file that inherited deny entries is rewritten with
// the same ones), or only read grants while its mode lets everyone read. An
// ACL that cannot be parsed is an error.
func ACLKept(fd, dirfd int, perm uint32) (bool, error) {
	b, err := readACL(fd)
	if err != nil || b == nil {
		return b == nil && err == nil, err
	}
	if n, ok := aclEntries(b); ok && n == 0 {
		return true, nil
	}
	d, err := readACL(dirfd)
	if err != nil {
		return false, err
	}
	kept, ok := aclKept(b, d, perm)
	if !ok {
		return false, errors.New("an ACL cannot be parsed")
	}
	return kept, nil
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

// rootToolJudge: macOS has no user namespaces, so no owner or group is
// outside an id map (decision 44 is Linux only): on a Mac, root runs only
// root-owned tools, and Judge's refusal stands.
func rootToolJudge(fd int, path string, info Info) error {
	return Root().Judge(path, info)
}

func (r *Resolver) linkOwnerOutside(dirfd int, name, path string, linfo Info, p Policy) (bool, string) {
	return false, ""
}

// groupBitsAreMask: a macOS ACL is not a mask over the group bits.
func groupBitsAreMask(fd int, info Info) bool { return false }

// platformGroupOutsideIDMap: macOS has no user namespaces, so no group is
// outside an id map (decision 17 is Linux only).
func platformGroupOutsideIDMapReadOnly(fd int, info Info) bool { return false }

func platformGroupOutsideIDMap(fd int, info Info) bool { return false }

func statCtime(fd int) (int64, int64, bool) { return 0, 0, false }

// GroupMayBeOutsideIDMap: no user namespaces here, so every group number
// stands for the group it names.
func GroupMayBeOutsideIDMap(gid uint32) bool { return false }
