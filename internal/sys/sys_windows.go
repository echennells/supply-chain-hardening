// Package sys on Windows: the calls of sys_unix.go, made of handles, owners
// and access lists.
//
// Paths. Inside sch a path is written with slashes and starts with the
// letter of its drive, as in Git Bash but in upper case: C:\Users\ann is
// /C/Users/ann. "/" is a folder that does not exist as such: its entries are
// the drives. Native and FromNative translate at the edges.
//
// Owners and modes. Fstat says in the terms of Unix what the owner and the
// access list of a file mean:
//
//   - uid 0 is the system: SYSTEM, the Administrators group, TrustedInstaller.
//     An administrator can change everything, as root can. The top of a drive
//     that belongs to NETWORK SERVICE counts too: Windows formats a drive as
//     this account (Format-Volume, MEASURED).
//   - uid Self is the account that runs sch. A file of the Administrators
//     group is its own where it is a member: Windows gives that group what a
//     member makes in a window opened as administrator.
//   - uid Other is any other account.
//   - The bits for group and others say what an account may do that is none of
//     the first two. 0002 is set where one may change the entry or what is
//     below it. A folder in which others may only add entries (C:\ and
//     C:\ProgramData are such) has the sticky bit too, as /tmp has.
//
// A deny entry is not counted, so the answer can only be too strict.
package sys

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	Self  = 1000
	Other = 65534
	// NoOwners is the owner of all on a drive that keeps none, such as FAT32 and exFAT.
	NoOwners = 65533
)

// Root is the descriptor of "/". Handles are multiples of four.
const Root = 0x7ffffff1

type Stat_t struct {
	Mode  uint32
	Uid   uint32
	Gid   uint32
	Nlink uint64
	Dev   uint64
	Ino   uint64
	Size  int64
	Mtim  Timespec
}

// Timespec stays zero: only the wrappers ask for a time, and Windows has none.
type Timespec struct{}

func (Timespec) Nano() int64 { return 0 }

const (
	O_RDONLY    = 0
	O_WRONLY    = 0x1
	O_RDWR      = 0x2
	O_CREAT     = 0x40
	O_EXCL      = 0x80
	O_NOCTTY    = 0x100
	O_NONBLOCK  = 0x800
	O_DIRECTORY = 0x10000
	O_NOFOLLOW  = 0x20000
	O_CLOEXEC   = 0x80000
	O_ENCRYPTED = 0x1000000 // only here: a new file is encrypted for the account (EFS)
	O_PATH      = 0x200000

	AT_SYMLINK_NOFOLLOW = 0x100
	AT_REMOVEDIR        = 0x200
	AT_EACCESS          = 0x200

	S_IFMT  = 0o170000
	S_IFREG = 0o100000
	S_IFDIR = 0o040000
	S_IFLNK = 0o120000
	S_IFCHR = 0o020000
	S_IFIFO = 0o010000

	X_OK = 1
	W_OK = 2

	F_DUPFD_CLOEXEC = 1030

	LOCK_SH = 1
	LOCK_EX = 2
	LOCK_NB = 4

	EACCES      = syscall.EACCES
	EBUSY       = syscall.EBUSY
	EEXIST      = syscall.EEXIST
	EINVAL      = syscall.EINVAL
	EISDIR      = syscall.EISDIR
	ELOOP       = syscall.ELOOP
	ENOENT      = syscall.ENOENT
	ENOTDIR     = syscall.ENOTDIR
	ENOTEMPTY   = syscall.ENOTEMPTY
	ENOTSUP     = syscall.ENOTSUP
	ENXIO       = syscall.ENXIO
	EPERM       = syscall.EPERM
	EWOULDBLOCK = syscall.EWOULDBLOCK
)

// Error is a system error under its Unix number, with the text of Windows.
type Error struct {
	Errno syscall.Errno
	Text  string
}

func (e *Error) Error() string { return e.Text }

func (e *Error) Is(target error) bool {
	switch target {
	case fs.ErrNotExist:
		return e.Errno == ENOENT
	case fs.ErrExist:
		return e.Errno == EEXIST
	case fs.ErrPermission:
		return e.Errno == EACCES || e.Errno == EPERM
	}
	return target == error(e.Errno)
}

func fail(errno syscall.Errno, text string) error { return &Error{errno, text} }

// errHeld is under the number of EACCES: another program has the file open and
// does not let it be renamed or deleted.
var errHeld = &Error{EACCES, "another program has the file or its folder open"}

// again tries for two seconds to get by a program that has a file open for a
// moment, as a virus scanner has each new one.
func again(do func() error) error {
	for n := 0; ; n++ {
		err := do()
		if n == 40 || err != errHeld {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// asUnix gives an error of Windows the number that the same failure has on
// Unix. One that has none keeps its own.
func asUnix(err error) error {
	if err == nil {
		return nil
	}
	var win syscall.Errno
	var status windows.NTStatus
	if errors.As(err, &status) {
		win = status.Errno()
	} else if !errors.As(err, &win) {
		return err
	}
	number := win
	switch win {
	case windows.ERROR_SHARING_VIOLATION:
		return errHeld
	case windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND, windows.ERROR_DELETE_PENDING:
		number = ENOENT
	case windows.ERROR_ALREADY_EXISTS, windows.ERROR_FILE_EXISTS:
		number = EEXIST
	case windows.ERROR_ACCESS_DENIED, windows.ERROR_PRIVILEGE_NOT_HELD:
		number = EACCES
	case windows.ERROR_DIRECTORY:
		number = ENOTDIR
	case windows.ERROR_DIR_NOT_EMPTY:
		number = ENOTEMPTY
	case windows.ERROR_INVALID_NAME, windows.ERROR_BAD_PATHNAME:
		number = EINVAL
	case windows.ERROR_BAD_NETPATH, windows.ERROR_BAD_NET_NAME, windows.ERROR_NETNAME_DELETED, windows.ERROR_DEV_NOT_EXIST, windows.ERROR_UNEXP_NET_ERR,
		windows.ERROR_NO_NET_OR_BAD_PATH, windows.ERROR_NETWORK_UNREACHABLE, windows.ERROR_HOST_UNREACHABLE, windows.ERROR_CONNECTION_REFUSED,
		windows.ERROR_CONNECTION_UNAVAIL, windows.ERROR_SEM_TIMEOUT, windows.ERROR_NOT_READY:
		number = ENXIO // the letter is there, the share or the disk is not
	}
	switch status {
	case windows.STATUS_DELETE_PENDING:
		number = ENOENT // Windows says "access denied"
	case windows.STATUS_FILE_IS_A_DIRECTORY:
		number = EISDIR
	case windows.STATUS_NOT_A_DIRECTORY:
		number = ENOTDIR
	}
	return fail(number, strings.TrimSpace(win.Error()))
}

// Drive reports whether name is an entry of "/".
func Drive(name string) bool {
	return len(name) == 1 && (name[0] >= 'A' && name[0] <= 'Z' || name[0] >= 'a' && name[0] <= 'z')
}

// volume is the name of a volume that lies in a folder and has no letter, as a Dev
// Drive can. It is an entry of "/" too.
var volume = regexp.MustCompile(`^Volume\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$`)

// Top reports whether name is the top folder of a drive or a volume, and so an
// entry of "/".
func Top(name string) bool { return Drive(name) || volume.MatchString(name) }

// Native is the way Windows writes a path of sch. Anything else stays as it is.
func Native(p string) string {
	if len(p) < 2 || p[0] != '/' {
		return p
	}
	name, rest, _ := strings.Cut(p[1:], "/")
	switch rest = `\` + strings.ReplaceAll(rest, "/", `\`); {
	case Drive(name):
		return name + ":" + rest
	case volume.MatchString(name):
		return `\\?\` + name + rest
	}
	return p
}

// FromNative is sch's way to write a full path of Windows: a drive letter, a
// colon and a slash of either kind, or the name of a volume. Anything else,
// such as a path on another machine, stays as it is, and no rule of sch takes
// it for a full path.
func FromNative(p string) string {
	if rest, ok := strings.CutPrefix(p, `\\?\`); ok { // Windows takes such a path as it is written
		name, rest, _ := strings.Cut(rest, `\`)
		own := strings.TrimSuffix("/"+name+"/"+strings.ReplaceAll(rest, `\`, "/"), "/")
		if volume.MatchString(name) && !strings.Contains(rest, "/") && path.Clean(own) == own {
			return own
		}
		return p
	}
	if len(p) < 3 || !Drive(p[:1]) || p[1] != ':' || p[2] != '\\' && p[2] != '/' {
		return p
	}
	return "/" + strings.ToUpper(p[:1]) + strings.TrimSuffix(path.Clean("/"+strings.ReplaceAll(p[3:], `\`, "/")), "/")
}

// inText is a path of sch in a text: up to a space or a sign that ends it.
var inText = regexp.MustCompile(`(^|[\s"'(=:,])/([A-Z]|Volume\{[0-9A-Fa-f-]{36}\})(/[^\s"'(),:;]*)`)

// Text writes the paths in a text as Windows does.
func Text(s string) string { return text(s, `\`) }

// JSONText is Text for a JSON document. It writes every letter
// outside ASCII as \uXXXX, which is the same JSON: Windows PowerShell 5.1 reads
// what a program prints in the code page of the console, so that a path such as
// C:\Users\Jörg would name nothing there (MEASURED).
func JSONText(s string) string {
	var b strings.Builder
	for _, r := range text(s, `\\`) {
		switch {
		case r < 0x80:
			b.WriteRune(r)
		case r > 0xffff:
			high, low := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, high, low)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

func text(s, slash string) string {
	return inText.ReplaceAllStringFunc(s, func(m string) string {
		g := inText.FindStringSubmatch(m)
		top := g[2] + ":"
		if len(g[2]) > 1 {
			top = slash + slash + "?" + slash + g[2]
		}
		return g[1] + top + strings.ReplaceAll(g[3], "/", slash)
	})
}

// checkName refuses what is no plain name of an entry: Windows reads "a:b" as
// a second stream of a, and drops dots and spaces at the end in some calls.
func checkName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "\\/:*?\"<>|") || strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return fail(EINVAL, "not a usable name on Windows")
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 {
			return fail(EINVAL, "not a usable name on Windows")
		}
	}
	return nil
}

const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

// look is what a descriptor needs to be judged.
const look = windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL

// ntOpen opens name below dir. It never follows a link, and "" is dir itself.
func ntOpen(dir windows.Handle, name string, access, disposition, options uint32, sd *windows.SECURITY_DESCRIPTOR) (int, error) {
	return ntCreate(dir, name, access, windows.FILE_ATTRIBUTE_NORMAL, disposition, options, sd)
}

func ntCreate(dir windows.Handle, name string, access, attributes, disposition, options uint32, sd *windows.SECURITY_DESCRIPTOR) (int, error) {
	text, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return -1, fail(EINVAL, "not a usable name on Windows")
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dir, ObjectName: text, Attributes: windows.OBJ_CASE_INSENSITIVE, SecurityDescriptor: sd}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &oa, &iosb, nil, attributes, share, disposition,
		options|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return -1, asUnix(err)
	}
	return int(h), nil
}

// openBelow is ntOpen for one entry of a folder, of "/" too.
func openBelow(dirfd int, name string, access, disposition, options uint32, sd *windows.SECURITY_DESCRIPTOR) (int, error) {
	if dirfd == Root {
		if !Top(name) || disposition != windows.FILE_OPEN {
			return -1, fail(ENOENT, "no such drive")
		}
		return ntOpen(0, `\??\`+strings.TrimPrefix(Native("/"+name), `\\?\`), access, disposition, options, nil)
	}
	if err := checkName(name); err != nil {
		return -1, err
	}
	return ntOpen(windows.Handle(dirfd), name, access, disposition, options, sd)
}

func reopen(fd int, access uint32) (int, error) {
	return ntOpen(windows.Handle(fd), "", access, windows.FILE_OPEN, 0, nil)
}

// Open opens a folder by its whole path, link or not at its end refused: the
// root of a resolver.
func Open(p string, flags int, mode uint32) (int, error) {
	if p == "/" {
		return Root, nil
	}
	native := Native(p)
	if native == p || flags&O_CREAT != 0 {
		return -1, fail(ENOENT, "not a full path on Windows")
	}
	fd, err := ntOpen(0, `\??\`+strings.TrimPrefix(native, `\\?\`), look|windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE, windows.FILE_OPEN, directory(flags), nil)
	return noLink(fd, flags, err)
}

func directory(flags int) uint32 {
	if flags&O_DIRECTORY != 0 {
		return windows.FILE_DIRECTORY_FILE
	}
	return 0
}

// noLink closes a link that was opened, as O_NOFOLLOW does. O_PATH wants it.
func noLink(fd, flags int, err error) (int, error) {
	if err != nil || flags&O_PATH != 0 {
		return fd, err
	}
	var st Stat_t
	if err := Fstat(fd, &st); err != nil {
		Close(fd)
		return -1, err
	}
	if st.Mode&S_IFMT == S_IFLNK {
		Close(fd)
		return -1, fail(ELOOP, "is a link")
	}
	return fd, nil
}

// Openat never follows a link, with O_NOFOLLOW or without it.
func Openat(dirfd int, name string, flags int, mode uint32) (int, error) {
	access := uint32(look)
	switch {
	case flags&O_PATH != 0:
	case flags&O_DIRECTORY != 0:
		access |= windows.FILE_LIST_DIRECTORY | windows.FILE_TRAVERSE
	case flags&(O_WRONLY|O_RDWR) != 0:
		access |= windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_ATTRIBUTES
	default:
		access |= windows.FILE_READ_DATA
	}
	if name == "." && flags&O_CREAT == 0 {
		if dirfd == Root {
			return Root, nil
		}
		return reopen(dirfd, access)
	}
	if flags&O_CREAT == 0 {
		fd, err := openBelow(dirfd, name, access, windows.FILE_OPEN, directory(flags), nil)
		return noLink(fd, flags, err)
	}
	if flags&O_EXCL == 0 {
		return -1, fail(EINVAL, "a new file is made with O_EXCL")
	}
	sd, err := newEntry(dirfd, mode, false)
	if err != nil {
		return -1, err
	}
	if err := checkName(name); err != nil {
		return -1, err
	}
	attributes := uint32(windows.FILE_ATTRIBUTE_NORMAL)
	if flags&O_ENCRYPTED != 0 {
		attributes = windows.FILE_ATTRIBUTE_ENCRYPTED
	}
	// With DELETE, nobody can open the new file in a way that keeps it from being renamed.
	return ntCreate(windows.Handle(dirfd), name, access|windows.WRITE_DAC|windows.DELETE, attributes, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE, sd)
}

// Hold opens name so that no other program can keep sch from replacing or
// deleting it while fd is open.
func Hold(dirfd int, name string) (fd int, err error) {
	err = again(func() error {
		fd, err = openBelow(dirfd, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES, windows.FILE_OPEN, 0, nil)
		return err
	})
	return fd, err
}

// Encrypted reports whether Windows keeps the file encrypted for the account (EFS).
func Encrypted(dirfd int, name string) bool {
	fd, err := openBelow(dirfd, name, look, windows.FILE_OPEN, 0, nil)
	if err != nil {
		return false
	}
	defer Close(fd)
	var info windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(windows.Handle(fd), &info) == nil && info.FileAttributes&windows.FILE_ATTRIBUTE_ENCRYPTED != 0
}

func Close(fd int) error {
	if fd == Root {
		return nil
	}
	return asUnix(windows.CloseHandle(windows.Handle(fd)))
}

func Stat(p string, st *Stat_t) error { return fail(ENOTSUP, "not used on Windows") }

func Fstatat(dirfd int, name string, st *Stat_t, flags int) error {
	if dirfd == Root && DriveTarget(name) != "" {
		*st = Stat_t{Mode: S_IFLNK | 0o755, Nlink: 1} // Windows goes on from the folder's own name (MEASURED)
		return nil
	}
	fd, err := openBelow(dirfd, name, look, windows.FILE_OPEN, 0, nil)
	if err != nil {
		return err
	}
	defer Close(fd)
	return Fstat(fd, st)
}

// JunctionBit is in the mode of a link that Windows goes on from under its own
// name (a junction, a mounted volume), not from the name where it leads.
const JunctionBit = 0o1000

// DriveTarget is the folder that a drive letter made with subst stands for, or
// "" for a drive. The folders above that one count too. A letter for a share is
// a drive like one of net use, about which only the other machine knows more.
func DriveTarget(name string) string {
	if !Drive(name) {
		return ""
	}
	letter, err := windows.UTF16PtrFromString(name + ":")
	if err != nil {
		return ""
	}
	buf := make([]uint16, 4096)
	n, err := windows.QueryDosDevice(letter, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		return ""
	}
	target, ok := strings.CutPrefix(windows.UTF16ToString(buf), `\??\`)
	if !ok {
		return ""
	}
	if len(target) > 4 && strings.EqualFold(target[:4], `UNC\`) {
		return ""
	}
	if len(target) == 2 { // C: is all of that drive
		target += `\`
	}
	for _, name := range []string{target, `\\?\` + target} { // a volume can stand there with its long name
		if own := FromNative(name); own != name {
			return own
		}
	}
	return target
}

// surrogate is the bit of a reparse tag that stands for another name. The
// others (files of a cloud drive, deduplicated ones) are files and folders.
const surrogate = 0x20000000

func Fstat(fd int, st *Stat_t) error {
	if fd == Root {
		*st = Stat_t{Mode: S_IFDIR | 0o555, Nlink: 1, Ino: 1}
		return nil
	}
	h := windows.Handle(fd)
	if kind, err := windows.GetFileType(h); err == nil && kind == windows.FILE_TYPE_CHAR {
		*st = Stat_t{Mode: S_IFCHR | 0o600, Nlink: 1, Uid: Self, Gid: Self}
		return nil
	}
	var bi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bi); err != nil {
		return asUnix(err)
	}
	dir := bi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	*st = Stat_t{
		Mode:  S_IFREG,
		Nlink: uint64(bi.NumberOfLinks),
		Dev:   uint64(bi.VolumeSerialNumber),
		Ino:   uint64(bi.FileIndexHigh)<<32 | uint64(bi.FileIndexLow),
		Size:  int64(bi.FileSizeHigh)<<32 | int64(bi.FileSizeLow),
	}
	if dir {
		st.Mode, st.Size = S_IFDIR, 0
	}
	if bi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		var info struct{ attributes, tag uint32 }
		if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
			return asUnix(err)
		}
		switch {
		case info.tag == windows.IO_REPARSE_TAG_SYMLINK:
			st.Mode = S_IFLNK
		case info.tag == windows.IO_REPARSE_TAG_MOUNT_POINT:
			st.Mode = S_IFLNK | JunctionBit
		case info.tag&surrogate != 0:
			st.Mode = S_IFIFO // no file and no folder that sch knows
		}
	}
	// Whoever may write a link of either kind may lead it elsewhere.
	uid, perm, err := rights(h, dir && st.Mode&S_IFMT != S_IFLNK)
	if err != nil {
		return err
	}
	st.Mode |= perm
	st.Uid, st.Gid = uid, Self
	return nil
}

var account = sync.OnceValues(func() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid.Copy()
})

// SID is the account's own identifier.
func SID() (string, error) {
	sid, err := account()
	if err != nil {
		return "", err
	}
	return sid.String(), nil
}

// administers: the account is in the Administrators group, whether or not
// this process may use that.
var administers = sync.OnceValue(func() bool {
	groups, err := windows.GetCurrentProcessToken().GetTokenGroups()
	if err != nil {
		return false
	}
	for _, g := range groups.AllGroups() {
		if g.Sid.String() == administrators {
			return true
		}
	}
	return false
})

const administrators = "S-1-5-32-544"

// ownerOf is uidOf for the owner of an entry.
func ownerOf(sid *windows.SID) uint32 {
	if administers() && sid.String() == administrators {
		return Self
	}
	return uidOf(sid)
}

// formattedBy reports whether sid is NETWORK SERVICE, as which Windows formats
// drives. Nothing else of this account counts as the system's.
func formattedBy(sid *windows.SID) bool { return sid.String() == "S-1-5-20" }

// uidOf says who sid is.
func uidOf(sid *windows.SID) uint32 {
	if own, err := account(); err == nil && sid.Equals(own) {
		return Self
	}
	switch s := sid.String(); s {
	case "S-1-5-18", // SYSTEM
		administrators,
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": // TrustedInstaller
		return 0
	default:
		// The Administrator account, and the groups that administer a
		// company's machines.
		if strings.HasPrefix(s, "S-1-5-21-") && (strings.HasSuffix(s, "-500") || strings.HasSuffix(s, "-512") || strings.HasSuffix(s, "-519")) {
			return 0
		}
	}
	return Other
}

// nobody reports an entry that gives no other account anything: the owner
// (who is judged as such), the template for new entries, and a packaged app,
// which needs the account's own right besides.
func nobody(sid *windows.SID) bool {
	s := sid.String()
	return s == "S-1-3-4" || s == "S-1-3-0" || s == "S-1-3-1" || strings.HasPrefix(s, "S-1-15-2-") || strings.HasPrefix(s, "S-1-15-3-")
}

const (
	deleteChild = 0x40 // FILE_DELETE_CHILD

	takesOver   = windows.GENERIC_ALL | windows.MAXIMUM_ALLOWED | windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE
	changesDir  = takesOver | deleteChild
	addsToDir   = windows.GENERIC_WRITE | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_ATTRIBUTES // the last one turns an empty folder into a link
	changesFile = takesOver | addsToDir | windows.FILE_WRITE_EA
	reads       = windows.GENERIC_ALL | windows.GENERIC_READ | windows.MAXIMUM_ALLOWED | windows.FILE_READ_DATA
)

// others is what the entries of a list for which use answers true allow to
// accounts other than the system and this one.
func others(acl *windows.ACL, use func(flags uint8) bool) (mask uint32, err error) {
	return allowed(acl, use, func(sid *windows.SID) bool { return uidOf(sid) == Other && !nobody(sid) })
}

func allowed(acl *windows.ACL, use func(flags uint8) bool, who func(*windows.SID) bool) (mask uint32, err error) {
	if acl == nil {
		return windows.GENERIC_ALL, nil // no list: everyone may do everything
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return 0, asUnix(err)
		}
		if !use(ace.Header.AceFlags) {
			continue
		}
		const allow, denied, deniedObject, allowCallback, deniedCallback, deniedCallbackObject = 0, 1, 6, 9, 10, 12
		// Windows takes a list whose entry of an unknown kind is too short for
		// rights (MEASURED). Nothing is read past the end of an entry.
		const rights, account = 8, 8 // up to the end of the rights; an account without its numbers
		size, kind := int(ace.Header.AceSize), ace.Header.AceType
		names := size >= rights+account && size >= rights+account+4*int(*(*uint8)(unsafe.Add(unsafe.Pointer(&ace.SidStart), 1)))
		switch {
		case kind == denied, kind == deniedObject, kind == deniedCallback, kind == deniedCallbackObject:
		case size < rights:
			mask |= windows.GENERIC_ALL
		case kind == allow && names, kind == allowCallback && names:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if who(sid) {
				mask |= uint32(ace.Mask)
			}
		default:
			mask |= uint32(ace.Mask) // of a kind that files do not have
		}
	}
	return mask, nil
}

func permissions(mask uint32, dir bool) uint32 {
	perm, read := uint32(0o600), uint32(0o044)
	if dir {
		perm, read = 0o700, 0o055
	}
	if mask&reads != 0 {
		perm |= read
	}
	switch {
	case dir && mask&changesDir != 0, !dir && mask&changesFile != 0:
		perm |= 0o022
	case dir && mask&addsToDir != 0:
		perm |= 0o1002
	}
	return perm
}

// Given reports whether the list of the folder fd names this account and lets it
// change what is in there, or only the files, as where an administrator made the
// folder for it.
func Given(fd int) bool {
	sd, err := windows.GetSecurityInfo(windows.Handle(fd), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return true
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return true
	}
	files := func(flags uint8) bool { return here(flags) || flags&windows.OBJECT_INHERIT_ACE != 0 }
	mask, err := allowed(acl, files, func(sid *windows.SID) bool { return uidOf(sid) == Self })
	return err != nil || mask&(changesDir|changesFile) != 0
}

// here leaves out what counts only for new entries.
func here(flags uint8) bool { return flags&windows.INHERIT_ONLY_ACE == 0 }

func rights(h windows.Handle, dir bool) (uid, perm uint32, err error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_FUNCTION) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
			return NoOwners, permissions(windows.GENERIC_ALL, dir), nil
		}
		return 0, 0, asUnix(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return NoOwners, permissions(windows.GENERIC_ALL, dir), nil
	}
	acl, _, err := sd.DACL()
	if err != nil {
		acl = nil // none
	}
	if acl == nil && owner.String() == "S-1-1-0" {
		return NoOwners, permissions(windows.GENERIC_ALL, dir), nil // what Windows says for FAT32 and exFAT (MEASURED)
	}
	mask, err := others(acl, here)
	if err != nil {
		return 0, 0, err
	}
	uid = ownerOf(owner)
	if dir && (mask&windows.DELETE != 0 || uid == Other) && onVolume(h) == `\` {
		mask &^= windows.DELETE // nobody can delete or rename it
		if formattedBy(owner) {
			uid = 0 // PowerShell's Format-Volume leaves the drive to NETWORK SERVICE
		}
	}
	return uid, permissions(mask, dir), nil
}

// left is what a new entry takes from the list of its folder for others. The
// entry for the creator's group becomes one for all accounts of the machine or
// of the company.
func left(acl *windows.ACL, dir bool) (mask uint32, err error) {
	inherits := uint8(windows.OBJECT_INHERIT_ACE)
	if dir {
		inherits = windows.CONTAINER_INHERIT_ACE
	}
	return allowed(acl, func(flags uint8) bool { return flags&inherits != 0 }, func(sid *windows.SID) bool {
		return uidOf(sid) == Other && (!nobody(sid) || sid.String() == "S-1-3-1")
	})
}

// newEntry is the owner and the list of a new entry in the folder dirfd: the
// account owns it (an administrator's new files belong to the group
// otherwise), and it takes the list of its folder. Where that would let
// others do more than mode, it gets a list for the account alone, from the
// start: whoever opens a file early keeps what they got.
func newEntry(dirfd int, mode uint32, dir bool) (*windows.SECURITY_DESCRIPTOR, error) {
	own, err := account()
	if err != nil {
		return nil, asUnix(err)
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(dirfd), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, asUnix(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		acl = nil
	}
	mask, err := left(acl, dir)
	if err != nil {
		return nil, err
	}
	text := "O:" + own.String()
	if beyond(permissions(mask, dir), mode) {
		text += alone(own, dir)
	}
	out, err := windows.SecurityDescriptorFromString(text)
	return out, asUnix(err)
}

func beyond(perm, mode uint32) bool { return perm&0o077&^mode != 0 }

// alone is the list, in the text form of Windows, that lets the account and
// the system do everything, and nobody else anything: who may read is not known
// from a mode, which cannot tell one other account from all.
func alone(own *windows.SID, dir bool) string {
	flags := ""
	if dir {
		flags = "OICI"
	}
	text := "D:P"
	for _, who := range []string{"SY", "BA", own.String()} {
		text += "(A;" + flags + ";FA;;;" + who + ")"
	}
	return text
}

func Mkdirat(dirfd int, name string, mode uint32) error {
	sd, err := newEntry(dirfd, mode|0o055, true)
	if err != nil {
		return err
	}
	fd, err := openBelow(dirfd, name, look, windows.FILE_CREATE, windows.FILE_DIRECTORY_FILE, sd)
	if err != nil {
		return err
	}
	return Close(fd)
}

// Fchmod takes the rights of others away if they are more than mode. It gives
// nobody any: a list that says less than mode stays.
func Fchmod(fd int, mode uint32) error {
	var st Stat_t
	if err := Fstat(fd, &st); err != nil {
		return err
	}
	if !beyond(st.Mode, mode) {
		return nil
	}
	return makeAlone(fd, st.Mode&S_IFMT == S_IFDIR)
}

// makeAlone gives fd the list of alone.
func makeAlone(fd int, dir bool) error {
	own, err := account()
	if err != nil {
		return asUnix(err)
	}
	sd, err := windows.SecurityDescriptorFromString(alone(own, dir))
	if err != nil {
		return asUnix(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return asUnix(err)
	}
	return setList(fd, acl, true)
}

func setList(fd int, acl *windows.ACL, protected bool) error {
	// Without the right to read attributes, Windows takes the file for a folder
	// and gives it the entries for folders (MEASURED).
	h, err := reopen(fd, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer Close(h)
	how := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if protected {
		how = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	return asUnix(windows.SetSecurityInfo(windows.Handle(h), windows.SE_FILE_OBJECT, how, nil, nil, acl, nil))
}

// kept are the marks of a file that sch gives to the one that replaces it.
const kept = windows.FILE_ATTRIBUTE_READONLY | windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_SYSTEM

// basicInformation is FILE_BASIC_INFO. A zero leaves what is there.
type basicInformation struct {
	times      [4]int64
	attributes uint32
	_          uint32
}

func keepAttributes(old, fd int) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(old), &info); err != nil {
		return asUnix(err)
	}
	if info.FileAttributes&kept == 0 {
		return nil
	}
	h, err := reopen(fd, windows.FILE_WRITE_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer Close(h)
	set := basicInformation{attributes: info.FileAttributes&kept | windows.FILE_ATTRIBUTE_ARCHIVE}
	return asUnix(windows.SetFileInformationByHandle(windows.Handle(h), windows.FileBasicInfo, (*byte)(unsafe.Pointer(&set)), uint32(unsafe.Sizeof(set))))
}

// KeepRights gives the new file fd the access list of name in dirfd, which it
// is to replace, and the marks hidden, system and read-only. Where that list, or
// the one of the folder, would let others do more than mode, fd gets the list of
// alone at once: whoever opens a file in between keeps what they got.
func KeepRights(dirfd int, name string, fd int, mode uint32) error {
	old, err := openBelow(dirfd, name, look, windows.FILE_OPEN, 0, nil)
	if err != nil {
		return err
	}
	defer Close(old)
	if err := keepAttributes(old, fd); err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(old), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return asUnix(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		return asUnix(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return nil // none to keep; the new file has its folder's
	}
	own := control&windows.SE_DACL_PROTECTED != 0
	for i := uint32(0); acl != nil && !own && i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return asUnix(err)
		}
		own = ace.Header.AceFlags&windows.INHERITED_ACE == 0
	}
	protected := control&windows.SE_DACL_PROTECTED != 0
	var perm uint32
	if own {
		mask, err := others(acl, here)
		if err != nil {
			return err
		}
		perm = permissions(mask, false)
	}
	if !protected {
		from, err := windows.GetSecurityInfo(windows.Handle(dirfd), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return asUnix(err)
		}
		list, _, err := from.DACL()
		if err != nil {
			list = nil
		}
		mask, err := left(list, false)
		if err != nil {
			return err
		}
		perm |= permissions(mask, false)
	}
	if beyond(perm, mode) {
		return makeAlone(fd, false)
	}
	if !own {
		// Only the entries of the folder. The new file has them, or gets them back
		// if it was made for the account alone.
		if now, err := windows.GetSecurityInfo(windows.Handle(fd), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION); err != nil {
			return asUnix(err)
		} else if control, _, err := now.Control(); err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			return asUnix(err)
		}
		none, err := windows.SecurityDescriptorFromString("D:")
		if err != nil {
			return asUnix(err)
		}
		if acl, _, err = none.DACL(); err != nil {
			return asUnix(err)
		}
	}
	return setList(fd, acl, protected)
}

// Fchown: a new file has its owner from the start (newEntry), and sch gives
// none away.
func Fchown(fd, uid, gid int) error {
	var st Stat_t
	if err := Fstat(fd, &st); err != nil {
		return err
	}
	if uid >= 0 && uint32(uid) != st.Uid {
		return fail(EPERM, "sch changes no owner on Windows")
	}
	return nil
}

// Fsync writes a file out, or the changes of names in a folder. NTFS keeps those
// in order without it, but a power cut could take back the last ones (MEASURED).
func Fsync(fd int) error {
	var st Stat_t
	if err := Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&S_IFMT == S_IFDIR {
		h, err := reopen(fd, windows.FILE_WRITE_DATA)
		if err != nil {
			return nil // the account cannot change the folder
		}
		defer Close(h)
		_ = windows.FlushFileBuffers(windows.Handle(h)) // not every file system can
		return nil
	}
	return asUnix(windows.FlushFileBuffers(windows.Handle(fd)))
}

type renameInformation struct {
	flags  uint32
	root   windows.Handle
	length uint32
	name   [1]uint16
}

const fileRenameInformationEx = 65

func rename(olddirfd int, oldname string, newdirfd int, newname string, flags uint32) error {
	return again(func() error { return renameOnce(olddirfd, oldname, newdirfd, newname, flags) })
}

func renameOnce(olddirfd int, oldname string, newdirfd int, newname string, flags uint32) error {
	if err := checkName(newname); err != nil {
		return err
	}
	fd, err := openBelow(olddirfd, oldname, windows.DELETE|windows.FILE_READ_ATTRIBUTES, windows.FILE_OPEN, 0, nil)
	if err != nil {
		return err
	}
	defer Close(fd)
	name, err := windows.UTF16FromString(newname) // with a zero at its end
	if err != nil {
		return fail(EINVAL, "not a usable name on Windows")
	}
	name = name[:len(name)-1]
	start := unsafe.Offsetof(renameInformation{}.name)
	buf := make([]uint64, (int(start)+2*len(name))/8+4) // aligned as the struct, and no shorter
	info := (*renameInformation)(unsafe.Pointer(&buf[0]))
	info.flags, info.root, info.length = flags|windows.FILE_RENAME_POSIX_SEMANTICS|windows.FILE_RENAME_IGNORE_READONLY_ATTRIBUTE, windows.Handle(newdirfd), uint32(2*len(name))
	copy(unsafe.Slice(&info.name[0], len(name)), name)
	// Windows wants no less than the whole struct, also for a name of one letter.
	size := max(uint32(start)+info.length, uint32(unsafe.Sizeof(renameInformation{})))
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtSetInformationFile(windows.Handle(fd), &iosb, (*byte)(unsafe.Pointer(&buf[0])), size, fileRenameInformationEx)
	if errors.Is(err, windows.STATUS_INVALID_PARAMETER) || errors.Is(err, windows.STATUS_INVALID_INFO_CLASS) || errors.Is(err, windows.STATUS_NOT_SUPPORTED) || errors.Is(err, windows.STATUS_NOT_IMPLEMENTED) {
		info.flags = flags // a file system that knows only the older call
		err = windows.NtSetInformationFile(windows.Handle(fd), &iosb, (*byte)(unsafe.Pointer(&buf[0])), size, windows.FileRenameInformation)
	}
	return asUnix(err)
}

func Renameat(olddirfd int, oldname string, newdirfd int, newname string) error {
	return rename(olddirfd, oldname, newdirfd, newname, windows.FILE_RENAME_REPLACE_IF_EXISTS)
}

// RenameNoReplace is Renameat for a name that must be free (EEXIST).
func RenameNoReplace(olddirfd int, oldname string, newdirfd int, newname string) error {
	return rename(olddirfd, oldname, newdirfd, newname, 0)
}

func Linkat(olddirfd int, oldname string, newdirfd int, newname string, flags int) error {
	return fail(ENOTSUP, "not used on Windows")
}

func Unlinkat(dirfd int, name string, flags int) error {
	return again(func() error { return unlinkOnce(dirfd, name, flags) })
}

func unlinkOnce(dirfd int, name string, flags int) error {
	kind := uint32(windows.FILE_NON_DIRECTORY_FILE)
	if flags&AT_REMOVEDIR != 0 {
		kind = windows.FILE_DIRECTORY_FILE
	}
	fd, err := openBelow(dirfd, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES, windows.FILE_OPEN, kind, nil)
	if err != nil {
		return err
	}
	defer Close(fd)
	var iosb windows.IO_STATUS_BLOCK
	how := uint32(windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS | windows.FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE)
	err = windows.NtSetInformationFile(windows.Handle(fd), &iosb, (*byte)(unsafe.Pointer(&how)), 4, windows.FileDispositionInformationEx)
	if errors.Is(err, windows.STATUS_INVALID_PARAMETER) || errors.Is(err, windows.STATUS_INVALID_INFO_CLASS) || errors.Is(err, windows.STATUS_NOT_SUPPORTED) || errors.Is(err, windows.STATUS_NOT_IMPLEMENTED) {
		yes := byte(1)
		err = windows.NtSetInformationFile(windows.Handle(fd), &iosb, &yes, 1, windows.FileDispositionInformation)
	}
	return asUnix(err)
}

// Readlinkat reads where a link leads, in sch's way to write it. "" is the
// link that dirfd itself is.
func Readlinkat(dirfd int, name string, buf []byte) (int, error) {
	fd := dirfd
	if name != "" {
		var err error
		if fd, err = openBelow(dirfd, name, look, windows.FILE_OPEN, 0, nil); err != nil {
			return 0, err
		}
		defer Close(fd)
	}
	data := make([]byte, windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
	var n uint32
	if err := windows.DeviceIoControl(windows.Handle(fd), windows.FSCTL_GET_REPARSE_POINT, nil, 0, &data[0], uint32(len(data)), &n, nil); err != nil {
		return 0, asUnix(err)
	}
	target, relative, ok := reparseTarget(data[:n])
	if !ok {
		return 0, fail(EINVAL, "is no link that sch can read")
	}
	if strings.Contains(target, "/") || !relative && (strings.Contains(target+`\`, `\..\`) || strings.Contains(target+`\`, `\.\`)) {
		return 0, fail(ENOENT, "is a link that Windows cannot follow") // MEASURED
	}
	switch plain := strings.TrimPrefix(target, `\??\`); {
	case !relative && FromNative(plain) != plain:
		target = FromNative(plain)
	case !relative && FromNative(`\\?\`+plain) != `\\?\`+plain:
		target = FromNative(`\\?\` + plain)
	case relative && !strings.HasPrefix(target, `\\`) && !strings.Contains(target, ":"):
		if target[:min(len(target), 1)] != `\` { // else it starts at the top of the drive, and keeps the sign for it
			target = strings.ReplaceAll(target, `\`, "/")
		}
	default:
		return 0, fail(ENOTSUP, "leads to a place that is on no drive, such as another machine")
	}
	return copy(buf, target), nil
}

// OpenVolume opens the top folder of the volume that target names, as Readlinkat
// writes it for one that is mounted in a folder. It reports false for any other.
func OpenVolume(target string) (fd int, is bool, err error) {
	name, full := strings.CutPrefix(target, "/")
	if !full || !volume.MatchString(name) {
		return -1, false, nil
	}
	fd, err = openBelow(Root, name, look, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	return fd, true, err
}

// reparseTarget is the name that Windows itself would go on with.
func reparseTarget(data []byte) (target string, relative, ok bool) {
	u16 := func(at int) int { return int(data[at]) | int(data[at+1])<<8 }
	names := 16
	switch {
	case len(data) >= 20 && u16(0) == windows.IO_REPARSE_TAG_SYMLINK&0xffff && u16(2) == windows.IO_REPARSE_TAG_SYMLINK>>16:
		relative, names = data[16]&1 != 0, 20
	case len(data) >= 16 && u16(0) == windows.IO_REPARSE_TAG_MOUNT_POINT&0xffff && u16(2) == windows.IO_REPARSE_TAG_MOUNT_POINT>>16:
	default:
		return "", false, false
	}
	from := names + u16(8)
	to := from + u16(10)
	if to > len(data) || (to-from)%2 != 0 {
		return "", false, false
	}
	text := make([]uint16, 0, (to-from)/2)
	for i := from; i < to; i += 2 {
		text = append(text, uint16(u16(i)))
	}
	if slices.Contains(text, 0) {
		return "", false, false
	}
	target = windows.UTF16ToString(text) // keeps half a pair, which a name can have
	return target, relative, target != ""
}

// Faccessat: Windows starts a file by the end of its name.
func Faccessat(dirfd int, name string, mode uint32, flags int) error {
	if mode&W_OK != 0 {
		access := uint32(windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA)
		var fd int
		var err error
		if name == "." {
			fd, err = reopen(dirfd, access)
		} else {
			fd, err = openBelow(dirfd, name, access, windows.FILE_OPEN, 0, nil)
		}
		if err != nil {
			return err
		}
		return Close(fd)
	}
	if mode&X_OK != 0 && !Program(name) {
		return fail(EACCES, "is no program")
	}
	return nil
}

const nameOnly = 0x4 // VOLUME_NAME_NONE

// Program reports whether Windows starts a file with this name as it is.
func Program(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".exe", ".com", ".cmd", ".bat":
		return true
	}
	return false
}

// TrueName is the name of the opened entry fd as its folder has it: Windows
// finds it in any case, and under a short name as well (PROGRA~1).
func TrueName(fd int, name string) string {
	if fd == Root {
		return name
	}
	full := onVolume(windows.Handle(fd))
	if full == "" {
		return name
	}
	base := full[strings.LastIndexByte(full, '\\')+1:]
	if base == "" && Drive(name) {
		return strings.ToUpper(name)
	}
	if strings.EqualFold(base, name) || strings.Contains(name, "~") && base != "" {
		return base
	}
	return name
}

// onVolume is the path of h without its drive, `\` for the top of one, or "".
func onVolume(h windows.Handle) string {
	buf := make([]uint16, 1024)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), nameOnly)
	if err == nil && n > uint32(len(buf)) {
		buf = make([]uint16, n)
		n, err = windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), nameOnly)
	}
	if err != nil || n > uint32(len(buf)) {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func FcntlInt(fd uintptr, cmd, arg int) (int, error) {
	if cmd != F_DUPFD_CLOEXEC {
		return -1, fail(ENOTSUP, "not used on Windows")
	}
	if fd == Root {
		return Root, nil
	}
	var h windows.Handle
	p := windows.CurrentProcess()
	if err := windows.DuplicateHandle(p, windows.Handle(fd), p, &h, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return -1, asUnix(err)
	}
	return int(h), nil
}

func Flock(fd, how int) error { return fail(ENOTSUP, "not used on Windows") }

func Getgroups() ([]int, error) { return nil, nil }

// Geteuid: sch works on Windows for one account, never as the system.
func Geteuid() int { return Self }

func Getegid() int { return Self }
