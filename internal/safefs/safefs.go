//go:build linux || darwin || windows

// Package safefs changes files only inside directories the trust package has
// opened, and only through their descriptors (engineering rules 1.2, 1.7, 1.9).
//
//   - A new file is written to a temporary name made with O_CREAT|O_EXCL|O_NOFOLLOW
//     at 0600, synced, given its owner and mode on the descriptor, and renamed into
//     place. A new name is taken without replacing anything (renameat2
//     RENAME_NOREPLACE; renameatx_np RENAME_EXCL on macOS); an existing name is
//     replaced only when it is a regular file that is our own earlier version.
//   - A rename never follows a link at its destination: rename(2) replaces the
//     link itself, and every replace is checked first.
//   - Nothing chmods or chowns a file with more than one link that this code did
//     not just create (a hard link to /etc/shadow stays as it is).
//   - Copies that may hold secrets are 0600 and sit beside the original.
package safefs

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"time"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// maxHashed is the largest existing file this package reads to decide whether
// it is ours. Nothing we write comes near it.
const maxHashed = 1 << 30

// Outcome is what an operation did, or would do under DryRun.
type Outcome string

const (
	Created   Outcome = "created"
	Replaced  Outcome = "replaced"
	Unchanged Outcome = "unchanged"
	Moved     Outcome = "moved"
	Removed   Outcome = "removed"
	Restored  Outcome = "restored"
)

// Options says how a file is to end up.
type Options struct {
	UID, GID int         // owner to set on the descriptor; -1 keeps what the kernel gave
	Mode     fs.FileMode // permission bits (0..0777); special bits are refused
	// Prev is the sha256 of our own earlier version of the destination. A file
	// with this content, or with exactly the new content, may be replaced; any
	// other file there is refused. nil: only the identical file counts as ours.
	Prev   *[32]byte
	DryRun bool // inspect and decide, change nothing
	// InPlace lets a write that cannot be renamed into place (EBUSY: the file
	// is a bind mount; or no rename-without-replace on this filesystem) fall
	// back to writing the existing file in place, after a 0600 copy, or to a
	// hard link for a new name (decision 5). Only a process without privilege
	// sets it (plan.Executor: euid != 0); root, as root-apply or as the
	// invoker, never does and is refused with the reason.
	InPlace bool
}

// Error is a refusal or a failure, naming the entry.
type Error struct {
	Path   string
	Reason string
	Err    error
	// inherited: refused for the ACL a new file would inherit (macOS,
	// decision 31); errors.Is(err, ErrInheritedACL) finds it.
	inherited  bool
	incomplete bool
}

// ErrInheritedACL matches a refusal made because of the ACL entries a new
// file would inherit from its directory (macOS, decision 31), so a caller can
// take back a directory it made for nothing (MAC1-5). Linux never makes one.
var ErrInheritedACL = errors.New("refused for the ACL a new file would inherit")

// RefusedBeforeWrite ends CheckNewBelow's refusal (macOS): the dry run judged
// the file before anything was written. A --skip-refused run that then wrote
// the other files says so instead (cmd/sch recordUser, END1-7).
const RefusedBeforeWrite = "refused before anything is written"

// ErrIncompleteWrite marks an in-place failure after the file was truncated.
// The saved copy and the pending marker are needed for manual recovery.
var ErrIncompleteWrite = errors.New("incomplete in-place write")

func (e *Error) Is(target error) bool {
	return target == ErrInheritedACL && e.inherited || target == ErrIncompleteWrite && e.incomplete
}

func (e *Error) Error() string {
	s := trust.Quote(e.Path) + ": " + e.Reason
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

func (e *Error) Unwrap() error { return e.Err }

// tooLarge is ReadFile's reason for a file larger than its limit.
const tooLarge = "too large to be read"

// IsTooLarge reports whether err is ReadFile's refusal of a file larger than
// its limit: a fact of the file, not an error of reading it.
func IsTooLarge(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Reason == tooLarge
}

// TooLarge is ReadFile's refusal of name in dir as larger than its limit,
// for a caller that knows the size from a stat (ZFU1-1: a preview that may
// not read the file).
func TooLarge(dir *trust.Handle, name string) error {
	return refusal(dir, name, tooLarge, nil)
}

func entryPath(dir *trust.Handle, name string) string {
	if dir.Path() == "/" {
		return "/" + name
	}
	return dir.Path() + "/" + name
}

func refusal(dir *trust.Handle, name, reason string, err error) *Error {
	return &Error{Path: entryPath(dir, name), Reason: reason, Err: err}
}

// Kind is what a directory entry is.
type Kind int

const (
	Missing Kind = iota
	Regular
	Directory
	Symlink
	Other
)

func (k Kind) String() string {
	return [...]string{"missing", "a regular file", "a directory", "a symbolic link", "a special file"}[k]
}

// SkipLink ends the refusal of a link.
const SkipLink = " and use --skip-refused for the rest"

// NotRegular says why a settings file that is not a regular file is left
// alone, and for a link what to do: sch does not write through links, so that
// it never changes a file outside the place it was asked to write. It is for
// settings a person links on purpose; for a file only sch writes (the env
// layer, a wrapper) "copy what the link points to" would be wrong advice.
func NotRegular(k Kind) string {
	if k == Symlink {
		return "is a symbolic link, and sch does not write through links. Replace the link by a copy of the file it points to, or put the settings into that file" + SkipLink
	}
	return "exists and is " + k.String() + ", not a regular file"
}

// Entry is what Inspect found at a name.
type Entry struct {
	Kind   Kind
	Info   trust.Info
	SHA256 [32]byte // Regular, when hashed
	Target string   // Symlink
	// ACL (Regular, from ReadFile): a rewrite would not keep the file's ACL.
	// On Linux, any POSIX access ACL (trust.HasACL). On macOS, entries other
	// than the ones a new file in its directory inherits, or an entry that
	// reaches past its mode (decision 31); ACLRefusal then says which.
	ACL bool
	// DirDefaultACL (Regular, from ReadFile): the parent directory has a
	// default POSIX ACL (trust.HasDefaultACL, S3C2R3-2). Always false on macOS,
	// which has none: there an inheritable entry is judged with the mode of
	// the file being made, by CreateOrReplace, dry run included (decision 31).
	DirDefaultACL bool
	// ACLRefusal (macOS, with ACL): why the file's ACL stops a rewrite or a
	// restore, with the commands that show and remove it (MAC1-4). "" on Linux.
	ACLRefusal string
}

// Inspect looks at name in dir without following it. A regular file's content
// is hashed; a link's target is read.
func Inspect(dir *trust.Handle, name string) (Entry, error) {
	return inspect(dir, name, true)
}

// Stat looks at name in dir without following links and without opening or
// hashing regular files (fstatat AT_SYMLINK_NOFOLLOW only; readlinkat for links).
func Stat(dir *trust.Handle, name string) (Entry, error) {
	return inspect(dir, name, false)
}

// ReadFile inspects name in dir without following links and, when it is a
// regular file no larger than maxBytes, reads its bytes and hashes them from
// the same descriptor so callers never suffer a TOCTOU between read and sha256.
// For missing or non-regular entries, data is nil and Entry.Kind tells what was
// found (matching Inspect).
func ReadFile(dir *trust.Handle, name string, maxBytes int64) (Entry, []byte, error) {
	if err := checkDir(dir, name); err != nil {
		return Entry{}, nil, err
	}
	if maxBytes <= 0 || maxBytes > maxHashed {
		maxBytes = maxHashed
	}
	var st unix.Stat_t
	if err := unix.Fstatat(dir.Fd(), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return Entry{Kind: Missing}, nil, nil
		}
		return Entry{}, nil, refusal(dir, name, "cannot be examined", err)
	}
	info := trust.StatInfo(&st)
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
	case unix.S_IFDIR:
		return Entry{Kind: Directory, Info: info}, nil, nil
	case unix.S_IFLNK:
		return Entry{Kind: Symlink, Info: info}, nil, nil
	default:
		return Entry{Kind: Other, Info: info}, nil, nil
	}
	if testHookBeforeRead != nil {
		testHookBeforeRead(dir.Fd(), name)
	}
	fd, err := unix.Openat(dir.Fd(), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return Entry{}, nil, refusal(dir, name, "cannot be opened", err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st2 unix.Stat_t
	if err := unix.Fstat(fd, &st2); err != nil {
		return Entry{}, nil, refusal(dir, name, "cannot be examined", err)
	}
	info2 := trust.StatInfo(&st2)
	if !info2.IsRegular() || !info2.SameFile(info) {
		return Entry{}, nil, refusal(dir, name, "changed while being examined", nil)
	}
	acl, dacl, why, err := aclFlags(dir, name, fd, info2)
	if err != nil {
		return Entry{}, nil, err
	}
	if info2.Size > maxBytes {
		return Entry{}, nil, refusal(dir, name, tooLarge, nil)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return Entry{}, nil, refusal(dir, name, "cannot be read", err)
	}
	if int64(len(data)) > maxBytes {
		return Entry{}, nil, refusal(dir, name, tooLarge, nil)
	}
	return Entry{Kind: Regular, Info: info2, SHA256: sha256.Sum256(data), ACL: acl, DirDefaultACL: dacl, ACLRefusal: why}, data, nil
}

func inspect(dir *trust.Handle, name string, hash bool) (Entry, error) {
	if err := checkDir(dir, name); err != nil {
		return Entry{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(dir.Fd(), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return Entry{Kind: Missing}, nil
		}
		return Entry{}, refusal(dir, name, "cannot be examined", err)
	}
	e := Entry{Info: trust.StatInfo(&st)}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		e.Kind = Regular
		if hash && testHookBeforeHash != nil {
			testHookBeforeHash(dir.Fd(), name)
		}
		if hash {
			sum, info, err := hashAt(dir, name)
			if err != nil {
				return Entry{}, err
			}
			if !info.SameFile(e.Info) {
				return Entry{}, refusal(dir, name, "changed while being examined", nil)
			}
			e.SHA256, e.Info = sum, info
		}
	case unix.S_IFDIR:
		e.Kind = Directory
	case unix.S_IFLNK:
		e.Kind = Symlink
		buf := make([]byte, 4097)
		n, err := unix.Readlinkat(dir.Fd(), name, buf)
		if err != nil {
			return Entry{}, refusal(dir, name, "cannot be read", err)
		}
		e.Target = string(buf[:n])
	default:
		e.Kind = Other
	}
	return e, nil
}

// hashAt opens a regular file without following links and hashes it.
func hashAt(dir *trust.Handle, name string) ([32]byte, trust.Info, error) {
	fd, err := unix.Openat(dir.Fd(), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return [32]byte{}, trust.Info{}, refusal(dir, name, "cannot be opened", err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return [32]byte{}, trust.Info{}, refusal(dir, name, "cannot be examined", err)
	}
	info := trust.StatInfo(&st)
	if !info.IsRegular() {
		return [32]byte{}, info, refusal(dir, name, "changed while being examined", nil)
	}
	if info.Size > maxHashed {
		return [32]byte{}, info, refusal(dir, name, "too large to be our file", nil)
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashed+1)); err != nil {
		return [32]byte{}, info, refusal(dir, name, "cannot be read", err)
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, info, nil
}

func checkDir(dir *trust.Handle, name string) error {
	if dir == nil || !dir.IsDir() {
		return &Error{Path: name, Reason: "no trusted directory handle"}
	}
	if err := trust.ValidName(name); err != nil {
		return &Error{Path: entryPath(dir, name), Reason: err.Error()}
	}
	return nil
}

func checkOptions(dir *trust.Handle, name string, o Options) error {
	if o.Mode&^fs.ModePerm != 0 {
		return refusal(dir, name, fmt.Sprintf("mode %v has bits beyond 0777", o.Mode), nil)
	}
	if o.UID < -1 || o.GID < -1 {
		return refusal(dir, name, "a negative owner", nil)
	}
	return nil
}

// ModeOK reports whether an entry has the mode that a step asks for.
func ModeOK(info trust.Info, mode fs.FileMode) bool { return modeOK(info.Perm(), uint32(mode)) }

func metaMatches(info trust.Info, o Options) bool {
	return modeOK(info.Perm(), uint32(o.Mode)) &&
		(o.UID < 0 || uint64(info.UID) == uint64(o.UID)) &&
		(o.GID < 0 || uint64(info.GID) == uint64(o.GID))
}

// CreateOrReplace puts content at name in dir. A missing name is created
// without replacing anything; an existing one only if it is a regular file
// holding our earlier version (o.Prev) or exactly content. Identical content
// with the right owner and mode is Unchanged and not rewritten.
func CreateOrReplace(dir *trust.Handle, name string, content []byte, o Options) (Outcome, error) {
	if err := checkDir(dir, name); err != nil {
		return "", err
	}
	if err := checkOptions(dir, name, o); err != nil {
		return "", err
	}
	e, err := inspect(dir, name, true)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(content)
	replace := false
	switch {
	case e.Kind == Missing:
	case e.Kind != Regular:
		return "", refusal(dir, name, "exists and is "+e.Kind.String()+", not our earlier file", nil)
	case e.SHA256 == sum && metaMatches(e.Info, o):
		return Unchanged, nil
	case e.SHA256 == sum || (o.Prev != nil && e.SHA256 == *o.Prev):
		replace = true
	default:
		return "", refusal(dir, name, "exists and is not our earlier version", nil)
	}
	if o.DryRun {
		// What createTemp would judge on the new file itself (macOS).
		if err := checkNewIn(dir, uint32(o.Mode)); err != nil {
			return "", err
		}
		if replace {
			return Replaced, nil
		}
		return Created, nil
	}
	if err := writeAndRename(dir, name, content, o, replace, e.Info); err != nil {
		return "", err
	}
	if replace {
		return Replaced, nil
	}
	return Created, nil
}

// writeAndRename writes content to a new temporary file, sets owner and mode on
// its descriptor, and renames it to name (replacing, or not). prev is what was
// inspected at name when replacing.
func writeAndRename(dir *trust.Handle, name string, content []byte, o Options, replace bool, prev trust.Info) error {
	like := ""
	if replace {
		like = name
	}
	tmp, f, err := createTemp(dir, uint32(o.Mode), like)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		f.Close()
		if !renamed {
			unix.Unlinkat(dir.Fd(), tmp, 0)
		}
	}()
	if _, err := f.Write(content); err != nil {
		return refusal(dir, name, "the new content could not be written", err)
	}
	if err := f.Sync(); err != nil {
		return refusal(dir, name, "the new content could not be synced", err)
	}
	if testHookAfterWrite != nil {
		testHookAfterWrite(dir.Fd(), tmp, int(f.Fd()))
	}
	if replace {
		if err := keepRights(dir, name, int(f.Fd()), uint32(o.Mode)); err != nil {
			return refusal(dir, name, "its access list cannot be kept", err)
		}
	}
	if err := setOwnerMode(int(f.Fd()), o, true); err != nil {
		return refusal(dir, name, err.Error(), nil)
	}
	switch {
	case testHookRename != nil:
		err = testHookRename(replace)
	case replace:
		err = unix.Renameat(dir.Fd(), tmp, dir.Fd(), name)
	default:
		err = renameNoReplace(dir.Fd(), tmp, dir.Fd(), name)
	}
	if err != nil && o.InPlace {
		switch {
		case !replace && errors.Is(err, errNoExclusiveRename):
			// A hard link takes a new name atomically and never replaces.
			if err = unix.Linkat(dir.Fd(), tmp, dir.Fd(), name, 0); err == nil {
				syncDir(dir)
				return nil // the deferred unlink removes the temporary name
			}
		case replace && errors.Is(err, unix.EBUSY):
			if err = writeInPlace(dir, name, content, o, prev); err == nil {
				return nil
			}
			return err
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, unix.EEXIST):
			return refusal(dir, name, "appeared while the new file was written", err)
		case errors.Is(err, unix.EBUSY):
			return refusal(dir, name, "cannot be renamed over (a mount point, such as a bind-mounted file); not written in place", err)
		}
		return refusal(dir, name, "the new file could not be renamed into place", err)
	}
	renamed = true
	syncDir(dir)
	return nil
}

// writeInPlace rewrites an existing regular file through its own descriptor,
// after a 0600 copy beside it that is kept if anything goes wrong. Only for a
// user's own file (Options.InPlace).
func writeInPlace(dir *trust.Handle, name string, content []byte, o Options, prev trust.Info) error {
	backup, err := CopyBeside(dir, name)
	if err != nil {
		return err
	}
	fd, err := unix.Openat(dir.Fd(), name, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		return refusal(dir, name, "cannot be opened to write in place (as it was, it is at "+backup+")", err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || !trust.StatInfo(&st).IsRegular() || !trust.StatInfo(&st).SameFile(prev) {
		return refusal(dir, name, "changed before it could be written in place (as it was, it is at "+backup+")", err)
	}
	// 2dpol2-1: these errors were assigned to an err scoped to an if
	// statement, so a truncate, write or sync that failed was taken for
	// success, and the copy below, the only one of the file as it was, was
	// deleted.
	if err = f.Truncate(0); err != nil {
		return refusal(dir, name, "could not truncate; the original is at "+backup, err)
	}
	_, err = f.WriteAt(content, 0)
	if err == nil {
		err = f.Sync()
	}
	if err == nil && st.Nlink == 1 {
		err = setOwnerMode(fd, o, false)
	}
	if err != nil {
		problem := refusal(dir, name, "may be incomplete; as it was, it is at "+backup, err)
		problem.incomplete = true
		return problem
	}
	unix.Unlinkat(dir.Fd(), backup, 0)
	return nil
}

// Test hooks: called after the temporary file holds its content (before owner
// and mode), and in place of the final rename.
var (
	testHookAfterWrite func(dirfd int, tmp string, fd int)
	testHookRename     func(replace bool) error
	testHookAfterMkdir func(dirfd int, name string)
	testHookBeforeHash func(dirfd int, name string)
	testHookBeforeRead func(dirfd int, name string) // ReadFile, between its lstat and its open
)

// randName makes temporary names; a variable so a test can force a collision.
var randName = func() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand does not fail on Linux or macOS
	}
	return ".sch-tmp-" + hex.EncodeToString(b[:])
}

// createTemp makes a new 0600 file in dir, for a file that ends with mode
// perm. O_EXCL|O_NOFOLLOW: never one that is there already, and never through
// a link someone left at the name. A file whose inherited ACL entries reach
// past perm (macOS, checkNewFile, decision 31) is removed again and refused
// before anything is written. like names the file whose content or place the new
// one takes, if there is one (asCreated).
func createTemp(dir *trust.Handle, perm uint32, like string) (string, *os.File, error) {
	var lastErr error
	flags := unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC | asCreated(dir, like)
	for i := 0; i < 8; i++ {
		name := randName()
		fd, err := unix.Openat(dir.Fd(), name, flags, 0o600)
		if err == nil {
			if why, cerr := checkNewFile(dir, fd, perm); why != "" {
				unix.Close(fd)
				unix.Unlinkat(dir.Fd(), name, 0)
				return "", nil, &Error{Path: dir.Path(), Reason: why, Err: cerr, inherited: true}
			}
			return name, os.NewFile(uintptr(fd), name), nil
		}
		lastErr = err
		if !errors.Is(err, unix.EEXIST) {
			break
		}
	}
	return "", nil, &Error{Path: dir.Path(), Reason: "no new file can be made here", Err: lastErr}
}

// setOwnerMode sets owner and mode on an open file. created says this code
// made the file just now; any other file with more than one link is refused
// (the hard-link rule), and so is a file of ours that has gained a link.
func setOwnerMode(fd int, o Options, created bool) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("cannot be examined: %v", err)
	}
	info := trust.StatInfo(&st)
	switch {
	case info.IsRegular():
		if info.Nlink > 1 {
			if created {
				return fmt.Errorf("our new file has %d links; refusing to change it", info.Nlink)
			}
			return fmt.Errorf("has %d hard links and was not made by this run; its owner and mode are left alone", info.Nlink)
		}
	case info.IsDir():
	default:
		return errors.New("is not a regular file or directory")
	}
	if o.UID >= 0 || o.GID >= 0 {
		if err := unix.Fchown(fd, o.UID, o.GID); err != nil && !(errors.Is(err, unix.EPERM) && hasOwner(info, o)) {
			return fmt.Errorf("its owner cannot be set to %d:%d: %v", o.UID, o.GID, err)
		}
	}
	// After the chown, which clears set-id bits; the mode has none anyway.
	if err := unix.Fchmod(fd, uint32(o.Mode)); err != nil {
		return fmt.Errorf("its mode cannot be set: %v", err)
	}
	return nil
}

// hasOwner reports whether fstat already shows the owner and group asked for.
// It decides one case only: the kernel refused the chown with EPERM. In a user
// namespace a group outside the id map reads as the overflow id, and the
// kernel will not set that number on a file even when the file already shows
// it: a new file in a setgid directory of such a group is the case (MEASURED
// 2026-12-05 on an agent VM: a new file in the home comes out 0:65534, and
// chgrp 65534 on it is EPERM). Nothing is left to set there, so the file is
// kept as the kernel made it. Keeping it changes nothing about the file, so
// nobody gains access by this.
func hasOwner(info trust.Info, o Options) bool {
	return (o.UID < 0 || uint64(info.UID) == uint64(o.UID)) && (o.GID < 0 || uint64(info.GID) == uint64(o.GID))
}

func syncDir(dir *trust.Handle) { _ = unix.Fsync(dir.Fd()) }

// SetOwnerMode sets the owner and mode of an existing regular file. It refuses
// a link and a file with more than one hard link: it did not create the file,
// so the other links may name something that must not change.
func SetOwnerMode(dir *trust.Handle, name string, o Options) error {
	if err := checkDir(dir, name); err != nil {
		return err
	}
	if err := checkOptions(dir, name, o); err != nil {
		return err
	}
	fd, err := unix.Openat(dir.Fd(), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return refusal(dir, name, "is a symbolic link; a link's owner and mode are not changed", nil)
		}
		return refusal(dir, name, "cannot be opened", err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return refusal(dir, name, "cannot be examined", err)
	}
	if !trust.StatInfo(&st).IsRegular() {
		return refusal(dir, name, "is not a regular file", nil)
	}
	if o.DryRun {
		if st.Nlink > 1 {
			return refusal(dir, name, fmt.Sprintf("has %d hard links and was not made by this run; its owner and mode are left alone", st.Nlink), nil)
		}
		return nil
	}
	if err := setOwnerMode(fd, o, false); err != nil {
		return refusal(dir, name, err.Error(), nil)
	}
	return nil
}

// MoveAside renames name to name+"-real" within dir (a tool moved aside for its
// wrapper). The source may be a regular file or a link (moved as the link
// itself). If name-real exists it must be a regular file that is our own
// earlier one (o.Prev): a link there, to a directory or anywhere else, is
// refused, so the move can never land inside another directory.
func MoveAside(dir *trust.Handle, name string, o Options) (Outcome, error) {
	if err := checkDir(dir, name); err != nil {
		return "", err
	}
	real := name + "-real"
	if err := trust.ValidName(real); err != nil {
		return "", refusal(dir, real, err.Error(), nil)
	}
	src, err := inspect(dir, name, false)
	if err != nil {
		return "", err
	}
	switch src.Kind {
	case Regular, Symlink:
	case Missing:
		return "", refusal(dir, name, "does not exist, so there is nothing to move aside", nil)
	default:
		return "", refusal(dir, name, "is "+src.Kind.String()+"; only a file or a link is moved aside", nil)
	}
	dst, err := inspect(dir, real, true)
	if err != nil {
		return "", err
	}
	replace := false
	switch {
	case dst.Kind == Missing:
	case dst.Kind == Regular && o.Prev != nil && dst.SHA256 == *o.Prev:
		replace = true
	case dst.Kind == Regular:
		return "", refusal(dir, real, "exists and is not our own earlier file", nil)
	default:
		return "", refusal(dir, real, "exists and is "+dst.Kind.String()+", not our own earlier regular file", nil)
	}
	if o.DryRun {
		if replace {
			return Replaced, nil
		}
		return Moved, nil
	}
	if replace {
		err = unix.Renameat(dir.Fd(), name, dir.Fd(), real)
	} else {
		err = renameNoReplace(dir.Fd(), name, dir.Fd(), real)
	}
	if err != nil {
		if errors.Is(err, unix.EEXIST) {
			return "", refusal(dir, real, "appeared during the move", err)
		}
		return "", refusal(dir, name, "could not be moved aside", err)
	}
	syncDir(dir)
	if replace {
		return Replaced, nil
	}
	return Moved, nil
}

// EnsureDir makes the directory name in dir if it is missing, with o's owner
// and mode. An existing directory must pass the trust rule under dir's policy
// and is left as it is (never chmodded or chowned); anything else is refused.
func EnsureDir(dir *trust.Handle, name string, o Options) (Outcome, error) {
	if err := checkDir(dir, name); err != nil {
		return "", err
	}
	if err := checkOptions(dir, name, o); err != nil {
		return "", err
	}
	e, err := inspect(dir, name, false)
	if err != nil {
		return "", err
	}
	switch e.Kind {
	case Directory:
		h, err := dir.OpenDirAt(name)
		if err != nil {
			return "", err
		}
		h.Close()
		return Unchanged, nil
	case Missing:
	default:
		return "", refusal(dir, name, "exists and is "+e.Kind.String()+", not a directory", nil)
	}
	// macOS: what the new directory would inherit (CheckNewDirBelow).
	if err := CheckNewDirBelow(dir, 0); err != nil {
		return "", err
	}
	if o.DryRun {
		return Created, nil
	}
	if err := unix.Mkdirat(dir.Fd(), name, 0o700); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return "", refusal(dir, name, "appeared while being made", err)
		}
		return "", refusal(dir, name, "cannot be made", err)
	}
	if testHookAfterMkdir != nil {
		testHookAfterMkdir(dir.Fd(), name)
	}
	// Whatever refuses it from here takes it away again (PL2-7: a refused
	// open left it behind, named in no record).
	ok := false
	defer func() {
		if !ok {
			unix.Unlinkat(dir.Fd(), name, unix.AT_REMOVEDIR) // only an empty directory goes
		}
	}()
	// Reopened without following a link, and checked to be the new, empty
	// directory this process made before anything is changed on it.
	fd, err := unix.Openat(dir.Fd(), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.EACCES) {
		// PL2-7: its maker may not open it: the umask took the owner's
		// read permission (umask 0777 made it mode 0000).
		return "", refusal(dir, name, "was made without read permission for its owner, so it cannot be opened (a umask such as 0777 does that); it was taken away again", err)
	}
	if err != nil {
		return "", refusal(dir, name, "changed right after it was made", err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", refusal(dir, name, "cannot be examined", err)
	}
	info := trust.StatInfo(&st)
	if !info.IsDir() || uint64(info.UID) != uint64(unix.Geteuid()) || !emptyDir(fd) {
		return "", refusal(dir, name, "is not the empty directory just made", nil)
	}
	if err := dir.Policy().Judge(entryPath(dir, name), info); err != nil {
		return "", err
	}
	if err := checkMadeDir(dir, fd); err != nil {
		return "", err
	}
	if err := setOwnerMode(fd, o, true); err != nil {
		return "", refusal(dir, name, err.Error(), nil)
	}
	ok = true
	syncDir(dir)
	return Created, nil
}

// emptyDir reports whether the directory under fd has no entries.
func emptyDir(fd int) bool {
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return false
	}
	d := os.NewFile(uintptr(dup), "dir")
	defer d.Close()
	names, err := d.Readdirnames(1)
	return len(names) == 0 && errors.Is(err, io.EOF)
}

// MoveBack undoes MoveAside: name+"-real" goes back to name, which must not
// exist. For a wrapper that could not be installed after its tool moved.
func MoveBack(dir *trust.Handle, name string) error {
	if err := checkDir(dir, name); err != nil {
		return err
	}
	if err := renameNoReplace(dir.Fd(), name+"-real", dir.Fd(), name); err != nil {
		return refusal(dir, name, "could not be moved back from "+name+"-real", err)
	}
	syncDir(dir)
	return nil
}

// tempName matches this package's temporary files.
var tempName = regexp.MustCompile(`^\.sch-tmp-[0-9a-f]{16}$`)

// SweepTemps removes this package's temporary files that an interrupted run
// left in dir: regular, single-link, owned by this process's uid, named
// .sch-tmp-<16 hex>. In a trusted directory nobody else can create them.
func SweepTemps(dir *trust.Handle) ([]string, error) {
	if dir == nil || !dir.IsDir() {
		return nil, &Error{Path: "", Reason: "no trusted directory handle"}
	}
	dup, err := unix.FcntlInt(uintptr(dir.Fd()), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, &Error{Path: dir.Path(), Reason: "cannot be listed", Err: err}
	}
	d := os.NewFile(uintptr(dup), dir.Path())
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return nil, &Error{Path: dir.Path(), Reason: "cannot be listed", Err: err}
	}
	var removed []string
	for _, n := range names {
		if !tempName.MatchString(n) {
			continue
		}
		var st unix.Stat_t
		if unix.Fstatat(dir.Fd(), n, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			continue
		}
		info := trust.StatInfo(&st)
		if info.IsRegular() && info.Nlink == 1 && uint64(info.UID) == uint64(unix.Geteuid()) {
			if unix.Unlinkat(dir.Fd(), n, 0) == nil {
				removed = append(removed, n)
			}
		}
	}
	return removed, nil
}

var backupSuffixRe = regexp.MustCompile(`\.\d+\.\d{4}-\d{2}-\d{2}@\d{2}[:-]\d{2}[:-]\d{2}(?:-\d+)?~$`)

// CopyBesideDedup returns an existing 0600 single-link backup owned by this
// process beside name when its content matches name byte-for-byte (avoiding
// accumulating duplicate backups holding old secrets, matching v2 ucf_copy).
// Otherwise it creates a new 0600 copy via CopyBeside. The bool reports
// whether an existing backup was reused. On macOS a backup whose ACL reaches
// past its 0600 mode is never reused (MAC1-4).
func CopyBesideDedup(dir *trust.Handle, name string) (string, bool, error) {
	ent, err := copySource(dir, name)
	if err != nil {
		return "", false, err
	}
	if best := reusableCopy(dir, name, ent); best != "" {
		return best, true, nil
	}
	cp, err := CopyBeside(dir, name)
	if err != nil {
		return "", false, err
	}
	return cp, false, nil
}

// CheckCopy is CopyBesideDedup's check, for a dry run that makes no copy:
// it refuses where CopyBesideDedup would, which on macOS is a directory
// whose ACL a new 0600 copy would inherit an entry from that decision 31
// refuses, when no backup can be reused. Anywhere else it changes nothing
// and returns nil at once.
func CheckCopy(dir *trust.Handle, name string) error {
	if !NewFilesInherit() {
		return nil // Linux: nothing to judge (checkNewFile)
	}
	if err := checkDir(dir, name); err != nil {
		return err
	}
	err := checkNewIn(dir, 0o600)
	if err == nil {
		return nil
	}
	if ent, serr := copySource(dir, name); serr == nil && reusableCopy(dir, name, ent) != "" {
		return nil
	}
	return err
}

// copySource inspects (and hashes) the file CopyBesideDedup would copy.
func copySource(dir *trust.Handle, name string) (Entry, error) {
	if err := checkDir(dir, name); err != nil {
		return Entry{}, err
	}
	ent, err := inspect(dir, name, true)
	if err != nil {
		return Entry{}, err
	}
	if ent.Kind != Regular {
		if ent.Kind == Symlink {
			return Entry{}, refusal(dir, name, "is a symbolic link; it is not copied", nil)
		}
		return Entry{}, refusal(dir, name, "is not a regular file; it is not copied", nil)
	}
	return ent, nil
}

// reusableCopy is the newest backup of name that CopyBesideDedup may reuse
// for content ent, or "".
func reusableCopy(dir *trust.Handle, name string, ent Entry) string {
	// Open "." fresh so directory listing never shifts dir.Fd()'s offset.
	lfd, err := unix.Openat(dir.Fd(), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	df := os.NewFile(uintptr(lfd), dir.Path())
	names, rerr := df.Readdirnames(-1)
	df.Close()
	if rerr != nil {
		return ""
	}
	myUID := uint64(unix.Geteuid())
	best := ""
	for _, n := range names {
		loc := backupSuffixRe.FindStringIndex(n)
		if loc == nil || n[:loc[0]] != name {
			continue
		}
		// P1R1-2: filter metadata via fstatat(AT_SYMLINK_NOFOLLOW)
		// BEFORE opening or hashing so root never reads a foreign or
		// untrusted candidate in /etc (prevents R1b violations).
		meta, merr := inspect(dir, n, false)
		if merr != nil || meta.Kind != Regular {
			continue
		}
		if uint64(meta.Info.UID) != myUID || meta.Info.Perm() != 0o600 || meta.Info.Nlink != 1 || meta.Info.Size != ent.Info.Size {
			continue
		}
		cand, cerr := inspect(dir, n, true)
		if cerr != nil || cand.Kind != Regular || !cand.Info.SameFile(meta.Info) {
			continue
		}
		if uint64(cand.Info.UID) != myUID || cand.Info.Perm() != 0o600 || cand.Info.Nlink != 1 {
			continue
		}
		if cand.Info.Size == ent.Info.Size && cand.SHA256 == ent.SHA256 && n > best && !copyExposed(dir, n, cand.Info) {
			best = n
		}
	}
	return best
}

// CopyBeside makes a 0600 copy of the regular file name, next to it, named as
// v2 and Ansible name a backup: <name>.<pid>.<YYYY-MM-DD@HH:MM:SS>~ (with -N
// before the "~" if that is taken). It is complete before it has that name and
// never replaces anything. The copy belongs to the process that makes it.
func CopyBeside(dir *trust.Handle, name string) (string, error) {
	if err := checkDir(dir, name); err != nil {
		return "", err
	}
	sfd, err := unix.Openat(dir.Fd(), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return "", refusal(dir, name, "is a symbolic link; it is not copied", nil)
		}
		return "", refusal(dir, name, "cannot be opened", err)
	}
	src := os.NewFile(uintptr(sfd), name)
	defer src.Close()
	var st unix.Stat_t
	if err := unix.Fstat(sfd, &st); err != nil {
		return "", refusal(dir, name, "cannot be examined", err)
	}
	if !trust.StatInfo(&st).IsRegular() {
		return "", refusal(dir, name, "is not a regular file; it is not copied", nil)
	}
	tmp, f, err := createTemp(dir, 0o600, name)
	if err != nil {
		return "", err
	}
	done := false
	defer func() {
		f.Close()
		if !done {
			unix.Unlinkat(dir.Fd(), tmp, 0)
		}
	}()
	// 0600 on the descriptor before a byte is copied: the umask may have made it 0000.
	if err := unix.Fchmod(int(f.Fd()), 0o600); err != nil {
		return "", refusal(dir, name, "the copy's mode cannot be set", err)
	}
	if _, err := io.Copy(f, src); err != nil {
		return "", refusal(dir, name, "cannot be copied", err)
	}
	if err := f.Sync(); err != nil {
		return "", refusal(dir, name, "the copy could not be synced", err)
	}
	// UTC: time.Now().Format in local time opens whatever file $TZ names (I5-a).
	base := fmt.Sprintf("%s.%d.%s", name, os.Getpid(), time.Now().UTC().Format(copyTime))
	for n := 1; n <= 20; n++ {
		cand := base + "~"
		if n > 1 {
			cand = fmt.Sprintf("%s-%d~", base, n)
		}
		if err := trust.ValidName(cand); err != nil {
			return "", refusal(dir, name, "its copy's name would be too long", nil)
		}
		err := renameNoReplace(dir.Fd(), tmp, dir.Fd(), cand)
		if err == nil {
			done = true
			syncDir(dir)
			return cand, nil
		}
		if !errors.Is(err, unix.EEXIST) {
			return "", refusal(dir, name, "the copy could not be renamed into place", err)
		}
	}
	return "", refusal(dir, name, "no free name for its copy", nil)
}

// IsBackupName reports whether cand is a valid backup copy filename produced by
// CopyBeside for file inside the same directory (no path separators or traversal).
func IsBackupName(file, cand string) bool {
	if trust.ValidName(file) != nil || trust.ValidName(cand) != nil {
		return false
	}
	loc := backupSuffixRe.FindStringIndex(cand)
	return loc != nil && cand[:loc[0]] == file
}

// RemoveFile unlinks name inside dir if it is a regular file matching o.UID
// (when >= 0) and o.Prev (when non-nil). A missing file returns Unchanged;
// symlinks, non-regular files, wrong owners, and modified files are refused
// without unlinking. Pre-stats before opening so foreign files are never opened.
func RemoveFile(dir *trust.Handle, name string, o Options) (Outcome, error) {
	if err := checkDir(dir, name); err != nil {
		return "", err
	}
	meta, err := Stat(dir, name)
	if err != nil {
		return "", err
	}
	if meta.Kind == Missing {
		return Unchanged, nil
	}
	if meta.Kind != Regular {
		return "", refusal(dir, name, "is "+meta.Kind.String()+", not a regular file; left alone", nil)
	}
	if o.UID >= 0 && uint64(meta.Info.UID) != uint64(o.UID) {
		return "", refusal(dir, name, fmt.Sprintf("is owned by uid %d, not %d; left alone", meta.Info.UID, o.UID), nil)
	}
	if o.Prev != nil {
		ent, err := Inspect(dir, name)
		if err != nil {
			return "", err
		}
		if ent.Kind == Missing {
			return Unchanged, nil
		}
		if ent.Kind != Regular || !ent.Info.SameFile(meta.Info) {
			return "", refusal(dir, name, "changed while it was being checked; left alone", nil)
		}
		if ent.SHA256 != *o.Prev {
			return "", refusal(dir, name, "changed since sch wrote it; left alone", nil)
		}
	}
	if o.DryRun {
		return Removed, nil
	}
	if err := unix.Unlinkat(dir.Fd(), name, 0); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return Unchanged, nil
		}
		return "", refusal(dir, name, "cannot be removed", err)
	}
	syncDir(dir)
	return Removed, nil
}

// RemoveEmptyDir removes an empty directory name inside dir when it passes the
// directory's trust policy and o.UID (when >= 0). Missing or non-empty
// directories return Unchanged cleanly; symlinks and non-directories are refused.
func RemoveEmptyDir(dir *trust.Handle, name string, o Options) (Outcome, error) {
	if err := checkDir(dir, name); err != nil {
		return "", err
	}
	meta, err := Stat(dir, name)
	if err != nil {
		return "", err
	}
	if meta.Kind == Missing {
		return Unchanged, nil
	}
	if meta.Kind != Directory {
		return "", refusal(dir, name, "is "+meta.Kind.String()+", not a directory; left alone", nil)
	}
	if o.UID >= 0 && uint64(meta.Info.UID) != uint64(o.UID) {
		return "", refusal(dir, name, fmt.Sprintf("is owned by uid %d, not %d; left alone", meta.Info.UID, o.UID), nil)
	}
	if err := dir.Policy().Judge(entryPath(dir, name), meta.Info); err != nil {
		return "", err
	}
	// Judge checks mode and ownership only. Both preview and removal need
	// the descriptor checks too, including ACLs on private-group directories.
	sub, err := dir.OpenDirAt(name)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return Unchanged, nil
		}
		return "", refusal(dir, name, "directory cannot be opened", err)
	}
	defer sub.Close()
	info := sub.Info()
	if !info.IsDir() || !info.SameFile(meta.Info) || info.UID != meta.Info.UID {
		return "", refusal(dir, name, "directory changed while it was being checked; left alone", nil)
	}
	if o.DryRun {
		if emptyDir(sub.Fd()) {
			return Removed, nil
		}
		return Unchanged, nil
	}
	if err := unix.Unlinkat(dir.Fd(), name, unix.AT_REMOVEDIR); err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST) || errors.Is(err, unix.EBUSY) {
			return Unchanged, nil
		}
		return "", refusal(dir, name, "directory cannot be removed", err)
	}
	syncDir(dir)
	return Removed, nil
}

// RestoreBackup atomically restores name from a verified single-link 0600
// backup copy in dir matching backupSHA, then deletes the backup copy.
// Refuses without modifying either file if backup is missing/tampered/wrong-owner
// or if live name does not match o.Prev (when non-nil).
func RestoreBackup(dir *trust.Handle, name, backup string, backupSHA [32]byte, maxBytes int64, o Options) (Outcome, error) {
	return RestoreBackupFunc(dir, name, backup, backupSHA, maxBytes, o, nil)
}

// RestoreBackupFunc is RestoreBackup, except that what is put back is
// transform of the verified copy's bytes (P2C3-1: a copy of a merged npmrc
// without sch's block). A transform error refuses, and changes neither file.
// Where the copy is is left to remove's refusal (root.Refusal), which names
// every copy once, by its full path.
func RestoreBackupFunc(dir *trust.Handle, name, backup string, backupSHA [32]byte, maxBytes int64, o Options, transform func([]byte) ([]byte, error)) (Outcome, error) {
	if err := checkDir(dir, name); err != nil {
		return "", err
	}
	if !IsBackupName(name, backup) {
		return "", refusal(dir, name, "recorded backup name is invalid; left alone", nil)
	}
	wantUID := uint64(unix.Geteuid())
	if o.UID >= 0 {
		wantUID = uint64(o.UID)
	}
	bmeta, err := Stat(dir, backup)
	if err != nil {
		return "", err
	}
	if bmeta.Kind == Missing {
		return "", refusal(dir, name, "backup copy "+backup+" is missing; left alone", nil)
	}
	if bmeta.Kind != Regular || uint64(bmeta.Info.UID) != wantUID || bmeta.Info.Perm() != 0o600 || bmeta.Info.Nlink != 1 {
		return "", refusal(dir, name, "backup copy "+backup+" has unexpected type, owner, mode, or link count; left alone", nil)
	}
	bent, data, err := ReadFile(dir, backup, maxBytes)
	if err != nil {
		return "", err
	}
	if bent.Kind != Regular || !bent.Info.SameFile(bmeta.Info) || uint64(bent.Info.UID) != wantUID || bent.Info.Perm() != 0o600 || bent.Info.Nlink != 1 {
		return "", refusal(dir, name, "backup copy "+backup+" changed while it was being read; left alone", nil)
	}
	if bent.SHA256 != backupSHA {
		return "", refusal(dir, name, "backup copy "+backup+" does not match its recorded sha256; left alone", nil)
	}
	// P2C1-2 (S3C2R3-2): refuse restore when the parent directory carries a
	// default POSIX ACL (which createTemp would inherit and fchmod would
	// unmask, exposing a restored secret to named ACL entries) or the backup
	// itself carries an access ACL.
	if bent.ACLRefusal != "" {
		return "", refusal(dir, name, "backup copy "+backup+" "+bent.ACLRefusal+"; left alone", nil)
	}
	if bent.DirDefaultACL {
		return "", refusal(dir, name, "parent directory has a default ACL, which a restore would inherit; left alone", nil)
	}
	if bent.ACL {
		return "", refusal(dir, name, "backup copy "+backup+" has an ACL, which a restore would not keep; left alone", nil)
	}
	if transform != nil {
		out, terr := transform(data)
		if terr != nil {
			return "", refusal(dir, name, terr.Error()+"; left alone", nil)
		}
		data = out
	}

	meta, err := Stat(dir, name)
	if err != nil {
		return "", err
	}
	if meta.Kind != Missing && meta.Kind != Regular {
		return "", refusal(dir, name, "is "+meta.Kind.String()+", not a regular file; left alone", nil)
	}
	if meta.Kind == Regular && o.UID >= 0 && uint64(meta.Info.UID) != uint64(o.UID) {
		return "", refusal(dir, name, fmt.Sprintf("is owned by uid %d, not %d; left alone", meta.Info.UID, o.UID), nil)
	}
	if meta.Kind == Regular {
		ent, _, rerr := ReadFile(dir, name, maxBytes)
		if rerr != nil {
			return "", rerr
		}
		if ent.Kind != Regular || !ent.Info.SameFile(meta.Info) {
			return "", refusal(dir, name, "changed while it was being checked; left alone", nil)
		}
		if ent.ACLRefusal != "" {
			return "", refusal(dir, name, ent.ACLRefusal+"; left alone", nil)
		}
		if ent.ACL {
			return "", refusal(dir, name, "has an ACL, which a restore would not keep, so who may read it could change; left alone", nil)
		}
		if ent.DirDefaultACL {
			return "", refusal(dir, name, "parent directory has a default ACL, which a restore would inherit; left alone", nil)
		}
		if o.Prev != nil && ent.SHA256 != *o.Prev {
			return "", refusal(dir, name, "changed since sch wrote it; left alone", nil)
		}
	} else if o.Prev != nil {
		return "", refusal(dir, name, "is missing, so backup "+backup+" was left in place", nil)
	}

	if _, err := CreateOrReplace(dir, name, data, o); err != nil {
		return "", err
	}
	if o.DryRun {
		return Restored, nil
	}
	// Remove the backup copy only if it is still the verified single-link regular file.
	if curB, serr := Stat(dir, backup); serr == nil && curB.Kind == Regular && curB.Info.SameFile(bent.Info) && curB.Info.Nlink == 1 {
		if uerr := unlinkBackupAt(dir.Fd(), backup, 0); uerr != nil && !errors.Is(uerr, unix.ENOENT) {
			return Restored, refusal(dir, backup, "restored file, but backup copy could not be removed", uerr)
		}
	}
	syncDir(dir)
	return Restored, nil
}

// unlinkBackupAt is defaultUnlinkBackupAt in production; unit tests replace it
// to verify P2C1-15 trailing backup unlink error accounting.
var unlinkBackupAt = defaultUnlinkBackupAt

func defaultUnlinkBackupAt(dirfd int, path string, flags int) error {
	return unix.Unlinkat(dirfd, path, flags)
}

// CheckNoDefaultACL refuses a parent that would make the next rewrite unsafe. During
// preview check the nearest existing parent, before creating directories.
func CheckNoDefaultACL(h *trust.Handle) error {
	if NewFilesInherit() {
		return nil
	} // macOS judges the proposed mode in CheckNewBelow.
	acl, err := trust.HasDefaultACL(h.Fd())
	if err != nil {
		return err
	}
	if acl {
		return errors.New("default ACL would be inherited by the new configuration file")
	}
	return nil
}
