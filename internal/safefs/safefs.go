//go:build linux || darwin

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
	"time"

	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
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
}

// Error is a refusal or a failure, naming the entry.
type Error struct {
	Path   string
	Reason string
	Err    error
}

func (e *Error) Error() string {
	s := trust.Quote(e.Path) + ": " + e.Reason
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

func (e *Error) Unwrap() error { return e.Err }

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

// Entry is what Inspect found at a name.
type Entry struct {
	Kind   Kind
	Info   trust.Info
	SHA256 [32]byte // Regular, when hashed
	Target string   // Symlink
}

// Inspect looks at name in dir without following it. A regular file's content
// is hashed; a link's target is read.
func Inspect(dir *trust.Handle, name string) (Entry, error) {
	return inspect(dir, name, true)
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

func metaMatches(info trust.Info, o Options) bool {
	return info.Perm() == uint32(o.Mode) &&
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
		if replace {
			return Replaced, nil
		}
		return Created, nil
	}
	if err := writeAndRename(dir, name, content, o, replace); err != nil {
		return "", err
	}
	if replace {
		return Replaced, nil
	}
	return Created, nil
}

// writeAndRename writes content to a new temporary file, sets owner and mode on
// its descriptor, and renames it to name (replacing, or not).
func writeAndRename(dir *trust.Handle, name string, content []byte, o Options, replace bool) error {
	tmp, f, err := createTemp(dir)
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
	if err := setOwnerMode(int(f.Fd()), o, true); err != nil {
		return refusal(dir, name, err.Error(), nil)
	}
	if replace {
		err = unix.Renameat(dir.Fd(), tmp, dir.Fd(), name)
	} else {
		err = renameNoReplace(dir.Fd(), tmp, dir.Fd(), name)
	}
	if err != nil {
		if errors.Is(err, unix.EEXIST) {
			return refusal(dir, name, "appeared while the new file was written", err)
		}
		return refusal(dir, name, "the new file could not be renamed into place", err)
	}
	renamed = true
	syncDir(dir)
	return nil
}

// randName makes temporary names; a variable so a test can force a collision.
var randName = func() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand does not fail on Linux or macOS
	}
	return ".sch-tmp-" + hex.EncodeToString(b[:])
}

// createTemp makes a new 0600 file in dir. O_EXCL|O_NOFOLLOW: never one that is
// there already, and never through a link someone left at the name.
func createTemp(dir *trust.Handle) (string, *os.File, error) {
	var lastErr error
	for i := 0; i < 8; i++ {
		name := randName()
		fd, err := unix.Openat(dir.Fd(), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err == nil {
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
		if err := unix.Fchown(fd, o.UID, o.GID); err != nil {
			return fmt.Errorf("its owner cannot be set to %d:%d: %v", o.UID, o.GID, err)
		}
	}
	// After the chown, which clears set-id bits; the mode has none anyway.
	if err := unix.Fchmod(fd, uint32(o.Mode)); err != nil {
		return fmt.Errorf("its mode cannot be set: %v", err)
	}
	return nil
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
	if o.DryRun {
		return Created, nil
	}
	if err := unix.Mkdirat(dir.Fd(), name, 0o700); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return "", refusal(dir, name, "appeared while being made", err)
		}
		return "", refusal(dir, name, "cannot be made", err)
	}
	h, err := dir.OpenDirAt(name)
	if err != nil {
		return "", err
	}
	defer h.Close()
	if err := setOwnerMode(h.Fd(), o, true); err != nil {
		return "", refusal(dir, name, err.Error(), nil)
	}
	syncDir(dir)
	return Created, nil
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
	tmp, f, err := createTemp(dir)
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
	base := fmt.Sprintf("%s.%d.%s", name, os.Getpid(), time.Now().Format("2006-01-02@15:04:05"))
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
