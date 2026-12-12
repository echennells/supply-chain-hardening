//go:build linux || darwin

// Package trust holds the one trust rule of supply-chain-hardening (engineering
// rules 1.1 and 1.10). Every other package asks this one; none has a second rule.
//
// A path is trusted for root when it and every directory above it are owned by
// root and not writable by group or others, and every link on the way is owned
// by root. For a non-root caller, components owned by the caller count as well.
//
// The rule is checked on descriptors: the walk starts at an open root directory
// and takes one component at a time with openat(O_NOFOLLOW) and fstat, so the
// thing judged is the thing opened. Links are read and followed by this code,
// never by the kernel, up to MaxLinks; a ".." never climbs above the root.
// What comes back is an open Handle, so callers act on the descriptor and never
// look the path up again.
package trust

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// MaxLinks is the most symbolic links one lookup follows (Linux's MAXSYMLINKS).
const MaxLinks = 40

// maxLinkTarget is the longest link target read (PATH_MAX).
const maxLinkTarget = 4096

// Policy says whose components, besides root's, a lookup accepts.
type Policy struct {
	uid    int // also accepted owner; -1: root only
	upgGID int // the user's private group, whose write bit is accepted; -1: none
	// outsideGroup: decision 17's exception applies (RootCaller only).
	outsideGroup bool
	// noChown: decision 21 read-only commands (preflight, --dry-run, verify):
	// check every non-mutating precondition and skip fchownat, so ctime is
	// untouched. Under RootCaller it previews decision 17; under RootTool it
	// means decision 40's test is never made, so its exception never holds.
	noChown bool
	// ownerOutside: decision 40 (RootTool only): a component whose only
	// fault is its owner is accepted when the kernel confirms that the owner
	// is outside the id map of the user namespace sch runs in
	// (idmap_linux.go, platformOwnerOutsideIDMap).
	ownerOutside bool
}

// Root is the policy for root: every component must be root's.
func Root() Policy { return Policy{uid: -1, upgGID: -1} }

// RootCaller is the policy for root's own per-user files when root itself is
// the caller of "sch apply": Root(), plus decision 17's one exception, a
// directory whose group is outside the id map of the user namespace
// (idmap_linux.go). It is for nothing else: root's system half
// (sch root-apply) is judged with Root(), and an executable never gets the
// exception, whatever policy asks (OpenExec, ResolveExec).
func RootCaller() Policy { return Policy{uid: -1, upgGID: -1, outsideGroup: true} }

// RootCallerReadOnly is RootCaller for read-only commands (sch preflight and
// sch apply --dry-run; decision 21). It checks every non-mutating part of
// decision 17 and skips fchownat so directory ctime is never bumped during a
// read-only run. Real sch apply always uses RootCaller and verifies with
// fchownat before writing.
func RootCallerReadOnly() Policy {
	return Policy{uid: -1, upgGID: -1, outsideGroup: true, noChown: true}
}

// RootTool is the policy for a tool root runs as the caller of sch apply
// --home-only (decisions 38 and 40), for the directories of the PATH it gives
// that tool, and for the tool's interpreter: every component of the path to
// it, each link on the way and the file itself is root's and not writable by
// group or others, as for Root(). Decision 40's one exception: a component
// whose owner is an id outside the user namespace sch runs in counts as
// root's when the kernel confirms it (idmap_linux.go). A read-only mount
// counts for nothing (decision 40: an ordinary user can make one). It never
// takes decision 17's exception, and OpenExec's nosuid rule still applies.
// It is never for data a tool loads from a place sch names (a Corepack
// cache): that is judged by Root().
func RootTool() Policy { return Policy{uid: -1, upgGID: -1, ownerOutside: true} }

// RootToolReadOnly is RootTool for the read-only commands, sch verify and
// preflight --home-only and apply --home-only --dry-run (decision 21): they
// make no fchownat call, so decision 40's test is never made and its
// exception never holds there. The refusal says so.
func RootToolReadOnly() Policy {
	return Policy{uid: -1, upgGID: -1, ownerOutside: true, noChown: true}
}

// IsRootTool reports whether p is RootTool() or RootToolReadOnly().
func (p Policy) IsRootTool() bool { return p.ownerOutside }

// ReadOnly reports whether p is a read-only command's policy
// (RootCallerReadOnly, RootToolReadOnly): it makes no fchownat call.
func (p Policy) ReadOnly() bool { return p.noChown }

// plain is the policy without decision 17's exception. Decision 40's stays:
// it is for executables (an exception to decision 21's "never OpenExec").
// noChown stays too, so a read-only command never asks the kernel.
func (p Policy) plain() Policy {
	p.outsideGroup = false
	return p
}

// User is the policy for a non-root caller: components owned by root or by uid.
// User(0) is Root().
func User(uid int) Policy {
	if uid <= 0 {
		return Root()
	}
	return Policy{uid: uid, upgGID: -1}
}

// UID is the extra owner the policy accepts, or -1 for root only.
func (p Policy) UID() int { return p.uid }

// PrivateGroup is the group whose write bit the policy accepts, or -1.
func (p Policy) PrivateGroup() int { return p.upgGID }

func (p Policy) String() string {
	if p.ownerOutside {
		return "root, or an owner the kernel confirms is outside this user namespace"
	}
	if p.uid < 0 {
		return "root"
	}
	s := "root or uid " + strconv.Itoa(p.uid)
	if p.upgGID >= 0 {
		s += " (private group " + strconv.Itoa(p.upgGID) + ")"
	}
	return s
}

func (p Policy) owns(uid uint32) bool {
	return uid == 0 || (p.uid > 0 && uint64(uid) == uint64(p.uid))
}

// Judge applies the rule to one opened component's fstat (a directory or a
// file). It is the rule itself; walk calls it on every component.
func (p Policy) Judge(path string, info Info) error {
	if !p.owns(info.UID) {
		reason := "not owned by root"
		if p.uid > 0 {
			reason = "owned by neither root nor uid " + strconv.Itoa(p.uid)
		}
		return refuse(path, reason, info)
	}
	if info.Mode&0o002 != 0 {
		return refuse(path, "writable by others", info)
	}
	if info.Mode&0o020 != 0 && !(p.upgGID >= 0 && uint64(info.GID) == uint64(p.upgGID)) {
		return refuse(path, "writable by group", info)
	}
	return nil
}

// Error is a refusal. It names the component, and its owner and mode when known.
type Error struct {
	Path   string // the component judged, as resolved so far (for messages only)
	Reason string
	Owner  int64  // uid, or -1 when not known
	Group  int64  // gid, or -1 when not known
	Mode   uint32 // st_mode (type and permission bits), or 0 when not known
	Err    error  // the system error, if one caused the refusal
}

// ChangedBy names who, besides root, can change the component a refusal
// names, when that is why it was refused (decision 41's first reason): its
// owner, its group's members, every account, or whoever made the user
// mount it sits on. "" for a refusal of another kind.
func (e *Error) ChangedBy() string {
	switch {
	case strings.HasPrefix(e.Reason, "a link not owned by root"), strings.HasPrefix(e.Reason, "a link owned by neither"):
		return fmt.Sprintf("the owner of that link, uid %d", e.Owner)
	case strings.HasPrefix(e.Reason, "not owned by root"), strings.HasPrefix(e.Reason, "owned by neither"):
		return fmt.Sprintf("its owner, uid %d", e.Owner)
	case strings.HasPrefix(e.Reason, "writable by others"):
		return "every account"
	case strings.HasPrefix(e.Reason, "writable by group"):
		return fmt.Sprintf("every member of its group, gid %d", e.Group)
	case strings.HasPrefix(e.Reason, "on a filesystem mounted nosuid"):
		return "whoever made that mount, which an ordinary user can do, with any owner on its files"
	}
	return ""
}

func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString(Quote(e.Path))
	b.WriteString(": ")
	b.WriteString(e.Reason)
	if e.Owner >= 0 {
		fmt.Fprintf(&b, " (%s, owner uid %d, mode %04o)", kindWord(e.Mode), e.Owner, e.Mode&0o7777)
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

func (e *Error) Unwrap() error { return e.Err }

func refuse(path, reason string, info Info) *Error {
	return &Error{Path: path, Reason: reason, Owner: int64(info.UID), Group: int64(info.GID), Mode: info.Mode}
}

func failed(path, reason string, err error) *Error {
	return &Error{Path: path, Reason: reason, Owner: -1, Group: -1, Err: err}
}

func kindWord(mode uint32) string {
	switch mode & unix.S_IFMT {
	case unix.S_IFDIR:
		return "dir"
	case unix.S_IFREG:
		return "file"
	case unix.S_IFLNK:
		return "link"
	default:
		return "special file"
	}
}

// Quote returns s as it can be printed on one line: bare when it is plain
// printable ASCII, Go-quoted in ASCII otherwise (a hostile name cannot add a
// line). The quoted form is ASCII too (MAC2-4): a message that names a path
// with other bytes stays printable ASCII, so report.Quote prints it as it is
// and a command in it (ShellWord) can still be pasted.
func Quote(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || c == '"' || c == '\\' {
			return strconv.QuoteToASCII(s)
		}
	}
	if s == "" {
		return `""`
	}
	return s
}

// ShellWord returns s as one word that bash, zsh and other POSIX shells read
// back as exactly s, in printable ASCII, for the commands a refusal prints
// (MAC2-4): bare when every byte is one no shell treats specially, single-
// quoted when s is printable ASCII, and otherwise in ANSI-C quotes ($'...',
// which bash, zsh and ksh read; dash and fish do not) with every byte outside
// printable ASCII, and ', \ and !, written \xHH. The same rule as remove's
// way-out paths (P2D2-6).
func ShellWord(s string) string {
	bare := s != ""
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_./+-:@%,=~", c) >= 0) || c == '~' && i == 0 {
			bare = false
			break
		}
	}
	if bare {
		return s
	}
	printable := true
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			printable = false
			break
		}
	}
	if printable {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	var b strings.Builder
	b.WriteString("$'")
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '\'' || c == '\\' || c == '!' {
			fmt.Fprintf(&b, `\x%02x`, c)
		} else {
			b.WriteByte(c)
		}
	}
	b.WriteString("'")
	return b.String()
}

// Info is what fstat said about a component.
type Info struct {
	Mode  uint32 // st_mode: type and permission bits
	UID   uint32
	GID   uint32
	Nlink uint64
	Dev   uint64
	Ino   uint64
	Size  int64
}

// StatInfo converts a stat result (the field types differ by platform).
func StatInfo(st *unix.Stat_t) Info {
	return Info{
		Mode:  uint32(st.Mode),
		UID:   st.Uid,
		GID:   st.Gid,
		Nlink: uint64(st.Nlink),
		Dev:   uint64(st.Dev),
		Ino:   uint64(st.Ino),
		Size:  st.Size,
	}
}

func (i Info) IsDir() bool     { return i.Mode&unix.S_IFMT == unix.S_IFDIR }
func (i Info) IsRegular() bool { return i.Mode&unix.S_IFMT == unix.S_IFREG }
func (i Info) IsLink() bool    { return i.Mode&unix.S_IFMT == unix.S_IFLNK }

// Perm is the permission bits, special bits included.
func (i Info) Perm() uint32 { return i.Mode & 0o7777 }

// SameFile reports whether two infos are the same inode.
func (i Info) SameFile(o Info) bool { return i.Dev == o.Dev && i.Ino == o.Ino }

type idmapKey struct {
	dev  uint64
	ino  uint64
	uid  uint32
	gid  uint32
	mode uint32
}

type idmapEntry struct {
	ok       bool
	ctimSec  int64
	ctimNsec int64
}

// Resolver walks paths from one open root directory: "/" in production, a fake
// root in tests. Absolute link targets restart at that root, and ".." never
// climbs above it.
type Resolver struct {
	fd   int
	name string // the root as given, for messages

	mu                sync.Mutex
	idmapCache        map[idmapKey]idmapEntry
	ownerCache        map[ownerKey]ownerEntry
	outsideAccepted   map[string]bool
	outsideUnverified map[string]bool
}

// OutsideAcceptedDirs returns sorted paths accepted under decision 17/21 after
// passing the full fchownat verification on this Resolver.
func (r *Resolver) OutsideAcceptedDirs() []string {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return sortedKeys(r.outsideAccepted)
}

// OutsideUnverifiedDirs returns sorted paths passing the read-only decision 17
// preconditions under RootCallerReadOnly (fchownat skipped; decision 21).
func (r *Resolver) OutsideUnverifiedDirs() []string {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return sortedKeys(r.outsideUnverified)
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// System is the resolver for the real root, "/".
func System() (*Resolver, error) { return Open("/") }

// Open makes a resolver rooted at dir. The root itself is judged on every
// lookup. A relative dir is refused: it would be found from the working
// directory.
func Open(dir string) (*Resolver, error) {
	if !strings.HasPrefix(dir, "/") {
		return nil, failed(dir, "the root must be an absolute path", nil)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, failed(dir, "the root cannot be opened", err)
	}
	return &Resolver{fd: fd, name: dir}, nil
}

// Close releases the root. Handles already returned stay usable, except for
// their own child lookups.
func (r *Resolver) Close() error {
	if r.fd < 0 {
		return nil
	}
	err := unix.Close(r.fd)
	r.fd = -1
	return err
}

// OpenDir returns a handle on the trusted directory at path.
func (r *Resolver) OpenDir(path string, p Policy) (*Handle, error) {
	h, _, err := r.lookup(path, p, wantDir)
	return h, err
}

// OpenFile returns a read-only handle on the trusted regular file at path.
func (r *Resolver) OpenFile(path string, p Policy) (*Handle, error) {
	h, _, err := r.lookup(path, p, wantFile)
	return h, err
}

// OpenExec is OpenFile for a file root will execute or copy into a place root
// executes from: it must also have an execute bit and not sit on a filesystem
// mounted nosuid. Every mount an unprivileged user can make (udisks under
// /media, fstab "user") is nosuid, and its owners and modes are whatever the
// user put in the image. Configuration destinations are not held to this:
// hardened hosts mount /var nosuid.
//
// Decision 17's exception never applies here: what root executes sits below
// directories that pass the plain rule.
func (r *Resolver) OpenExec(path string, p Policy) (*Handle, error) {
	h, err := r.OpenFile(path, p.plain())
	if err != nil {
		return nil, err
	}
	if err := h.CheckExec(); err != nil {
		h.Close()
		return nil, err
	}
	return h, nil
}

// ResolveExec judges path as an executable under p without requiring read
// permission on the binary itself, so a non-root caller can verify an
// execute-only binary such as 04511/04111 /usr/bin/sudo. It walks with the
// same trust function, checks the execute bit and nosuid, and returns the
// resolved host path. Under a user policy the platforms differ (I4-f): Linux
// (O_PATH) judges an execute-only binary the caller cannot read; macOS
// refuses it, since its no-read fallback is for the root policy only.
func (r *Resolver) ResolveExec(path string, p Policy) (string, error) {
	_, hostPath, err := r.lookup(path, p.plain(), wantExec)
	return hostPath, err
}

// CheckExec applies OpenExec's extra rule to a file handle. A handle that was
// looked up with decision 17's exception is refused: it may sit below a
// directory the plain rule refuses.
func (h *Handle) CheckExec() error {
	if h.policy.outsideGroup {
		return failed(h.path, "was not looked up as an executable", nil)
	}
	return checkExecFD(h.Fd(), h.path, h.info)
}

func checkExecFD(fd int, path string, info Info) error {
	if !info.IsRegular() {
		return refuse(path, "not a regular file", info)
	}
	if info.Mode&0o111 == 0 {
		return refuse(path, "not executable", info)
	}
	nosuid, err := onNosuidMount(fd)
	if err != nil {
		return failed(path, "its filesystem cannot be examined", err)
	}
	if nosuid {
		return refuse(path, "on a filesystem mounted nosuid (a user mount); root does not run or copy executables from there", info)
	}
	return nil
}

func (r *Resolver) hostPath(path string) string {
	if r == nil || r.name == "/" {
		return path
	}
	return r.name + path
}

// HostPath is where a handle's file is on the host: Path below the resolver
// root. The same as Path for the system resolver. For messages, and for the
// macOS exec of a file just judged (macOS cannot exec a descriptor).
func (h *Handle) HostPath() string {
	return h.r.hostPath(h.path)
}

func (r *Resolver) lookup(path string, p Policy, want kind) (*Handle, string, error) {
	comps, err := components(path)
	if err != nil {
		return nil, "", err
	}
	root, err := r.rootFrame()
	if err != nil {
		return nil, "", err
	}
	return r.walk(root, true, comps, p, want)
}

// components splits a clean absolute path. Anything else is refused: callers
// pass paths they built, and a "." or ".." there is a mistake or a trick.
func components(path string) ([]string, error) {
	switch {
	case path == "" || path[0] != '/':
		return nil, failed(path, "not an absolute path", nil)
	case strings.IndexByte(path, 0) >= 0:
		return nil, failed(path, "contains a NUL byte", nil)
	case len(path) > maxLinkTarget:
		return nil, failed(path[:64]+"...", "longer than PATH_MAX", nil)
	case filepath.Clean(path) != path:
		return nil, failed(path, "not a clean path (it has \".\", \"..\", \"//\" or a trailing \"/\")", nil)
	case path == "/":
		return nil, nil
	}
	return strings.Split(path[1:], "/"), nil
}

type kind int

const (
	wantDir kind = iota
	wantFile
	wantExec
)

// frame is one directory on the walk's stack.
type frame struct {
	fd       int
	path     string // physical path below the root, for messages and Handle.Path
	own      bool   // the walk opened fd and must close it
	walkOnly bool   // opened for walking only (O_PATH): reopened before it is returned
}

func (r *Resolver) rootFrame() (frame, error) {
	if r.fd < 0 {
		return frame{}, failed(r.name, "the resolver is closed", nil)
	}
	return frame{fd: r.fd, path: "/"}, nil
}

func join(dir, name string) string {
	if dir == "/" {
		return "/" + name
	}
	return dir + "/" + name
}

// walk is the trust function. It starts at start (borrowed, judged first),
// takes comps one at a time, follows links it may follow, and returns a handle
// on what the last component names. atRoot says that start is the resolver
// root; below any other start, a ".." that would leave start is refused.
func (r *Resolver) walk(start frame, atRoot bool, comps []string, p Policy, want kind) (*Handle, string, error) {
	stack := []frame{start}
	defer func() {
		for _, f := range stack {
			if f.own {
				unix.Close(f.fd)
			}
		}
	}()
	if _, err := r.statJudge(start, p); err != nil {
		return nil, "", err
	}
	links := 0
	for len(comps) > 0 {
		c := comps[0]
		comps = comps[1:]
		cur := stack[len(stack)-1]
		switch c {
		case "", ".":
			continue
		case "..":
			if len(stack) == 1 {
				reason := "a \"..\" here would climb above the root"
				if !atRoot {
					reason = "a \"..\" here would leave the starting directory"
				}
				return nil, "", failed(cur.path, reason, nil)
			}
			if cur.own {
				unix.Close(cur.fd)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		path := join(cur.path, c)
		var st unix.Stat_t
		if err := unix.Fstatat(cur.fd, c, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, "", lookupError(path, err)
		}
		info := StatInfo(&st)
		last := len(comps) == 0
		switch info.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			// The owner judged and the target read come from one descriptor
			// on the link itself, so no swap between them is possible.
			target, linfo, err := readLinkFD(cur.fd, c, path)
			if err != nil {
				return nil, "", err
			}
			// A link's own mode means nothing (rule 1.10); its owner does.
			// Under RootTool, an owner outside the user namespace counts as
			// root's when the kernel confirms it (decision 40).
			if !p.owns(linfo.UID) {
				reason := "a link not owned by root"
				if p.uid > 0 {
					reason = "a link owned by neither root nor uid " + strconv.Itoa(p.uid)
				}
				if ok, why := r.linkOwnerOutside(cur.fd, c, path, linfo, p); !ok {
					return nil, "", withWhy(refuse(path, reason, linfo), why)
				}
			}
			links++
			if links > MaxLinks {
				return nil, "", failed(path, fmt.Sprintf("more than %d links on the way", MaxLinks), nil)
			}
			if strings.HasPrefix(target, "/") {
				for _, f := range stack {
					if f.own {
						unix.Close(f.fd)
					}
				}
				root, err := r.rootFrame()
				if err != nil {
					stack = nil
					return nil, "", err
				}
				stack = []frame{root}
				atRoot = true
				if _, err := r.statJudge(root, p); err != nil {
					return nil, "", err
				}
			}
			comps = append(strings.Split(target, "/"), comps...)
		case unix.S_IFDIR:
			// Linux: O_PATH, so a directory the caller may search but not
			// list can still be walked through (the kernel's own rule).
			fd, err := unix.Openat(cur.fd, c, walkDirFlags|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return nil, "", lookupError(path, err)
			}
			f := frame{fd: fd, path: path, own: true, walkOnly: walkDirFlags != unix.O_RDONLY}
			stack = append(stack, f)
			if _, err := r.statJudge(f, p); err != nil {
				return nil, "", err
			}
		case unix.S_IFREG:
			if !last {
				return nil, "", failed(path, "not a directory", unix.ENOTDIR)
			}
			if want == wantDir {
				return nil, "", failed(path, "not a directory", unix.ENOTDIR)
			}
			if want == wantExec {
				if err := checkExecLeaf(cur.fd, c, path, p); err != nil {
					return nil, "", err
				}
				return nil, r.hostPath(path), nil
			}
			// O_NONBLOCK: if the entry became a FIFO since fstatat, open does not hang.
			fd, err := unix.Openat(cur.fd, c, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
			if err != nil {
				return nil, "", lookupError(path, err)
			}
			f := frame{fd: fd, path: path, own: true}
			got, err := r.statJudge(f, p)
			if err != nil {
				unix.Close(fd)
				return nil, "", err
			}
			if !got.IsRegular() {
				unix.Close(fd)
				return nil, "", refuse(path, "changed while being checked", got)
			}
			return newHandle(r, fd, path, got, p), r.hostPath(path), nil
		default:
			return nil, "", refuse(path, "not a regular file or a directory", info)
		}
	}
	top := stack[len(stack)-1]
	if want != wantDir {
		return nil, "", failed(top.path, "is a directory, not a file", unix.EISDIR)
	}
	info, err := r.statJudge(top, p)
	if err != nil {
		return nil, "", err
	}
	switch {
	case top.walkOnly:
		// A handle must be usable for fsync and listing: reopen it readable,
		// and judge what was opened.
		fd, err := unix.Openat(top.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, "", lookupError(top.path, err)
		}
		got, err := r.statJudge(frame{fd: fd, path: top.path}, p)
		if err == nil && !got.SameFile(info) {
			err = refuse(top.path, "changed while being checked", got)
		}
		if err != nil {
			unix.Close(fd)
			return nil, "", err
		}
		return newHandle(r, fd, top.path, got, p), r.hostPath(top.path), nil
	case top.own:
		fd := top.fd
		stack = stack[:len(stack)-1] // the handle takes it over
		return newHandle(r, fd, top.path, info, p), r.hostPath(top.path), nil
	default:
		fd, err := unix.FcntlInt(uintptr(top.fd), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, "", failed(top.path, "cannot be duplicated", err)
		}
		return newHandle(r, fd, top.path, info, p), r.hostPath(top.path), nil
	}
}

// statJudge fstats an opened component and applies the policy to it without
// Resolver-level memoization (used for leaf executables where outsideGroup is
// always cleared).
func statJudge(f frame, p Policy) (Info, error) {
	return (*Resolver)(nil).statJudge(f, p)
}

// statJudge fstats an opened component and applies the policy to it, memoizing
// verified decision 17 directory probes per (dev, ino, uid, gid, mode, ctime)
// on r (decision 21).
func (r *Resolver) statJudge(f frame, p Policy) (Info, error) {
	var st unix.Stat_t
	if err := unix.Fstat(f.fd, &st); err != nil {
		return Info{}, failed(f.path, "cannot be examined", err)
	}
	info := StatInfo(&st)
	if err := p.Judge(f.path, info); err != nil && !r.checkOutsideIDMap(f.fd, f.path, info, p) {
		ok, why := r.checkOwnerOutside(f.fd, f.path, info, p, false)
		if !ok {
			var te *Error
			if errors.As(err, &te) {
				return info, withWhy(te, why)
			}
			return info, err
		}
	}
	return info, platformJudge(f.fd, f.path, info)
}

// withWhy adds to a refusal why decision 40's exception did not hold, when
// there is something to say (an owner that reads as the overflow id).
func withWhy(e *Error, why string) *Error {
	if why != "" {
		e.Reason += "; " + why
	}
	return e
}

// ownerKey memoizes decision 40's test per inode and what fstat showed.
type ownerKey struct {
	dev, ino  uint64
	uid, gid  uint32
	mode      uint32
	readOnly  bool
	isLinkKey bool
}

type ownerEntry struct {
	ok       bool
	why      string
	ctimSec  int64
	ctimNsec int64
}

// checkOwnerOutside is decision 40: under RootTool, a component whose only
// fault is its owner is accepted when that owner is outside the id map of the
// user namespace sch runs in, as the kernel confirms (platformOwnerOutsideIDMap).
// Everything else Judge refuses stays refused: the component is judged again
// with its owner taken as root's, and the kernel is asked only if that
// passes. A link's mode means nothing (rule 1.10), so for one only the owner
// counts. why, when not "", says why the exception did not hold. The answer
// is memoized per inode, owner, group, mode and ctime, so each component is
// asked at most once per Resolver (decision 21's memo).
func (r *Resolver) checkOwnerOutside(fd int, path string, info Info, p Policy, isLink bool) (bool, string) {
	if !p.ownerOutside || p.uid > 0 || p.owns(info.UID) {
		return false, ""
	}
	if !isLink {
		rest := info
		rest.UID = 0
		if p.Judge("", rest) != nil {
			return false, ""
		}
	}
	key := ownerKey{dev: info.Dev, ino: info.Ino, uid: info.UID, gid: info.GID, mode: info.Mode, readOnly: p.noChown, isLinkKey: isLink}
	if r != nil {
		if csec, cnsec, ok := statCtime(fd); ok {
			r.mu.Lock()
			ent, hit := r.ownerCache[key]
			r.mu.Unlock()
			if hit && ent.ctimSec == csec && ent.ctimNsec == cnsec {
				return ent.ok, ent.why
			}
		}
	}
	ok, why := platformOwnerOutsideIDMap(fd, info, isLink, p.noChown)
	if r != nil {
		if csec, cnsec, has := statCtime(fd); has {
			r.mu.Lock()
			if r.ownerCache == nil {
				r.ownerCache = make(map[ownerKey]ownerEntry)
			}
			r.ownerCache[key] = ownerEntry{ok: ok, why: why, ctimSec: csec, ctimNsec: cnsec}
			r.mu.Unlock()
		}
	}
	return ok, why
}

func (r *Resolver) checkOutsideIDMap(fd int, path string, info Info, p Policy) bool {
	if !p.outsideGroup || p.uid > 0 || !info.IsDir() || info.Mode&0o020 == 0 {
		return false
	}
	rest := info
	rest.Mode &^= 0o020
	if p.Judge("", rest) != nil {
		return false
	}
	if p.noChown {
		if !platformGroupOutsideIDMapReadOnly(fd, info) {
			return false
		}
		if r != nil && path != "" {
			r.mu.Lock()
			if r.outsideUnverified == nil {
				r.outsideUnverified = make(map[string]bool)
			}
			r.outsideUnverified[path] = true
			r.mu.Unlock()
		}
		return true
	}
	key := idmapKey{dev: info.Dev, ino: info.Ino, uid: info.UID, gid: info.GID, mode: info.Mode}
	if r != nil {
		if csec, cnsec, ok := statCtime(fd); ok {
			r.mu.Lock()
			ent, hit := r.idmapCache[key]
			r.mu.Unlock()
			if hit && ent.ctimSec == csec && ent.ctimNsec == cnsec {
				if ent.ok && path != "" {
					r.mu.Lock()
					if r.outsideAccepted == nil {
						r.outsideAccepted = make(map[string]bool)
					}
					r.outsideAccepted[path] = true
					delete(r.outsideUnverified, path)
					r.mu.Unlock()
				}
				return ent.ok
			}
		}
	}
	accepted := platformGroupOutsideIDMap(fd, info)
	if r != nil {
		csec, cnsec, hasCtime := statCtime(fd)
		r.mu.Lock()
		if hasCtime {
			if r.idmapCache == nil {
				r.idmapCache = make(map[idmapKey]idmapEntry)
			}
			r.idmapCache[key] = idmapEntry{ok: accepted, ctimSec: csec, ctimNsec: cnsec}
		}
		if accepted && path != "" {
			if r.outsideAccepted == nil {
				r.outsideAccepted = make(map[string]bool)
			}
			r.outsideAccepted[path] = true
			delete(r.outsideUnverified, path)
		}
		r.mu.Unlock()
	}
	return accepted
}

// groupOutsideIDMap is decision 17: for its own per-user files (RootCaller),
// root accepts a directory whose only fault is its group write bit when that
// group is outside the id map of the user namespace this process runs in
// (idmap_linux.go has the test, and what it cannot see). Everything else
// Judge refuses stays refused: the entry is judged again with that one bit
// cleared, and the kernel is asked only if it passes.
func (p Policy) groupOutsideIDMap(fd int, info Info) bool {
	return (*Resolver)(nil).checkOutsideIDMap(fd, "", info, p)
}

// linkTarget checks a link target read into buf[:n].
func linkTarget(path string, buf []byte, n int, info Info) (string, Info, error) {
	if n > maxLinkTarget {
		return "", info, failed(path, "a link target longer than PATH_MAX", nil)
	}
	if n == 0 {
		return "", info, failed(path, "a link with an empty target", unix.ENOENT)
	}
	return string(buf[:n]), info, nil
}

func lookupError(path string, err error) *Error {
	switch {
	case errors.Is(err, unix.ENOENT):
		return failed(path, "does not exist", err)
	case errors.Is(err, unix.ENOTDIR):
		return failed(path, "not a directory", err)
	case errors.Is(err, unix.EACCES):
		return failed(path, "cannot be searched or opened", err)
	case errors.Is(err, unix.ELOOP):
		return failed(path, "changed into a link while being checked", err)
	default:
		return failed(path, "cannot be examined", err)
	}
}

// Handle is an open, trusted directory or regular file. Act on it through its
// descriptor; Path is for messages only.
type Handle struct {
	r      *Resolver
	f      *os.File
	path   string
	info   Info
	policy Policy
}

func newHandle(r *Resolver, fd int, path string, info Info, p Policy) *Handle {
	return &Handle{r: r, f: os.NewFile(uintptr(fd), path), path: path, info: info, policy: p}
}

// Fd is the descriptor. It stays owned by the handle.
func (h *Handle) Fd() int { return int(h.f.Fd()) }

// File is the handle as an *os.File (read-only for files). Owned by the handle.
func (h *Handle) File() *os.File { return h.f }

// Path is where the walk found it, below the resolver root, links resolved.
// For messages and comparisons only: never open it again.
func (h *Handle) Path() string { return h.path }

// Info is what fstat said when the handle was judged.
func (h *Handle) Info() Info { return h.info }

// Policy is the policy the handle was judged under.
func (h *Handle) Policy() Policy { return h.policy }

// IsDir reports whether the handle is a directory.
func (h *Handle) IsDir() bool { return h.info.IsDir() }

// Close closes the descriptor.
func (h *Handle) Close() error { return h.f.Close() }

// OpenDirAt takes one more step from a trusted directory, under the same
// policy: the entry name (one component) must be a trusted directory, or a
// link the policy may follow to one. A ".." that would leave this directory is
// refused; an absolute link target restarts at the resolver root.
func (h *Handle) OpenDirAt(name string) (*Handle, error) {
	return h.at(name, wantDir)
}

// OpenFileAt is OpenDirAt for a trusted regular file.
func (h *Handle) OpenFileAt(name string) (*Handle, error) {
	return h.at(name, wantFile)
}

func (h *Handle) at(name string, want kind) (*Handle, error) {
	if !h.IsDir() {
		return nil, failed(h.path, "not a directory", unix.ENOTDIR)
	}
	if err := ValidName(name); err != nil {
		return nil, failed(join(h.path, name), err.Error(), nil)
	}
	got, _, err := h.r.walk(frame{fd: h.Fd(), path: h.path}, false, []string{name}, h.policy, want)
	return got, err
}

// ValidName checks one directory entry name: not empty, not "." or "..", no
// "/" and no NUL, at most 255 bytes.
func ValidName(name string) error {
	switch {
	case name == "" || name == "." || name == "..":
		return errors.New("not a usable entry name")
	case strings.ContainsAny(name, "/\x00"):
		return errors.New("an entry name with \"/\" or NUL")
	case len(name) > 255:
		return errors.New("an entry name longer than 255 bytes")
	}
	return nil
}

// OnNosuidMount reports whether what h is open on sits on a filesystem
// mounted nosuid. Every mount an unprivileged user can make (udisks, fstab
// "user", a macOS disk image attached without sudo, FUSE) is nosuid, and its
// owners and modes are whatever the user put in the image.
func (h *Handle) OnNosuidMount() (bool, error) { return onNosuidMount(h.Fd()) }

// CheckTree judges the directory at path and everything below it under p,
// for data a tool root runs loads from there as code (decision 40: the
// Corepack cache below root's HOME, whose files Corepack's shim requires):
// every directory and regular file must pass p, no entry may be a link or a
// special file, and nothing may sit on a filesystem mounted nosuid (held to
// what OpenExec asks of an executable). More than max entries, or a tree
// deeper than 64, is a refusal. It reads names and owners only.
func (r *Resolver) CheckTree(path string, p Policy, max int) error {
	h, err := r.OpenDir(path, p)
	if err != nil {
		return err
	}
	n := 0
	return checkTree(h, max, &n, 0)
}

func checkTree(h *Handle, max int, n *int, depth int) error {
	defer h.Close()
	if depth > 64 {
		return failed(h.path, "more than 64 directories deep", nil)
	}
	nosuid, err := h.OnNosuidMount()
	if err != nil {
		return failed(h.path, "its filesystem cannot be examined", err)
	}
	if nosuid {
		return refuse(h.path, "on a filesystem mounted nosuid (a user mount); root's tools load no code from there", h.info)
	}
	names, err := h.f.Readdirnames(-1)
	if err != nil {
		return failed(h.path, "cannot be listed", err)
	}
	sort.Strings(names)
	for _, name := range names {
		*n++
		if *n > max {
			return failed(h.path, fmt.Sprintf("holds more than %d entries", max), nil)
		}
		path := join(h.path, name)
		var st unix.Stat_t
		if err := unix.Fstatat(h.Fd(), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return lookupError(path, err)
		}
		info := StatInfo(&st)
		switch {
		case info.IsDir():
			c, err := h.OpenDirAt(name)
			if err != nil {
				return err
			}
			if err := checkTree(c, max, n, depth+1); err != nil {
				return err
			}
		case info.IsRegular():
			c, err := h.OpenFileAt(name)
			if err != nil {
				return err
			}
			c.Close()
		default:
			return refuse(path, "not a regular file or a directory (a link or a special file where root's tool loads code)", info)
		}
	}
	return nil
}
