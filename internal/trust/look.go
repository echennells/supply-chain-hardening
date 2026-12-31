package trust

import (
	"io"
	"os"
	"strings"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// Look reports what path names when it is looked up the way the kernel does
// for a shell's PATH search: from the resolver root, following every link
// whoever owns it (an absolute target restarts at the resolver root), with
// "", "." and ".." components taken as the kernel takes them ("..", after a
// link, is the parent of where the link led; at the root it stays there).
// exec reports whether this process may execute what path names: a regular
// file that access(2) with X_OK allows. It judges no owner or mode: it is for
// places verify does not trust (decision 66: which copy of a tool the session
// would run, and whether a checkout's marker is there), and for the user
// half's Maven, Gradle and NuGet gates (decision 68). It opens directories
// only to walk them, opens no file, and runs nothing.
func (r *Resolver) Look(path string) (info Info, exec bool, err error) {
	p, err := r.look(path, 0, false)
	return p.Info, p.Exec, err
}

// Peeked is what Peek found.
type Peeked struct {
	Path     string // where the lookup ended, links resolved, below the resolver root
	HostPath string // Path on the host
	Info     Info
	Exec     bool     // as Look's exec
	Head     []byte   // nil if not requested or unreadable, non-nil on a successful read
	Names    []string // the same for a folder: up to n of the names in it
	Modified int64    // when a regular file was last written, in nanoseconds; 0 on Windows
}

// Peek is Look, and also reports where the lookup ended and up to n bytes
// from the start of the regular file it found there, read through a
// descriptor opened (O_NOFOLLOW, O_NONBLOCK) from the walk's own directory
// descriptor; no bytes when this process may not read it or it changed under
// the walk. For a folder it reports up to n names. Like Look it judges no
// owner or mode. User-side verification
// uses it to identify the shell's copy (decision 67). User-side discovery
// uses it to exclude project paths and still requires a separate trust
// check on executable paths. Root's rules never call it.
func (r *Resolver) Peek(path string, n int) (Peeked, error) {
	return r.look(path, n, false)
}

// LookForChild resolves a shell-selected program, rejecting process
// paths anywhere in the link chain. Like Look it judges no ownership
// or permissions beyond reporting whether the program is executable.
func (r *Resolver) LookForChild(path string) (Peeked, error) {
	return r.look(path, 0, true)
}

func (r *Resolver) look(path string, n int, noProcessPaths bool) (Peeked, error) {
	switch {
	case path == "" || path[0] != '/':
		return Peeked{}, failed(path, "not an absolute path", nil)
	case strings.IndexByte(path, 0) >= 0:
		return Peeked{}, failed(path, "contains a NUL byte", nil)
	case len(path) > maxLinkTarget:
		return Peeked{}, failed(path[:64]+"...", "longer than PATH_MAX", nil)
	}
	if r.notOnDrive(path) {
		return Peeked{}, lookupError(path, unix.ENOENT)
	}
	return r.lookFrom(path, n, noProcessPaths)
}

func (r *Resolver) lookFrom(path string, n int, noProcessPaths bool) (Peeked, error) {
	root, err := r.rootFrame()
	if err != nil {
		return Peeked{}, err
	}
	stack := []frame{root}
	defer func() {
		for _, f := range stack {
			if f.own {
				unix.Close(f.fd)
			}
		}
	}()
	comps := strings.Split(path[1:], "/")
	links := 0
	way := route{base: root, atRoot: true}
	for len(comps) > 0 {
		way.arrived(stack, len(comps))
		c := comps[0]
		comps = comps[1:]
		cur := stack[len(stack)-1]
		switch c {
		case "", ".":
			continue
		case "..":
			if len(stack) > 1 {
				if cur.own {
					unix.Close(cur.fd)
				}
				stack = stack[:len(stack)-1]
			}
			continue
		}
		where := join(cur.path, c)
		if noProcessPaths && processPath(where) {
			return Peeked{}, failed(where, "process-dependent path", nil)
		}
		if tooLong(c) {
			return Peeked{}, failed(where, "an entry name longer than 255 bytes", nil)
		}
		var st unix.Stat_t
		if err := unix.Fstatat(cur.fd, c, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return Peeked{}, lookupError(where, err)
		}
		got := StatInfo(&st)
		switch got.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			links++
			if links > MaxLinks {
				return Peeked{}, failed(where, "more than 40 links on the way", unix.ELOOP)
			}
			target, link, err := readLinkFD(cur.fd, c, where)
			if err != nil {
				return Peeked{}, err
			}
			if ownWay {
				if stack, comps, err = way.follow(r, stack, c, target, link, comps); err != nil {
					return Peeked{}, err
				}
				continue
			}
			if strings.HasPrefix(target, "/") {
				for _, f := range stack {
					if f.own {
						unix.Close(f.fd)
					}
				}
				stack = []frame{root}
			}
			comps = append(strings.Split(target, "/"), comps...)
		case unix.S_IFDIR:
			fd, err := unix.Openat(cur.fd, c, walkDirFlags|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return Peeked{}, lookupError(where, err)
			}
			stack = append(stack, frame{fd: fd, path: join(cur.path, trueName(fd, c)), text: cur.text + "/" + c, own: true})
		default:
			if len(comps) > 0 {
				return Peeked{}, failed(where, "not a directory", unix.ENOTDIR)
			}
			p := Peeked{Path: where, HostPath: r.hostPath(where), Info: got, Exec: got.IsRegular() && unix.Faccessat(cur.fd, c, unix.X_OK, 0) == nil, Modified: st.Mtim.Nano()}
			if n > 0 && got.IsRegular() {
				p.Head = readHead(cur.fd, c, where, got, n)
			}
			return p, nil
		}
	}
	top := stack[len(stack)-1]
	var st unix.Stat_t
	if err := unix.Fstat(top.fd, &st); err != nil {
		return Peeked{}, failed(top.path, "cannot be examined", err)
	}
	p := Peeked{Path: top.path, HostPath: r.hostPath(top.path), Info: StatInfo(&st)}
	if n > 0 {
		if fd, err := unix.Openat(top.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); err == nil {
			f := os.NewFile(uintptr(fd), top.path)
			if names, err := f.Readdirnames(n); err == nil || err == io.EOF {
				p.Names = append([]string{}, names...)
			}
			f.Close()
		}
	}
	return p, nil
}

// readHead reads up to n bytes from the start of name in dirfd, the regular
// file the walk found there (info): none when it cannot be opened for
// reading or is no longer that file.
func readHead(dirfd int, name, where string, info Info, n int) []byte {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), where)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !StatInfo(&st).SameFile(info) || !StatInfo(&st).IsRegular() {
		return nil
	}
	buf := make([]byte, n)
	m, err := f.ReadAt(buf, 0)
	if (err != nil && err != io.EOF) || int64(m) < min(info.Size, int64(n)) {
		return nil
	}
	return buf[:m]
}
