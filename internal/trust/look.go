package trust

import (
	"strings"

	"golang.org/x/sys/unix"
)

// Look reports what path names when it is looked up the way the kernel does
// for a shell's PATH search: from the resolver root, following every link
// whoever owns it (an absolute target restarts at the resolver root), with
// "", "." and ".." components taken as the kernel takes them ("..", after a
// link, is the parent of where the link led; at the root it stays there).
// exec reports whether this process may execute what path names: a regular
// file that access(2) with X_OK allows. It judges no owner or mode: it is for
// places verify does not trust (decision 66: which copy of a tool the session
// would run, and whether a checkout's marker is there). It opens directories
// only to walk them, opens no file, and runs nothing.
func (r *Resolver) Look(path string) (info Info, exec bool, err error) {
	switch {
	case path == "" || path[0] != '/':
		return Info{}, false, failed(path, "not an absolute path", nil)
	case strings.IndexByte(path, 0) >= 0:
		return Info{}, false, failed(path, "contains a NUL byte", nil)
	case len(path) > maxLinkTarget:
		return Info{}, false, failed(path[:64]+"...", "longer than PATH_MAX", nil)
	}
	root, err := r.rootFrame()
	if err != nil {
		return Info{}, false, err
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
	for len(comps) > 0 {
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
		if len(c) > 255 {
			return Info{}, false, failed(where, "an entry name longer than 255 bytes", nil)
		}
		var st unix.Stat_t
		if err := unix.Fstatat(cur.fd, c, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return Info{}, false, lookupError(where, err)
		}
		got := StatInfo(&st)
		switch got.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			links++
			if links > MaxLinks {
				return Info{}, false, failed(where, "more than 40 links on the way", unix.ELOOP)
			}
			target, _, err := readLinkFD(cur.fd, c, where)
			if err != nil {
				return Info{}, false, err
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
				return Info{}, false, lookupError(where, err)
			}
			stack = append(stack, frame{fd: fd, path: where, own: true})
		default:
			if len(comps) > 0 {
				return Info{}, false, failed(where, "not a directory", unix.ENOTDIR)
			}
			return got, got.IsRegular() && unix.Faccessat(cur.fd, c, unix.X_OK, 0) == nil, nil
		}
	}
	top := stack[len(stack)-1]
	var st unix.Stat_t
	if err := unix.Fstat(top.fd, &st); err != nil {
		return Info{}, false, failed(top.path, "cannot be examined", err)
	}
	return StatInfo(&st), false, nil
}
