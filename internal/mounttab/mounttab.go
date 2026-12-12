//go:build linux || darwin

// Package mounttab reads the mount table of the mount namespace sch runs in:
// where each mount sits and, on Linux, whether it is idmapped. Two rules ask
// it. Decision 46: as root, --home-only runs no tool while a mount sits below
// HOME. Decision 44: an owner read through an idmapped mount is that mount's
// view of the file, not the file's own owner, so root counts no owner read
// there as outside its user namespace.
package mounttab

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// Mount is one entry of the mount table.
type Mount struct {
	// ID is the Linux mount id (mountinfo's first field, the one statx's
	// STATX_MNT_ID gives); 0 on macOS.
	ID uint64
	// Point is where the mount is attached, as an absolute path below the
	// root of the process reading the table, its escapes decoded.
	Point string
	// FSType and Source as the table gives them (Source decoded).
	FSType string
	Source string
	// Idmapped: Linux shows "idmapped" among the mount's own options when
	// the mount has an id mapping of its own (fs/proc_namespace.c).
	Idmapped bool
}

// Below returns, sorted and once each, the mount points of ms that are
// strictly below dir, a clean absolute path. dir itself being a mount point
// is not below it (decision 46: a HOME that is its own mount is fine), nor
// is a mount above dir. For dir "/" every mount point but "/" is below it.
func Below(ms []Mount, dir string) []string {
	if dir == "" || dir[0] != '/' || filepath.Clean(dir) != dir {
		return nil
	}
	prefix := dir + "/"
	if dir == "/" {
		prefix = "/"
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range ms {
		if m.Point != dir && strings.HasPrefix(m.Point, prefix) && !seen[m.Point] {
			seen[m.Point] = true
			out = append(out, m.Point)
		}
	}
	sort.Strings(out)
	return out
}

// ByID returns the mount whose Linux mount id is id, and whether there is one.
func ByID(ms []Mount, id uint64) (Mount, bool) {
	for _, m := range ms {
		if m.ID == id {
			return m, true
		}
	}
	return Mount{}, false
}

// ParseMountinfo reads the text of /proc/<pid>/mountinfo (Linux,
// Documentation/filesystems/proc.rst): per line, the mount id, the parent
// id, major:minor, the root of the mount within its filesystem, the mount
// point, the mount's own options, optional fields ended by "-", then the
// filesystem type, the source and the superblock options. The kernel writes
// a space, tab, newline or backslash in a path as a backslash and three
// octal digits (seq_path's mangle_path), and those are decoded. Anything
// else, a line with too few fields, a missing "-", a number that is not one
// or a stray backslash, is an error: the table is not read in part.
func ParseMountinfo(text string) ([]Mount, error) {
	var out []Mount
	if text == "" {
		return nil, fmt.Errorf("the mount table is empty")
	}
	if !strings.HasSuffix(text, "\n") {
		return nil, fmt.Errorf("the mount table does not end with a newline (cut short?)")
	}
	for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		f := strings.Split(line, " ")
		sep := -1
		for j := 6; j < len(f); j++ {
			if f[j] == "-" {
				sep = j
				break
			}
		}
		if len(f) < 10 || sep < 0 || len(f) < sep+4 {
			return nil, fmt.Errorf("mount table line %d has an unexpected form", i+1)
		}
		var id uint64
		if _, err := fmt.Sscanf(f[0], "%d", &id); err != nil || fmt.Sprint(id) != f[0] {
			return nil, fmt.Errorf("mount table line %d: mount id %q is not a number", i+1, f[0])
		}
		point, err := Unescape(f[4])
		if err != nil {
			return nil, fmt.Errorf("mount table line %d: mount point: %v", i+1, err)
		}
		if point == "" || point[0] != '/' {
			return nil, fmt.Errorf("mount table line %d: mount point %q is not absolute", i+1, point)
		}
		src, err := Unescape(f[sep+2])
		if err != nil {
			return nil, fmt.Errorf("mount table line %d: source: %v", i+1, err)
		}
		m := Mount{ID: id, Point: point, FSType: f[sep+1], Source: src}
		for _, o := range strings.Split(f[5], ",") {
			if o == "idmapped" {
				m.Idmapped = true
			}
		}
		out = append(out, m)
	}
	return out, nil
}

// Unescape decodes the kernel's octal escapes (a backslash and exactly three
// octal digits). A backslash in any other form is an error.
func Unescape(s string) (string, error) {
	if !strings.Contains(s, `\`) {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+3 >= len(s) {
			return "", fmt.Errorf("a backslash without three octal digits in %q", s)
		}
		v := 0
		for k := 1; k <= 3; k++ {
			c := s[i+k]
			if c < '0' || c > '7' {
				return "", fmt.Errorf("a backslash without three octal digits in %q", s)
			}
			v = v*8 + int(c-'0')
		}
		if v > 0xff {
			return "", fmt.Errorf("an octal escape above 0377 in %q", s)
		}
		b.WriteByte(byte(v))
		i += 3
	}
	return b.String(), nil
}
