package trust

import (
	"errors"
	filepath "path"
	"slices"
	"strconv"
	"strings"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// WindowsDrive reports whether path, with its links resolved, lies on a drive
// of Windows that WSL shows in Linux, usually below /mnt/c. The owner and mode
// there are made up: MEASURED in WSL 3.0.5, each file seems to belong to the
// account, with mode 0777, or 0755 with the usual mount option metadata, also
// in a folder in which every account of Windows may write.
func (r *Resolver) WindowsDrive(path string) bool {
	return slices.ContainsFunc(r.WindowsDrives(), func(d string) bool {
		return path == d || strings.HasPrefix(path, strings.TrimSuffix(d, "/")+"/")
	})
}

// WindowsDrives is where WSL shows the drives of Windows, nil elsewhere.
func (r *Resolver) WindowsDrives() []string {
	if r == nil || r.fd < 0 {
		return nil
	}
	r.drivesOnce.Do(func() { r.drives = drivesIn(mountInfo(r.fd)) })
	return r.drives
}

// notOnDrive reports that path, on a drive of Windows, names nothing, from one
// reading of the names in its folder. The PATH of WSL has all folders of
// Windows, and every step of a lookup there is a message to Windows. MEASURED
// with 67 of them: verify took 35 seconds, and 9 with this. The list has no
// short names such as PROGRA~1, so it says nothing about a name with a tilde.
func (r *Resolver) notOnDrive(path string) bool {
	if !r.WindowsDrive(path) || filepath.Clean(path) != path || slices.Contains(r.drives, path) || strings.Contains(filepath.Base(path), "~") {
		return false
	}
	const most = 1 << 14
	dir, name := filepath.Split(path)
	r.folderMu.Lock()
	defer r.folderMu.Unlock()
	names, known := r.folders[dir]
	if !known {
		f, err := r.lookFrom(filepath.Clean(dir), most, false)
		switch {
		case errors.Is(err, unix.ENOENT):
			names = map[string]bool{}
		case err == nil && f.Names != nil && len(f.Names) < most:
			names = make(map[string]bool, len(f.Names))
			for _, n := range f.Names {
				names[strings.ToLower(n)] = true // Windows finds NPM for npm
			}
		}
		if r.folders == nil {
			r.folders = map[string]map[string]bool{}
		}
		r.folders[dir] = names // nil: not known
	}
	return names != nil && !names[strings.ToLower(name)]
}

// drivesIn finds them in the text of /proc/self/mountinfo. MEASURED: WSL 1 has
// the type drvfs. WSL 2 has 9p with aname=drvfs, or with virtiofs=true in
// .wslconfig that type and a source such as drvfsa.
func drivesIn(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		mount, fs, _ := strings.Cut(line, " - ")
		m, f := strings.Fields(mount), strings.Fields(fs)
		if len(m) < 5 || len(f) < 2 {
			continue
		}
		switch f[0] {
		case "drvfs":
		case "virtiofs":
			if !strings.HasPrefix(f[1], "drvfs") {
				continue
			}
		case "9p":
			if len(f) < 3 || !slices.ContainsFunc(strings.FieldsFunc(f[2], func(c rune) bool { return c == ',' || c == ';' }), func(o string) bool { return o == "aname=drvfs" }) {
				continue
			}
		default:
			continue
		}
		out = append(out, unescapeMount(m[4]))
	}
	return out
}

// unescapeMount undoes the \040 that the kernel writes for a space.
func unescapeMount(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
