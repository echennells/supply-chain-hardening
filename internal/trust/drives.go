package trust

import (
	"slices"
	"strconv"
	"strings"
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
