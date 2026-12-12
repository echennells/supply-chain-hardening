//go:build darwin

package mounttab

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Read is the mount table on macOS, from getfsstat(2) (MNT_NOWAIT: the kernel's
// list as it is, without asking each filesystem to refresh its counts). Mount
// points there are plain paths, not escaped. macOS has no idmapped mounts and
// no mount ids, so ID is 0 and Idmapped false.
func Read() ([]Mount, error) {
	for try := 0; try < 4; try++ {
		n, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
		if err != nil {
			return nil, fmt.Errorf("the mount table (getfsstat) cannot be read: %v", err)
		}
		buf := make([]unix.Statfs_t, n+8)
		got, err := unix.Getfsstat(buf, unix.MNT_NOWAIT)
		if err != nil {
			return nil, fmt.Errorf("the mount table (getfsstat) cannot be read: %v", err)
		}
		if got >= len(buf) {
			continue // mounts were added between the two calls: ask again
		}
		out := make([]Mount, 0, got)
		for _, s := range buf[:got] {
			p := cstr(s.Mntonname[:])
			if p == "" || p[0] != '/' {
				return nil, fmt.Errorf("the mount table has a mount point %q that is not absolute", p)
			}
			out = append(out, Mount{Point: p, FSType: cstr(s.Fstypename[:]), Source: cstr(s.Mntfromname[:])})
		}
		return out, nil
	}
	return nil, fmt.Errorf("the mount table kept changing while it was read")
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
