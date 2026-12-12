//go:build linux

package mounttab

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// maxMountinfo bounds the read of the mount table (a host with thousands of
// mounts has a few hundred KiB).
const maxMountinfo = 16 << 20

// Read is the mount table of the mount namespace this process runs in, from
// /proc/self/mountinfo. The file must be on procfs (a file someone left at
// that name elsewhere is refused) and is read whole, or not at all.
func Read() ([]Mount, error) {
	fd, err := unix.Open("/proc/self/mountinfo", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("the mount table (/proc/self/mountinfo) cannot be opened: %v", err)
	}
	f := os.NewFile(uintptr(fd), "/proc/self/mountinfo")
	defer f.Close()
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		return nil, fmt.Errorf("the mount table cannot be examined: %v", err)
	}
	if sfs.Type != unix.PROC_SUPER_MAGIC {
		return nil, fmt.Errorf("/proc/self/mountinfo is not on procfs")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxMountinfo+1))
	if err != nil {
		return nil, fmt.Errorf("the mount table cannot be read: %v", err)
	}
	if len(b) > maxMountinfo {
		return nil, fmt.Errorf("the mount table is larger than %d bytes", maxMountinfo)
	}
	return ParseMountinfo(string(b))
}
