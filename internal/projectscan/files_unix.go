//go:build linux || darwin

package projectscan

import (
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

func openRoot(dir string) (*os.File, error) {
	if dir != "" {
		dir = strings.TrimRight(dir, "/")
		for strings.HasSuffix(dir, "/.") {
			dir = strings.TrimRight(strings.TrimSuffix(dir, "."), "/")
		}
		if dir == "" {
			dir = "/"
		}
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), dir), nil
}

// UserAllowed rejects root and mismatched real and effective IDs at every entry point.
func UserAllowed() bool {
	return os.Geteuid() != 0 && os.Geteuid() == os.Getuid() && os.Getegid() == os.Getgid()
}
