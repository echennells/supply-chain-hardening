//go:build linux || darwin

package trust

import (
	"strconv"
	"strings"
)

// freadlinkSupported reports whether a macOS kernel release (kern.osrelease,
// such as "22.6.0") has freadlink(2): Darwin 22 is macOS 13, where xnu-8792
// added it as syscall 551. Before that the trap would raise SIGSYS and crash
// the process instead of refusing (I-a in the second review).
func freadlinkSupported(release string) bool {
	major, _, _ := strings.Cut(release, ".")
	n, err := strconv.Atoi(major)
	return err == nil && n >= 22
}
