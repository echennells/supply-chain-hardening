package projectscan

import (
	"os"
	"path/filepath"

	"github.com/echennells/supply-chain-hardening/internal/sys"
)

// Use the same no-reparse-point handle operations as the rest of sch.
func openRoot(dir string) (*os.File, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	fd, err := sys.Open(sys.FromNative(abs), sys.O_RDONLY|sys.O_NOFOLLOW|sys.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), abs), nil
}

// Native Windows has no fixed, trusted system Git. Do not search PATH.
func (s *scanner) gitScan(*os.File, string, bool, string) {
	s.unread(".", "Git comparisons require Linux, WSL or macOS. Use a plain file scan on Windows.")
}
func (s *scanner) remote(Options) {
	s.unread(".", "Remote scans require Linux, WSL or macOS. Use a plain file scan on Windows.")
}

// Windows sch runs only in the account scope.
func UserAllowed() bool { return true }
