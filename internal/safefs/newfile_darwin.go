//go:build darwin

package safefs

import "github.com/echennells/supply-chain-hardening/internal/trust"

// checkNewFile judges a file createTemp has just made, before a byte is
// written to it. On macOS a new file takes every entry of its directory's
// ACL marked file_inherit, and the mode bits do not mask them: a 0600 file
// made in a directory with "allow read,file_inherit" was readable by that
// entry's account, also after fchmod (MEASURED on macos-15 for the runner
// account and for root, run 48429699934). So a new file with an entry that
// allows anything is refused, whatever it was for: a 0600 copy of a token
// file, a merged npmrc, a record. One that inherited only deny entries is
// kept (they only take rights away). A reason is returned when it is refused.
func checkNewFile(fd int) (string, error) {
	grants, err := trust.ACLGrants(fd)
	switch {
	case err != nil:
		return "a new file here has an ACL that cannot be read; nothing was written", err
	case grants:
		return "a new file here inherits an ACL entry from the directory that lets another account in, which its mode does not show; nothing was written", nil
	}
	return "", nil
}
