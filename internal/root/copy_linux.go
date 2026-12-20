//go:build linux

package root

import (
	"errors"

	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// If statx can identify a file mount, refuse before saving a copy that
// rename cannot use. On older kernels the guarded rename still decides.
func checkIndependentCopy(h *trust.Handle, name string) error {
	var parent, leaf unix.Statx_t
	const mask = unix.STATX_MNT_ID
	if unix.Statx(h.Fd(), ".", unix.AT_SYMLINK_NOFOLLOW, mask, &parent) == nil && parent.Mask&mask != 0 &&
		unix.Statx(h.Fd(), name, unix.AT_SYMLINK_NOFOLLOW, mask, &leaf) == nil && leaf.Mask&mask != 0 && leaf.Mnt_id != parent.Mnt_id {
		return errors.New("cannot replace a mount point. Unmount the file before retrying")
	}
	return nil
}
