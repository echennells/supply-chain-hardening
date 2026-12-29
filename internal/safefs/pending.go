//go:build linux || darwin || windows

package safefs

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// ApplyPending is deliberately outside the set of sweepable temporary files.
// It contains no settings and no instructions to replay.
const ApplyPending = ".sch-apply-pending"

func CheckPending(d *trust.Handle) error {
	m, err := Stat(d, ApplyPending)
	if err != nil {
		return err
	}
	if m.Kind != Missing {
		return fmt.Errorf("unfinished apply at %s/%s; preserve records and backups, then review changed files before clearing the marker", trust.Quote(d.Path()), ApplyPending)
	}
	return nil
}

// BeginApply leaves a durable indication of an interrupted transaction. A
// distinct nonce keeps two writers from adopting one another's marker via
// CreateOrReplace's identical-file rule. Complete only after the record is safe.
func BeginApply(d *trust.Handle, uid int) (complete func() error, err error) {
	if err = CheckPending(d); err != nil {
		return nil, err
	}
	b := []byte(rand.Text() + "\n")
	if _, err = CreateOrReplace(d, ApplyPending, b, Options{UID: uid, GID: -1, Mode: 0600}); err != nil {
		return nil, err
	}
	if err = unix.Fsync(d.Fd()); err != nil {
		return nil, fmt.Errorf("sync apply marker: %w", err)
	}
	sum := sha256.Sum256(b)
	return func() error {
		_, err := RemoveFile(d, ApplyPending, Options{UID: uid, Prev: &sum})
		return err
	}, nil
}
