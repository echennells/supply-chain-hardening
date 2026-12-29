package proc

import (
	"context"
	"errors"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// On Windows sch works for one account and has no root side, so nothing here
// is needed: no limits to raise, no descriptors to clean, no trusted child.

func ResetLimits() error { return nil }

func SanitizeFDs() error { return nil }

func RunTrusted(ctx context.Context, exe *trust.Handle, args ...string) ([]byte, error) {
	return nil, errors.New("not used on Windows")
}
