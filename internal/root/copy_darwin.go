//go:build darwin

package root

import (
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// A saved original needs a new private file even when identical bytes
// already exist beside it.
func checkIndependentCopy(h *trust.Handle, _ string) error {
	return safefs.CheckNewBelow(h, 0, 0600)
}
