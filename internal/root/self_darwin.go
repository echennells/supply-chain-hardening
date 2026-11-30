//go:build darwin

package root

import "github.com/echennells/supply-chain-hardening/internal/trust"

// runningExe: macOS has no /proc/self/exe; the path the kernel reports is
// trusted through the walk, and only root can change a file it passed.
var runningExe func() (trust.Info, error)
