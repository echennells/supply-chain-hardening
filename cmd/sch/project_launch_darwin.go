package main

import "github.com/echennells/supply-chain-hardening/internal/trust"

// macOS has no descriptor-based exec. Use the resolved, trusted host path.
func launchPath(h *trust.Handle, _ string) string { return h.HostPath() }
