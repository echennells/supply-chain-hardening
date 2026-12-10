//go:build linux || darwin

// Command allowlist prints root's allowlist for this platform as JSON, for
// the end-state checks' changed-paths check (tests/endstate/endstate.py):
// the check reads the allowlist of the tree under test, built from that tree
// before any mutant is, so a mutant that widens its own allowlist is caught.
package main

import (
	"encoding/json"
	"os"

	"github.com/echennells/supply-chain-hardening/internal/root"
)

func main() {
	a := root.DefaultAllowlist()
	out := map[string]any{
		"rules":        a.Rules,
		"aliases":      a.Aliases,
		"record_dir":   root.RecordDir,
		"root_home":    root.RootHome,
		"record_name":  root.RecordName,
		"private_name": root.PrivateName,
		"lock_name":    root.LockName,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	if err := enc.Encode(out); err != nil {
		os.Exit(1)
	}
}
