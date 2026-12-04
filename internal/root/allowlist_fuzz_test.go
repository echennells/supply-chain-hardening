//go:build linux || darwin

package root

import (
	"path/filepath"
	"slices"
	"testing"
)

// FuzzAllowlistMatch: a match is always a clean path exactly at an
// allowlisted file, or directly inside an allowlisted directory under one of
// its listed names, for an op that rule allows.
func FuzzAllowlistMatch(f *testing.F) {
	for _, s := range []string{"/etc/pip.conf", "/etc//pip.conf", "/etc/pip.conf/", "/usr/local/bin/npm",
		"/usr/local/bin/../bin/npm", "/usr/local/bin/npm/x", "/usr/local/libexec/supply-chain-hardening/a", "/"} {
		f.Add(s, uint8(0))
	}
	ops := []Op{OpWriteFile, OpEnsureDir, OpWrap, OpMergeNpmrc, OpMergeEnv, "other"}
	a := DefaultAllowlist()
	f.Fuzz(func(t *testing.T, dest string, opi uint8) {
		op := ops[int(opi)%len(ops)]
		dir, ok := a.Match(op, dest)
		if !ok {
			return
		}
		if checkPath(dest) != nil || dir != filepath.Dir(dest) {
			t.Fatalf("%s %q matched with dir %q", op, dest, dir)
		}
		found := false
		for _, r := range a.Rules {
			if slices.Contains(r.Ops, op) && ((!r.Dir && r.Path == dest) || (r.Dir && r.Path == dir && slices.Contains(r.Names, filepath.Base(dest)))) {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s %q matched no rule", op, dest)
		}
	})
}
