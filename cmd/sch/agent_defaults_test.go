//go:build linux || darwin

package main

import (
	"strings"
	"testing"
)

func TestProfileAudience(t *testing.T) {
	tr := fakeHost(t)
	clearPrivEnv(t)
	before := tr.Snapshot()
	for _, tc := range []struct {
		flags      []string
		python, uv bool
	}{
		{nil, false, false},
		{[]string{"--agent-host"}, false, true},
		{[]string{"--agent-host", "--python-safe-path=false"}, false, true},
		{[]string{"--agent-host", "--python-safe-path"}, true, true},
		{[]string{"--agent-host", "--uv-exclude-newer-env=false"}, false, false},
		{[]string{"--python-safe-path"}, true, false},
		{[]string{"--uv-exclude-newer-env"}, false, true},
		{[]string{"--agent-host", "--python-safe-path=false", "--uv-exclude-newer-env=false"}, false, false},
	} {
		code, out, err := runSch("", append(withEnvLayer("sch", "preflight"), tc.flags...)...)
		if code != 0 || strings.Contains(out, "all users who load") != (tc.python || tc.uv) || strings.Contains(out, "sibling imports") != tc.python || strings.Contains(out, "project cutoff") != tc.uv {
			t.Errorf("wrong scope notice for %v (exit %d): %s", tc.flags, code, err)
		}
		tr.SameSnapshot(before)
	}
}
