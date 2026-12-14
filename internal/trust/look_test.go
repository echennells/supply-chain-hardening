//go:build linux || darwin

package trust_test

import (
	"fmt"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// Look answers what a shell's PATH search would find, wherever it is and
// whoever owns it: links followed inside the resolver root (an absolute
// target restarts there), ".." taken after the link before it, owners and
// modes not judged, and exec only for a regular file access(2) allows.
func TestLookFindsWhatTheShellFinds(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/bin", "/opt/a/b")
	tr.Dir("/opt/w", testfs.Nobody, testfs.OtherGID, 0o777)
	tr.File("/opt/w/tool", "#!/bin/sh\n", testfs.Nobody, testfs.OtherGID, 0o777)
	tr.File("/opt/w/data", "x", testfs.Nobody, testfs.OtherGID, 0o644)
	tr.File("/usr/bin/tool", "#!/bin/sh\n", 0, 0, 0o755)
	tr.File("/opt/a/tool", "#!/bin/sh\n", 0, 0, 0o755)
	tr.Link("/opt/abs", "/usr/bin", testfs.Nobody, testfs.OtherGID)
	tr.Link("/opt/rel", "a/b", 0, 0)
	// Chains of 40 and 41 links: the kernel follows 40 (MAXSYMLINKS).
	for _, n := range []int{40, 41} {
		tr.Dirs(fmt.Sprintf("/opt/c%d", n))
		for i := 0; i < n; i++ {
			to := fmt.Sprintf("l%d", i+1)
			if i == n-1 {
				to = "/usr/bin/tool"
			}
			tr.Link(fmt.Sprintf("/opt/c%d/l%d", n, i), to, 0, 0)
		}
	}
	tr.Link("/opt/dangling", "/nowhere", 0, 0)
	tr.Link("/opt/loop", "/opt/loop", 0, 0)
	tr.Link("/opt/w/up", "../../..", testfs.Nobody, testfs.OtherGID)
	r := resolver(t, tr)
	for _, tc := range []struct {
		path       string
		exec, fail bool
		dir        bool
	}{
		{path: "/opt/w/tool", exec: true},            // other-writable dir and file: not judged
		{path: "/opt/w/data"},                        // not executable
		{path: "/opt/abs/tool", exec: true},          // absolute link stays inside the fake root
		{path: "/opt/rel/../tool", exec: true},       // ".." after a link: /opt/a, not /opt
		{path: "/opt/w/up/usr/bin/tool", exec: true}, // ".." above the root stays at the root
		{path: "/opt/rel/./", dir: true},
		{path: "/usr/bin", dir: true},
		{path: "/opt/c40/l0", exec: true},
		{path: "/opt/c41/l0", fail: true},
		{path: "/opt/dangling/tool", fail: true},
		{path: "/opt/loop", fail: true},
		{path: "/opt/w/tool/x", fail: true},
		{path: "/opt/none", fail: true},
		{path: "rel/tool", fail: true},
	} {
		info, exec, err := r.Look(tc.path)
		switch {
		case tc.fail != (err != nil):
			t.Errorf("%s: err %v, want fail=%v", tc.path, err, tc.fail)
		case tc.fail:
		case exec != tc.exec || info.IsDir() != tc.dir:
			t.Errorf("%s: exec %v dir %v, want %v %v", tc.path, exec, info.IsDir(), tc.exec, tc.dir)
		}
	}
}
