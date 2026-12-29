//go:build linux || darwin || windows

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
	tr.File("/opt/w/tool"+ending, "#!/bin/sh\n", testfs.Nobody, testfs.OtherGID, 0o777)
	tr.File("/opt/w/data", "x", testfs.Nobody, testfs.OtherGID, 0o644)
	tr.File("/usr/bin/tool"+ending, "#!/bin/sh\n", 0, 0, 0o755)
	tr.File("/opt/a/tool"+ending, "#!/bin/sh\n", 0, 0, 0o755)
	tr.Link("/opt/abs", "/usr/bin", testfs.Nobody, testfs.OtherGID)
	tr.Link("/opt/rel", "a/b", 0, 0)
	// Chains of 40 and 41 links: the kernel follows 40 (MAXSYMLINKS).
	for _, n := range []int{40, 41} {
		tr.Dirs(fmt.Sprintf("/opt/c%d", n))
		for i := 0; i < n; i++ {
			to := fmt.Sprintf("l%d", i+1)
			if i == n-1 {
				to = "/usr/bin/tool" + ending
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
		{path: "/opt/w/tool" + ending, exec: true},      // other-writable dir and file: not judged
		{path: "/opt/w/data"},                           // not executable
		{path: "/opt/abs/tool" + ending, exec: true},    // absolute link stays inside the fake root
		{path: "/opt/rel/../tool" + ending, exec: true}, // ".." after a link: /opt/a, not /opt
		// ".." above the root stays at the root, and on Windows leads nowhere.
		{path: "/opt/w/up/usr/bin/tool" + ending, exec: ending == "", fail: ending != ""},
		{path: "/opt/rel/./", dir: true},
		{path: "/usr/bin", dir: true},
		{path: "/opt/c40/l0", exec: true},
		{path: "/opt/c41/l0", fail: true},
		{path: "/opt/dangling/tool" + ending, fail: true},
		{path: "/opt/loop", fail: true},
		{path: "/opt/w/tool" + ending + "/x", fail: true},
		{path: "/opt/none", fail: true},
		{path: "rel/tool" + ending, fail: true},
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

// Peek is Look, with where the lookup ended (links resolved, inside the
// resolver root) and up to n bytes from the start of a regular file found
// there, whoever owns it; nothing read from a named pipe, a directory, or
// with n 0.
func TestPeekReadsWhatTheShellFinds(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/bin", "/opt/a/b")
	tr.Dir("/opt/w", testfs.Nobody, testfs.OtherGID, 0o777)
	tr.File("/opt/w/tool", "#!/usr/bin/env node\n", testfs.Nobody, testfs.OtherGID, 0o777)
	tr.File("/usr/bin/tool", "#!/bin/sh\n", 0, 0, 0o755)
	tr.FIFO("/opt/w/fifo", testfs.Nobody, testfs.OtherGID, 0o666)
	tr.Link("/opt/abs", "/usr/bin", testfs.Nobody, testfs.OtherGID)
	tr.Link("/opt/rel", "a/b", 0, 0)
	tr.Link("/opt/w/t", "tool", testfs.Nobody, testfs.OtherGID)
	r := resolver(t, tr)
	for _, tc := range []struct {
		path string
		n    int
		at   string
		head string
		exec bool
	}{
		{"/opt/w/tool", 64, "/opt/w/tool", "#!/usr/bin/env node\n", true},
		{"/opt/w/tool", 8, "/opt/w/tool", "#!/usr/b", true},
		{"/opt/w/t", 64, "/opt/w/tool", "#!/usr/bin/env node\n", true},
		{"/opt/w/tool", 0, "/opt/w/tool", "", true},
		{"/opt/abs/tool", 64, "/usr/bin/tool", "#!/bin/sh\n", true},
		{"/opt/rel/..", 64, "/opt/a", "", false},
		{"/opt/w/fifo", 64, "/opt/w/fifo", "", false},
	} {
		p, err := r.Peek(tc.path, tc.n)
		if err != nil || p.Path != tc.at || p.HostPath != tr.Root+tc.at || string(p.Head) != tc.head || p.Exec != tc.exec {
			t.Errorf("Peek(%s, %d) = %+v, %v; want at %s, head %q, exec %v", tc.path, tc.n, p, err, tc.at, tc.head, tc.exec)
		}
		info, exec, err := r.Look(tc.path)
		if err != nil || exec != p.Exec || !info.SameFile(p.Info) {
			t.Errorf("Look(%s) = %v %v, Peek found %+v", tc.path, exec, err, p)
		}
	}
	if _, err := r.Peek("/opt/none", 8); err == nil {
		t.Error("Peek of a missing path: no error")
	}
}

// Peek names what is in a folder, and no more than it was asked for.
func TestPeekNames(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/opt/empty")
	tr.Dir("/opt/w", testfs.Nobody, testfs.OtherGID, 0o777)
	tr.File("/opt/w/a", "x", testfs.Nobody, testfs.OtherGID, 0o644)
	tr.Link("/opt/w/b", "/nowhere", 0, 0)
	r := resolver(t, tr)
	for path, want := range map[string]int{"/opt/w": 2, "/opt/empty": 0} {
		p, err := r.Peek(path, 10)
		if err != nil || p.Names == nil || len(p.Names) != want {
			t.Errorf("%s: %q, %v", path, p.Names, err)
		}
	}
	if p, err := r.Peek("/opt/w", 1); err != nil || len(p.Names) != 1 {
		t.Errorf("asked for one name: %q, %v", p.Names, err)
	}
	if p, err := r.Peek("/opt/w", 0); err != nil || p.Names != nil {
		t.Errorf("asked for none: %q, %v", p.Names, err)
	}
}
