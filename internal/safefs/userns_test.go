//go:build linux

package safefs

import (
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// A file that already has the group asked for is kept when the kernel will
// not set that group again. The case is root in a user namespace writing into
// a setgid directory whose group is outside the namespace's id map: the new
// file is handed that group, which reads as the overflow id (65534), and the
// kernel refuses to set 65534 on it. MEASURED on an agent VM of that shape
// (2026-12-05): a new file in the home comes out 0:65534, and chgrp 65534 on
// it is EPERM although root owns it.
//
// The directory here has no group write bit, so root's trust rule accepts it
// as it always did; only the group of the new file is under test.
func TestKeepsTheGroupTheKernelWillNotSetAgain(t *testing.T) {
	testfs.RequireRoot(t)
	root := os.Getenv("SCH_USERNS_TREE")
	if root == "" {
		const r0 = testfs.NSRoot // uid 0 and gid 0 in the child
		tr := testfs.New(t)
		if err := os.Lchown(tr.Root, r0, r0); err != nil {
			t.Fatal(err)
		}
		tr.Dir("/home", r0, r0, 0o755)
		tr.Dir("/home/agent", r0, testfs.NSOutside, 0o2755)
		out, err := testfs.RunInUserNamespace(t, "TestKeepsTheGroupTheKernelWillNotSetAgain", "SCH_USERNS_TREE="+tr.Root)
		if err != nil || !strings.Contains(out, "--- PASS: TestKeepsTheGroupTheKernelWillNotSetAgain") {
			t.Fatalf("as root of a user namespace: %v\n%s", err, out)
		}
		return
	}

	// The child: ids 0 to 65534 are mapped, and the directory's group is not.
	r, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	h, err := r.OpenDir("/home/agent", trust.Root())
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	stat := func(p string) syscall.Stat_t {
		t.Helper()
		var st syscall.Stat_t
		if err := syscall.Stat(root+p, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	const shown = 65534
	if st := stat("/home/agent"); st.Uid != 0 || st.Gid != shown || st.Mode&0o7777 != 0o2755 {
		t.Fatalf("not the shape under test: /home/agent is %d:%d %04o here", st.Uid, st.Gid, st.Mode&0o7777)
	}

	// CONTROL: the kernel's refusal stands when the file does not already have
	// the group asked for. Group 5 has a number here, and root may not give it
	// to a file whose own group is outside the map.
	_, err = CreateOrReplace(h, ".other", []byte("a=1\n"), Options{UID: -1, GID: 5, Mode: 0o600})
	if err == nil || !strings.Contains(err.Error(), "its owner cannot be set to -1:5") {
		t.Fatalf("CONTROL: a group the kernel will not set: %v; want its owner cannot be set", err)
	}
	if _, err := os.Lstat(root + "/home/agent/.other"); err == nil {
		t.Fatal("CONTROL: the refused file was left behind")
	}
	if names, _ := os.ReadDir(root + "/home/agent"); len(names) != 0 {
		t.Fatalf("CONTROL: the refused write left %d entries behind", len(names))
	}

	// The group the new file already shows: nothing is left to set.
	out, err := CreateOrReplace(h, ".npmrc", []byte("a=1\n"), Options{UID: -1, GID: shown, Mode: 0o600})
	if err != nil || out != Created {
		t.Fatalf("a file that already has the group asked for: %v %v", out, err)
	}
	if st := stat("/home/agent/.npmrc"); st.Uid != 0 || st.Gid != shown || st.Mode&0o7777 != 0o600 {
		t.Fatalf(".npmrc is %d:%d %04o; want 0:%d 0600", st.Uid, st.Gid, st.Mode&0o7777, shown)
	}
	// The owner is checked the same way: asked for both, it has both.
	if out, err := CreateOrReplace(h, ".yarnrc.yml", []byte("a: 1\n"), Options{UID: 0, GID: shown, Mode: 0o644}); err != nil || out != Created {
		t.Fatalf("owner and group it already has: %v %v", out, err)
	}
	// A second identical write changes nothing.
	if out, err := CreateOrReplace(h, ".npmrc", []byte("a=1\n"), Options{UID: -1, GID: shown, Mode: 0o600}); err != nil || out != Unchanged {
		t.Fatalf("second write: %v %v", out, err)
	}
}

func TestHasOwner(t *testing.T) {
	has := trust.Info{UID: 0, GID: 65534}
	for _, c := range []struct {
		uid, gid int
		want     bool
	}{
		{-1, -1, true}, {-1, 65534, true}, {0, -1, true}, {0, 65534, true},
		{-1, 5, false}, {1000, -1, false}, {1000, 65534, false}, {0, 0, false},
	} {
		if got := hasOwner(has, Options{UID: c.uid, GID: c.gid}); got != c.want {
			t.Errorf("asked %d:%d of a file that is 0:65534: %v; want %v", c.uid, c.gid, got, c.want)
		}
	}
}
