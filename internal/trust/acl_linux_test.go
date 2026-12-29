//go:build linux

package trust_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// S3C2R2-4: HasACL sees a POSIX access ACL, which the mode bits show only as
// its mask. CONTROL: the same file before the ACL, and after it is removed.
func TestHasACLLinux(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	has := func() bool {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		got, err := trust.HasACL(int(f.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if has() {
		t.Fatal("CONTROL: a file without an ACL")
	}
	// user::rw-, user:2003:r--, group::---, mask::r--, other::---
	acl := []byte{2, 0, 0, 0, 1, 0, 6, 0, 255, 255, 255, 255, 2, 0, 4, 0, 0xd3, 7, 0, 0, 4, 0, 0, 0, 255, 255, 255, 255,
		0x10, 0, 4, 0, 255, 255, 255, 255, 0x20, 0, 0, 0, 255, 255, 255, 255}
	if err := unix.Setxattr(p, "system.posix_acl_access", acl, 0); err != nil {
		t.Skipf("no POSIX ACLs here: %v", err)
	}
	if !has() {
		t.Fatal("an ACL was not seen")
	}
	if err := unix.Removexattr(p, "system.posix_acl_access"); err != nil {
		t.Fatal(err)
	}
	if has() {
		t.Fatal("CONTROL: the ACL was removed")
	}
}

// S3C2R3-2: HasDefaultACL sees a POSIX default ACL on a directory fd.
// CONTROL: the same directory before setting it, and after removing it.
func TestHasDefaultACLLinux(t *testing.T) {
	d := t.TempDir()
	has := func() bool {
		f, err := os.Open(d)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		got, err := trust.HasDefaultACL(int(f.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if has() {
		t.Fatal("CONTROL: a directory without a default ACL")
	}
	acl := []byte{2, 0, 0, 0, 1, 0, 6, 0, 255, 255, 255, 255, 2, 0, 4, 0, 0xd3, 7, 0, 0, 4, 0, 0, 0, 255, 255, 255, 255,
		0x10, 0, 4, 0, 255, 255, 255, 255, 0x20, 0, 0, 0, 255, 255, 255, 255}
	if err := unix.Setxattr(d, "system.posix_acl_default", acl, 0); err != nil {
		t.Skipf("no POSIX default ACLs here: %v", err)
	}
	if !has() {
		t.Fatal("a default ACL was not seen")
	}
	if err := unix.Removexattr(d, "system.posix_acl_default"); err != nil {
		t.Fatal(err)
	}
	if has() {
		t.Fatal("CONTROL: the default ACL was removed")
	}
}

func TestPrivateGroupAccessACLLinux(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/home")
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	tr.Dir("/home/u", u, u, 0o775)
	tr.File("/home/u/pyvenv.cfg", "include-system-site-packages = false\n", u, u, 0o664)
	tr.File("/home/u/program", "#!/bin/sh\n", u, u, 0o775)
	r := resolver(t, tr)
	pol, err := trust.PrivateGroup(r, u, u)
	if err != nil {
		t.Fatal(err)
	}
	check := func(blocked string) {
		t.Helper()
		want := blocked == "" || blocked == "/home/u/program"
		h, err := r.OpenFile("/home/u/pyvenv.cfg", pol)
		if h != nil {
			h.Close()
		}
		if (err == nil) != want {
			t.Errorf("trusted=%v want %v, err=%v", err == nil, want, err)
		}
		wantExec := blocked == "" || blocked == "/home/u/pyvenv.cfg"
		if _, err := r.ResolveExec("/home/u/program", pol); (err == nil) != wantExec {
			t.Errorf("executable trusted=%v want %v, err=%v", err == nil, wantExec, err)
		}
	}
	check("")
	// The owning group is still private. The ACL mask now also
	// allows a named account outside that group to write.
	for _, path := range []string{"/home/u/pyvenv.cfg", "/home/u/program", "/home/u"} {
		rights := byte(6)
		if path != "/home/u/pyvenv.cfg" {
			rights = 7
		}
		acl := []byte{2, 0, 0, 0, 1, 0, rights, 0, 255, 255, 255, 255, 2, 0, rights, 0, 0xd3, 7, 0, 0, 4, 0, 0, 0, 255, 255, 255, 255,
			0x10, 0, rights, 0, 255, 255, 255, 255, 0x20, 0, 0, 0, 255, 255, 255, 255}
		if err := unix.Setxattr(tr.Path(path), "system.posix_acl_access", acl, 0); err != nil {
			t.Skipf("no POSIX ACLs here: %v", err)
		}
		check(path)
		if err := unix.Removexattr(tr.Path(path), "system.posix_acl_access"); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(tr.Path(path), os.FileMode(rights)*0o110); err != nil {
			t.Fatal(err)
		}
		check("")
	}
}
