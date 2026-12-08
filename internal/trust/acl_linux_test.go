//go:build linux

package trust_test

import (
	"os"
	"path/filepath"
	"testing"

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
