//go:build linux

package safefs

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// encodePOSIXACL builds a Linux POSIX_ACL_EA_VERSION=2 xattr with a named user
// entry for uid and the specified mask/group bits (use mask=0 on 0600 files so
// POSIX ACL mask synchronization keeps st_mode == 0600 while system.posix_acl_access
// is still present).
func encodePOSIXACL(uid uint32, mask uint16) []byte {
	type entry struct {
		tag  uint16
		perm uint16
		id   uint32
	}
	const (
		userObj  = 0x01
		userTag  = 0x02
		groupObj = 0x04
		maskTag  = 0x10
		otherTag = 0x20
		undefID  = 0xffffffff
	)
	ents := []entry{
		{userObj, 6, undefID},
		{userTag, 4, uid},
		{groupObj, mask, undefID},
		{maskTag, mask, undefID},
		{otherTag, 0, undefID},
	}
	buf := make([]byte, 4+8*len(ents))
	binary.LittleEndian.PutUint32(buf[0:4], 2)
	for i, e := range ents {
		off := 4 + 8*i
		binary.LittleEndian.PutUint16(buf[off:], e.tag)
		binary.LittleEndian.PutUint16(buf[off+2:], e.perm)
		binary.LittleEndian.PutUint32(buf[off+4:], e.id)
	}
	return buf
}

func encodeDefaultACL(uid uint32) []byte { return encodePOSIXACL(uid, 4) }

// P2C1-2 (S3C2R3-2): RestoreBackup refuses when the parent directory carries a
// default POSIX ACL so fchmod on the new temp file can never unmask a secret
// backup to a named ACL user.
func TestRestoreBackupRefusesDefaultPOSIXACL(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dirs("/etc")
	orig := []byte("TOP_SECRET_ACL_TOKEN=1\n")
	origSum := sha256.Sum256(orig)
	managed := []byte("managed=true\n")
	managedSum := sha256.Sum256(managed)
	tr.File("/etc/pip.conf", string(orig), 0, 0, 0o640)

	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	etcH, err := r.OpenDir("/etc", trust.Root())
	if err != nil {
		t.Fatal(err)
	}
	defer etcH.Close()

	cp, err := CopyBeside(etcH, "pip.conf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateOrReplace(etcH, "pip.conf", managed, Options{UID: 0, GID: 0, Mode: 0o644, Prev: &origSum}); err != nil {
		t.Fatal(err)
	}

	acl := encodeDefaultACL(1001)
	if err := unix.Setxattr(filepath.Join(tr.Root, "etc"), "system.posix_acl_default", acl, 0); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP) {
			t.Skipf("filesystem does not support POSIX ACLs: %v", err)
		}
		t.Fatalf("Setxattr default ACL: %v", err)
	}

	_, rerr := RestoreBackup(etcH, "pip.conf", cp, origSum, 1<<20, Options{UID: 0, GID: 0, Mode: 0o640, Prev: &managedSum})
	if rerr == nil || !strings.Contains(rerr.Error(), "default ACL") {
		t.Fatalf("P2C1-2: RestoreBackup did not refuse default ACL: err=%v", rerr)
	}
	if !tr.Exists("/etc/" + cp) {
		t.Fatalf("backup %s should remain intact when restore is refused", cp)
	}
	if got, _ := tr.Read("/etc/pip.conf"); got != string(managed) {
		t.Fatalf("pip.conf was altered despite default ACL refusal: %q", got)
	}
}

// P2C2-4 (MR2-2): RestoreBackup refuses when either the backup copy (bent.ACL)
// or the live target file (ent.ACL) carries an access POSIX ACL.
func TestRestoreBackupRefusesAccessPOSIXACL(t *testing.T) {
	testfs.RequireRoot(t)
	for _, target := range []string{"backup", "live"} {
		t.Run(target, func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dirs("/etc")
			orig := []byte("TOP_SECRET_ACCESS_ACL=1\n")
			origSum := sha256.Sum256(orig)
			managed := []byte("managed=true\n")
			managedSum := sha256.Sum256(managed)
			tr.File("/etc/pip.conf", string(orig), 0, 0, 0o640)

			r, err := trust.Open(tr.Root)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			etcH, err := r.OpenDir("/etc", trust.Root())
			if err != nil {
				t.Fatal(err)
			}
			defer etcH.Close()

			cp, err := CopyBeside(etcH, "pip.conf")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := CreateOrReplace(etcH, "pip.conf", managed, Options{UID: 0, GID: 0, Mode: 0o644, Prev: &origSum}); err != nil {
				t.Fatal(err)
			}

			aclPath := filepath.Join(tr.Root, "etc", "pip.conf")
			acl := encodePOSIXACL(1001, 4)
			if target == "backup" {
				aclPath = filepath.Join(tr.Root, "etc", cp)
				// Mask 0 keeps st_mode == 0600 so RestoreBackup reaches bent.ACL.
				acl = encodePOSIXACL(1001, 0)
			}
			if err := unix.Setxattr(aclPath, "system.posix_acl_access", acl, 0); err != nil {
				if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP) {
					t.Skipf("filesystem does not support POSIX ACLs: %v", err)
				}
				t.Fatalf("Setxattr access ACL on %s: %v", target, err)
			}

			_, rerr := RestoreBackup(etcH, "pip.conf", cp, origSum, 1<<20, Options{UID: 0, GID: 0, Mode: 0o640, Prev: &managedSum})
			if rerr == nil || !strings.Contains(rerr.Error(), "ACL") {
				t.Fatalf("MR2-2 (%s): RestoreBackup did not refuse access ACL: err=%v", target, rerr)
			}
			if got, _ := tr.Read("/etc/pip.conf"); got != string(managed) {
				t.Fatalf("pip.conf was altered despite access ACL refusal on %s: %q", target, got)
			}
		})
	}
}

// P2C2-4 (MR2-16, P2C1-15): RestoreBackup returns Restored alongside the error
// when the file is already restored on disk and only trailing backup unlink fails.
func TestRestoreBackupTrailingUnlinkErrorReturnsRestored(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dirs("/etc")
	orig := []byte("ORIG_CONTENT=1\n")
	origSum := sha256.Sum256(orig)
	managed := []byte("managed=true\n")
	managedSum := sha256.Sum256(managed)
	tr.File("/etc/pip.conf", string(orig), 0, 0, 0o644)

	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	etcH, err := r.OpenDir("/etc", trust.Root())
	if err != nil {
		t.Fatal(err)
	}
	defer etcH.Close()

	cp, err := CopyBeside(etcH, "pip.conf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateOrReplace(etcH, "pip.conf", managed, Options{UID: 0, GID: 0, Mode: 0o644, Prev: &origSum}); err != nil {
		t.Fatal(err)
	}

	origUnlink := unlinkBackupAt
	unlinkBackupAt = func(int, string, int) error { return unix.EACCES }
	t.Cleanup(func() { unlinkBackupAt = origUnlink })

	out, rerr := RestoreBackup(etcH, "pip.conf", cp, origSum, 1<<20, Options{UID: 0, GID: 0, Mode: 0o644, Prev: &managedSum})
	if out != Restored || rerr == nil || !strings.Contains(rerr.Error(), "backup copy could not be removed") {
		t.Fatalf("MR2-16: got out=%q err=%v; want Restored + backup unlink error", out, rerr)
	}
	if got, _ := tr.Read("/etc/pip.conf"); got != string(orig) {
		t.Fatalf("pip.conf should hold restored bytes, got %q", got)
	}
}
