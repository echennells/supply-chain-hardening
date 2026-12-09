//go:build linux || darwin

package safefs

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestIsBackupName(t *testing.T) {
	good := []struct{ file, cand string }{
		{"pip.conf", "pip.conf.1234.2026-12-09@01:02:03~"},
		{"pip.conf", "pip.conf.1234.2026-12-09@01:02:03-2~"},
		{".npmrc", ".npmrc.9.2026-12-09@01:02:03~"},
	}
	for _, g := range good {
		if !IsBackupName(g.file, g.cand) {
			t.Errorf("IsBackupName(%q, %q) = false; want true", g.file, g.cand)
		}
	}
	bad := []struct{ file, cand string }{
		{"pip.conf", "../pip.conf.1.2026-12-09@01:02:03~"},
		{"pip.conf", "other.conf.1.2026-12-09@01:02:03~"},
		{"pip.conf", "pip.conf"},
		{"pip.conf", "pip.conf~"},
		{"pip.conf", "sub/pip.conf.1.2026-12-09@01:02:03~"},
		{"", ".1.2026-12-09@01:02:03~"},
	}
	for _, b := range bad {
		if IsBackupName(b.file, b.cand) {
			t.Errorf("IsBackupName(%q, %q) = true; want false", b.file, b.cand)
		}
	}
}

func TestRemoveFileEmptyDirAndRestoreBackup(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dirs("/etc", "/etc/uv")
	orig := []byte("original-secret=1\n")
	origSum := sha256.Sum256(orig)
	managed := []byte("managed=true\n")
	managedSum := sha256.Sum256(managed)
	tr.File("/etc/pip.conf", string(orig), 0, 0, 0o640)
	tr.File("/etc/uv/uv.toml", string(managed), 0, 0, 0o644)
	tr.Link("/etc/link.conf", "/etc/shadow", 0, 0)
	tr.File("/etc/foreign.conf", string(managed), testfs.UID, testfs.UserGID, 0o644)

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
	uvH, err := r.OpenDir("/etc/uv", trust.Root())
	if err != nil {
		t.Fatal(err)
	}
	defer uvH.Close()

	// RemoveFile refuses symlink, wrong owner, and hash mismatch.
	if _, err := RemoveFile(etcH, "link.conf", Options{UID: 0}); err == nil {
		t.Fatal("RemoveFile allowed symlink")
	}
	if _, err := RemoveFile(etcH, "foreign.conf", Options{UID: 0, Prev: &managedSum}); err == nil {
		t.Fatal("RemoveFile allowed wrong-uid file")
	}
	if _, err := RemoveFile(uvH, "uv.toml", Options{UID: 0, Prev: &origSum}); err == nil {
		t.Fatal("RemoveFile allowed hash mismatch")
	}
	// DryRun removes nothing.
	if out, err := RemoveFile(uvH, "uv.toml", Options{UID: 0, Prev: &managedSum, DryRun: true}); err != nil || out != Removed {
		t.Fatalf("dry RemoveFile: %v %v", out, err)
	}
	if !tr.Exists("/etc/uv/uv.toml") {
		t.Fatal("dry RemoveFile deleted file")
	}
	// Non-empty dir returns Unchanged on dry and real run.
	if out, err := RemoveEmptyDir(etcH, "uv", Options{UID: 0, DryRun: true}); err != nil || out != Unchanged {
		t.Fatalf("dry non-empty RemoveEmptyDir: %v %v", out, err)
	}
	if out, err := RemoveEmptyDir(etcH, "uv", Options{UID: 0}); err != nil || out != Unchanged {
		t.Fatalf("real non-empty RemoveEmptyDir: %v %v", out, err)
	}
	// Real RemoveFile + RemoveEmptyDir succeed.
	if out, err := RemoveFile(uvH, "uv.toml", Options{UID: 0, Prev: &managedSum}); err != nil || out != Removed {
		t.Fatalf("RemoveFile: %v %v", out, err)
	}
	if out, err := RemoveEmptyDir(etcH, "uv", Options{UID: 0, DryRun: true}); err != nil || out != Removed {
		t.Fatalf("dry empty RemoveEmptyDir: %v %v", out, err)
	}
	if out, err := RemoveEmptyDir(etcH, "uv", Options{UID: 0}); err != nil || out != Removed {
		t.Fatalf("RemoveEmptyDir: %v %v", out, err)
	}
	if tr.Exists("/etc/uv") {
		t.Fatal("/etc/uv still exists")
	}
	// Missing file & dir are Unchanged (idempotent).
	if out, err := RemoveFile(etcH, "absent.conf", Options{UID: 0}); err != nil || out != Unchanged {
		t.Fatalf("missing RemoveFile: %v %v", out, err)
	}
	if out, err := RemoveEmptyDir(etcH, "uv", Options{UID: 0}); err != nil || out != Unchanged {
		t.Fatalf("missing RemoveEmptyDir: %v %v", out, err)
	}

	// RestoreBackup: copy orig, replace with managed, test tampered/wrong-mode/hardlink/modified refusals, then restore.
	cp, err := CopyBeside(etcH, "pip.conf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateOrReplace(etcH, "pip.conf", managed, Options{UID: 0, GID: 0, Mode: 0o644, Prev: &origSum}); err != nil {
		t.Fatal(err)
	}
	// Refuses bad backup hash.
	badSum := managedSum
	if _, err := RestoreBackup(etcH, "pip.conf", cp, badSum, 1<<20, Options{UID: 0, GID: 0, Mode: 0o640, Prev: &managedSum}); err == nil {
		t.Fatal("RestoreBackup accepted wrong backup sha256")
	}
	// Refuses widened backup mode.
	cpHost := filepath.Join(tr.Root, "etc", cp)
	os.Chmod(cpHost, 0o644)
	if _, err := RestoreBackup(etcH, "pip.conf", cp, origSum, 1<<20, Options{UID: 0, GID: 0, Mode: 0o640, Prev: &managedSum}); err == nil {
		t.Fatal("RestoreBackup accepted 0644 backup")
	}
	os.Chmod(cpHost, 0o600)
	// Refuses hardlinked backup (nlink > 1).
	hard := filepath.Join(tr.Root, "etc", "hardlink-bak")
	if err := os.Link(cpHost, hard); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreBackup(etcH, "pip.conf", cp, origSum, 1<<20, Options{UID: 0, GID: 0, Mode: 0o640, Prev: &managedSum}); err == nil {
		t.Fatal("RestoreBackup accepted hardlinked backup")
	}
	os.Remove(hard)
	// Refuses modified live file.
	if _, err := RestoreBackup(etcH, "pip.conf", cp, origSum, 1<<20, Options{UID: 0, GID: 0, Mode: 0o640, Prev: &origSum}); err == nil {
		t.Fatal("RestoreBackup overwrote modified live file")
	}
	// DryRun succeeds without modifying live file or backup.
	if out, err := RestoreBackup(etcH, "pip.conf", cp, origSum, 1<<20, Options{UID: 0, GID: 0, Mode: 0o640, Prev: &managedSum, DryRun: true}); err != nil || out != Restored {
		t.Fatalf("dry RestoreBackup: %v %v", out, err)
	}
	if got, _ := tr.Read("/etc/pip.conf"); got != string(managed) || !tr.Exists("/etc/"+cp) {
		t.Fatal("dry RestoreBackup modified files")
	}
	// Real RestoreBackup restores bytes & deletes backup.
	if out, err := RestoreBackup(etcH, "pip.conf", cp, origSum, 1<<20, Options{UID: 0, GID: 0, Mode: 0o640, Prev: &managedSum}); err != nil || out != Restored {
		t.Fatalf("RestoreBackup: %v %v", out, err)
	}
	if got, _ := tr.Read("/etc/pip.conf"); got != string(orig) {
		t.Fatalf("restored content = %q; want %q", got, orig)
	}
	if tr.Exists("/etc/" + cp) {
		t.Fatalf("backup %s was not deleted after restore", cp)
	}
}
