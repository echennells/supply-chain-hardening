//go:build linux

package main

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRootPersonalComposerPermissions(t *testing.T) {
	const dir = "/var/roothome/.config/composer"
	const file = dir + "/config.json"
	for _, kind := range []string{"private", "default", "pending"} {
		t.Run(kind, func(t *testing.T) {
			tr := fakeHost(t)
			clearPrivEnv(t)
			if kind == "private" {
				tr.Dirs(dir)
				tr.File(file, "{}", 0, 0, 0600)
				for _, hours := range []string{"48", "72"} {
					if c, _, err := runSch("", "sch", "apply", "--home-only", "--release-age-hours="+hours); c != 0 {
						t.Fatal(err)
					}
					fi, err := os.Stat(tr.Path(file))
					if err != nil || fi.Mode().Perm() != 0600 {
						t.Fatal("personal config lost its private mode")
					}
				}
				return
			}
			parent := dir
			if kind == "pending" {
				parent = "/var/roothome/.config"
			}
			tr.Dirs(parent)
			// user::rw-, user:2003:r--, group::r--, mask::r--, other::---
			dacl := []byte{2, 0, 0, 0, 1, 0, 6, 0, 255, 255, 255, 255, 2, 0, 4, 0, 0xd3, 7, 0, 0, 4, 0, 4, 0, 255, 255, 255, 255,
				0x10, 0, 4, 0, 255, 255, 255, 255, 0x20, 0, 0, 0, 255, 255, 255, 255}
			if err := unix.Setxattr(tr.Path(parent), "system.posix_acl_default", dacl, 0); err != nil {
				t.Skip(err)
			}
			before := tr.Snapshot()
			for _, op := range []string{"preflight", "apply"} {
				c, out, err := runSch("", "sch", op, "--home-only")
				if c == 0 || !strings.Contains(out+err, "default ACL") {
					t.Fatal("expected a default ACL refusal")
				}
				tr.SameSnapshot(before)
			}
		})
	}
}

func TestRootComposerPending(t *testing.T) {
	tr := fakeHost(t)
	clearPrivEnv(t)
	tr.File("/var/roothome/.sch-apply-pending", "unfinished", 0, 0, 0600)
	before := tr.Snapshot()
	for _, args := range [][]string{{"sch", "root-apply", "--dry-run"}, {"sch", "root-apply"}} {
		c, out, err := runSch(`{"configs":true,"release_age_hours":48}`, args...)
		if c == 0 || !strings.Contains(out+err, "unfinished apply") {
			t.Fatalf("system write missed the personal marker, code=%d", c)
		}
		tr.SameSnapshot(before)
	}
}

func TestRootComposerIgnoresPublicDirectoryLock(t *testing.T) {
	for _, homeOnly := range []bool{false, true} {
		tr := fakeHost(t)
		clearPrivEnv(t)
		h, err := os.Open(tr.Path("/var/roothome"))
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Flock(int(h.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		args := []string{"sch", "root-apply"}
		input := `{"configs":true,"release_age_hours":48}`
		if homeOnly {
			args = []string{"sch", "apply", "--home-only"}
			input = ""
		}
		c, stdout, stderr := runSch(input, args...)
		h.Close()
		if c != 0 {
			t.Errorf("an unrelated lock on a readable directory prevented apply: %s%s", stdout, stderr)
		}
	}
}

// The personal record must be reloaded after acquiring the pending
// marker. A previous writer could have completed since preview.
func TestRootPersonalHistoryAfterMarker(t *testing.T) {
	tr := fakeHost(t)
	clearPrivEnv(t)
	if rc, _, _ := runSch("", "sch", "apply", "--home-only", "--release-age-hours=48"); rc != 0 {
		t.Fatal("initial apply failed")
	}
	const pending = "/var/roothome/.sch-apply-pending"
	const record = "/var/roothome/.config/supply-chain-hardening/record.json"
	before := tr.Snapshot()
	initialHome, initialHook := homeOf, betweenCheckAndWrite
	t.Cleanup(func() { homeOf, betweenCheckAndWrite = initialHome, initialHook })
	seen := false
	betweenCheckAndWrite = func() {
		homeOf = func(uid int) (homes, error) {
			if !seen {
				seen = true
				if !tr.Exists(pending) {
					t.Fatal("personal history read before obtaining marker")
				}
				if err := os.Rename(tr.Path(record), tr.Path(record+".saved")); err != nil {
					t.Fatal(err)
				}
			}
			return initialHome(uid)
		}
	}
	rc, out, _ := runSch("", "sch", "apply", "--home-only", "--release-age-hours=72")
	if !seen || rc != 1 || !strings.Contains(out, "record changed after preview") || tr.Exists(pending) {
		t.Fatal("expected clean refusal before overwriting changed history")
	}
	if err := os.Rename(tr.Path(record+".saved"), tr.Path(record)); err != nil {
		t.Fatal(err)
	}
	tr.SameSnapshot(before)
}

func TestRootPersonalMarkerRefusalCounts(t *testing.T) {
	tr := fakeHost(t)
	clearPrivEnv(t)
	old := betweenCheckAndWrite
	t.Cleanup(func() { betweenCheckAndWrite = old })
	const marker = "/var/roothome/.sch-apply-pending"
	betweenCheckAndWrite = func() { tr.File(marker, "another apply", 0, 0, 0600) }
	rc, out, errs := runSch("", "sch", "apply", "--home-only", "--skip-refused")
	if rc != 1 || !strings.Contains(out+errs, "unfinished apply") || !strings.Contains(out+errs, ", 0 changed,") || strings.Contains(out, "would create") {
		t.Fatalf("refused before writing: %d %s%s", rc, out, errs)
	}
	if got, _ := tr.Read(marker); got != "another apply" || tr.Exists("/var/roothome/.config/composer/config.json") {
		t.Fatal("changed the other installation")
	}
}

func TestRootPersonalMissingPip(t *testing.T) {
	tr := fakeHost(t)
	clearPrivEnv(t)
	const dir = "/var/roothome/.config/pip"
	tr.Dirs(dir)
	tr.File(dir+"/pip.conf", "[global]\ntimeout = 55\n", 0, 0, 0600)
	if rc, _, _ := runSch("", "sch", "apply", "--home-only", "--accept-user-overwrite"); rc != 0 {
		t.Fatal("initial apply failed")
	}
	if err := os.Rename(tr.Path(dir), tr.Path(dir+".saved")); err != nil {
		t.Fatal(err)
	}
	before := tr.Snapshot()
	for _, op := range []string{"preflight", "apply"} {
		if rc, _, _ := runSch("", "sch", op, "--home-only", "--release-age-hours=72"); rc != 1 {
			t.Fatal("accepted missing pip history")
		}
		tr.SameSnapshot(before)
	}
}
