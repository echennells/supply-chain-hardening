//go:build linux

package root

// Controls for review xmodel-root-1 (reports/v3/review-xmodel-root-1.md),
// adapted from the reviewer's probes. Each fails on 0034821 and passes after
// the fix, so this file uses only what 0034821 already had.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"golang.org/x/sys/unix"
)

func xr1Outcomes(rs []report.Result) string {
	var b strings.Builder
	for _, r := range rs {
		fmt.Fprintf(&b, "  %-14s %-12s %s | %s\n", r.Outcome, r.Op, r.Dest, r.Detail)
	}
	return b.String()
}

// xr1Guesses is the attacker's dictionary; the real password is in it.
var xr1Guesses = []string{"password", "123456", "letmein", "qwerty", "hunter1", "hunter2", "hunter3", "corp2026"}

func xr1NpmrcPassword(pw string) string {
	return "registry=https://registry.corp.invalid/\n" +
		"//registry.corp.invalid/:username=ci-bot\n" +
		"//registry.corp.invalid/:_password=" + base64.StdEncoding.EncodeToString([]byte(pw)) + "\n"
}

func xr1NpmrcAuth(pw string) string {
	return "ignore-scripts=false\nregistry=https://registry.corp.invalid/\n" +
		"//registry.corp.invalid/:_auth=" + base64.StdEncoding.EncodeToString([]byte("ci-bot:"+pw)) + "\n"
}

func xr1PipConf(pw string) string {
	return "[global]\nindex-url = https://ci:" + pw + "@nexus.corp.invalid/repository/pypi/simple\n"
}

// xr1Crack runs TestHelperXR1Crack as uid 65534 (no group of the secret
// file) and reports what it found. The child reads every file in root's record
// directory it can, takes every sha256 in them, and tests the dictionary
// against them, both as the file the admin had and as sch's merge of it.
func xr1Crack(t *testing.T, tr *testfs.Tree, kind, secret string) string {
	t.Helper()
	out, err := testfs.RunAs(t, testfs.Nobody, testfs.OtherGID, "TestHelperXR1Crack", kind, tr.Path(secret), tr.Path(RecordDir))
	t.Logf("child (uid %d):\n%s", testfs.Nobody, out)
	if err != nil {
		t.Fatalf("child: %v", err)
	}
	if strings.Contains(out, "CONTROL FAILED") {
		t.Fatalf("the child could read %s itself", secret)
	}
	return out
}

var xr1Hex = regexp.MustCompile(`[0-9a-f]{64}`)

func TestHelperXR1Crack(t *testing.T) {
	args := testfs.ChildArgs(t)
	kind, secret, dir := args[0], args[1], args[2]
	if _, err := os.ReadFile(secret); err == nil {
		fmt.Println("CONTROL FAILED: the child can read the secret file itself")
		return
	}
	hashes := map[string]string{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		fmt.Println("cannot list the record directory:", err)
	}
	for _, e := range ents {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			fmt.Printf("cannot read %s: %v\n", e.Name(), err)
			continue
		}
		for _, h := range xr1Hex.FindAllString(string(raw), -1) {
			hashes[h] = e.Name()
		}
	}
	fmt.Printf("%d hash(es) readable\n", len(hashes))
	// The attacker rebuilds sch's block: the window is in the 0644 record's
	// intent, and the template is public.
	files, err := renderAll(Options{ReleaseAgeHours: 48, Configs: true}, Facts{Now: fixedTestNow})
	if err != nil {
		fmt.Println("render:", err)
		return
	}
	for _, g := range xr1Guesses {
		var cands [][]byte
		switch kind {
		case "npmrc-password", "npmrc-auth":
			c := xr1NpmrcPassword(g)
			if kind == "npmrc-auth" {
				c = xr1NpmrcAuth(g)
			}
			cands = append(cands, []byte(c))
			if res, err := npmrc.MergeWithOptions([]byte(c), true, files[render.EtcNpmrc], npmrc.Options{RemoveBefore: true, WarnWildcardExclude: true}); err == nil {
				cands = append(cands, res.Content)
			}
		case "pip":
			cands = append(cands, []byte(xr1PipConf(g)))
		}
		for _, c := range cands {
			s := sha256.Sum256(c)
			if f, ok := hashes[hex.EncodeToString(s[:])]; ok {
				fmt.Printf("CRACKED password=%s (from %s)\n", g, f)
				return
			}
		}
	}
	fmt.Println("not cracked")
}

// XR1-2 (b), the coordinator's control: a 0640 /etc/npmrc holding a password
// is merged (no copy). On 0034821 the merged file's sha256 is in the 0644
// record, and uid 65534 confirms the password offline.
func TestXR1_2RootRecordGivesNoHashOfSecretNpmrc(t *testing.T) {
	tr, ex := hostTree(t)
	tr.File("/etc/npmrc", xr1NpmrcPassword("hunter2"), 0, testfs.UserGID, 0o640)
	if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true}, Facts{Now: fixedTestNow}); report.AnyRefused(rs) {
		t.Fatalf("apply:\n%s", xr1Outcomes(rs))
	}
	if st, _ := tr.Stat("/etc/npmrc"); st.Mode&0o7777 != 0o640 {
		t.Fatalf("setup: /etc/npmrc mode %04o", st.Mode&0o7777)
	}
	if out := xr1Crack(t, tr, "npmrc-password", "/etc/npmrc"); strings.Contains(out, "CRACKED") {
		t.Errorf("XR1-2: account 65534 confirmed the 0640 /etc/npmrc password from root's record directory")
	}
}

// XR1-2 (a): with a dropped line root copies the 0640 /etc/npmrc first; on
// 0034821 the copy's sha256 (backup_sha256) is in the 0644 record.
func TestXR1_2RootRecordGivesNoBackupHashOfNpmrc(t *testing.T) {
	tr, ex := hostTree(t)
	tr.File("/etc/npmrc", xr1NpmrcAuth("hunter2"), 0, testfs.UserGID, 0o640)
	if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true}, Facts{Now: fixedTestNow}); report.AnyRefused(rs) {
		t.Fatalf("apply:\n%s", xr1Outcomes(rs))
	}
	if out := xr1Crack(t, tr, "npmrc-auth", "/etc/npmrc"); strings.Contains(out, "CRACKED") {
		t.Errorf("XR1-2: account 65534 confirmed the pre-sch /etc/npmrc password from root's record directory")
	}
}

// XR1-2 (a): a credential-bearing 0640 /etc/pip.conf replaced with
// --accept-overwrite. The live file is sch's template; on 0034821 the copy's
// sha256 is in the 0644 record.
func TestXR1_2RootRecordGivesNoBackupHashOfPipConf(t *testing.T) {
	tr, ex := hostTree(t)
	tr.File("/etc/pip.conf", xr1PipConf("hunter2"), 0, testfs.UserGID, 0o640)
	o := Options{ReleaseAgeHours: 48, Configs: true, AcceptOverwrite: []string{"/etc/pip.conf"}}
	if rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}); report.AnyRefused(rs) {
		t.Fatalf("apply:\n%s", xr1Outcomes(rs))
	}
	// The child cannot read the 0600 copy either; it stands in for the file.
	var cp string
	for _, n := range tr.Entries("/etc") {
		if strings.HasPrefix(n, "pip.conf.") {
			cp = "/etc/" + n
		}
	}
	if cp == "" {
		t.Fatal("setup: no 0600 copy of /etc/pip.conf")
	}
	if out := xr1Crack(t, tr, "pip", cp); strings.Contains(out, "CRACKED") {
		t.Errorf("XR1-2: account 65534 confirmed the replaced /etc/pip.conf credential from root's record directory")
	}
}

// XR1-2: the hashes root still needs are kept where only root reads them, and
// remove still works from them: the 0600 private record exists beside the
// 0644 record, and remove restores the copy and takes both records away.
func TestXR1_2PrivateRecordIsRootOnlyAndRemoveUsesIt(t *testing.T) {
	tr, ex := hostTree(t)
	tr.File("/etc/npmrc", xr1NpmrcAuth("hunter2"), 0, testfs.UserGID, 0o640)
	o := Options{ReleaseAgeHours: 48, Configs: true}
	if rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}); report.AnyRefused(rs) {
		t.Fatalf("apply:\n%s", xr1Outcomes(rs))
	}
	priv := RecordDir + "/record-private.json"
	st, ok := tr.Stat(priv)
	if !ok || st.Mode&0o7777 != 0o600 || st.Uid != 0 || st.Gid != 0 {
		t.Fatalf("XR1-2: %s: present %v, %+v; want root:root 0600", priv, ok, st)
	}
	if rst, _ := tr.Stat(recordAbs); rst.Mode&0o7777 != 0o644 {
		t.Fatalf("the record is %04o; decision 2 keeps it 0644", rst.Mode&0o7777)
	}
	rs := ex.Remove(context.Background())
	if report.AnyRefused(rs) {
		t.Fatalf("remove:\n%s", xr1Outcomes(rs))
	}
	if c, _ := tr.Read("/etc/npmrc"); c != xr1NpmrcAuth("hunter2") {
		t.Fatalf("remove did not restore /etc/npmrc: %q\n%s", c, xr1Outcomes(rs))
	}
	if tr.Exists(priv) || tr.Exists(recordAbs) || tr.Exists(RecordDir) {
		t.Fatalf("remove left %s, %s or %s behind:\n%s", priv, recordAbs, RecordDir, xr1Outcomes(rs))
	}
}

// XR1-2: a root record in the format that held hashes in the 0644 file
// (sch.record/v1) is refused as unreadable, not used.
func TestXR1_2EarlierRootRecordFormatRefused(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dir(RecordDir, 0, 0, 0o755)
	tr.File(recordAbs, `{"schema":"sch.record/v1","files":{}}`, 0, 0, 0o644)
	if _, found, err := ReadRecord(ex.Resolver, ex.Allow); found || err == nil {
		t.Fatalf("XR1-2: an sch.record/v1 root record was accepted (found %v, err %v)", found, err)
	}
	rs := ex.Remove(context.Background())
	if !report.AnyRefused(rs) || !tr.Exists(recordAbs) {
		t.Fatalf("XR1-2: remove used an sch.record/v1 root record:\n%s", xr1Outcomes(rs))
	}
}

// XR1-3: a file that already held exactly sch's content, with another mode,
// group or owner, is not removed by remove; its group stays, and the mode goes
// back. On 0034821 it was recorded with no prior and unlinked.
func TestXR1_3PreexistingIdenticalOtherMetaNotRemoved(t *testing.T) {
	cases := []struct {
		name      string
		uid, gid  int
		mode      uint32
		wantAfter uint32 // mode after remove; the owner is root and the group stays
	}{
		{"CONTROL same meta 0644 root", 0, 0, 0o644, 0o644},
		{"mode 0600", 0, 0, 0o600, 0o600},
		{"group 1000 0640", 0, testfs.UserGID, 0o640, 0o640},
		{"group 1000 0644", 0, testfs.UserGID, 0o644, 0o644},
		{"owner 1000 0644", testfs.UID, testfs.UserGID, 0o644, 0o644},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr, ex := hostTree(t)
			o := Options{ReleaseAgeHours: 48, Configs: true}
			f := Facts{Now: fixedTestNow}
			files, err := renderAll(o, f)
			if err != nil {
				t.Fatal(err)
			}
			pip := string(files[render.EtcPipConf])
			tr.File("/etc/pip.conf", pip, c.uid, c.gid, c.mode)
			if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
				t.Fatalf("apply:\n%s", xr1Outcomes(rs))
			}
			rs := ex.Remove(context.Background())
			if report.AnyRefused(rs) {
				t.Fatalf("remove:\n%s", xr1Outcomes(rs))
			}
			got, ok := tr.Read("/etc/pip.conf")
			if !ok || got != pip {
				t.Fatalf("XR1-3: pre-existing /etc/pip.conf (uid %d gid %d mode %04o) after remove: present %v\n%s", c.uid, c.gid, c.mode, ok, xr1Outcomes(rs))
			}
			st, _ := tr.Stat("/etc/pip.conf")
			if st.Mode&0o7777 != c.wantAfter || st.Uid != 0 || int(st.Gid) != c.gid {
				t.Fatalf("XR1-3: after remove %d:%d %04o; want 0:%d %04o\n%s", st.Uid, st.Gid, st.Mode&0o7777, c.gid, c.wantAfter, xr1Outcomes(rs))
			}
		})
	}
}

// XR1-4: an admin edits /etc/pip.conf after apply, and a re-apply in the same
// window (--accept-overwrite) copies the edit and writes sch's content again.
// On 0034821 remove restored the pre-sch original, reported success, and the
// edit survived only as a copy nothing names. Remove now refuses, names both
// copies, and leaves both.
func TestXR1_4SameWindowReapplyAfterEditRefusesAndNamesBoth(t *testing.T) {
	tr, ex := hostTree(t)
	orig := "[global]\ntimeout = 10\n"
	edited := "[global]\nindex-url = https://pypi.corp.invalid/simple\ntimeout = 99\n"
	tr.File("/etc/pip.conf", orig, 0, 0, 0o640)
	o := Options{ReleaseAgeHours: 48, Configs: true, AcceptOverwrite: []string{"/etc/pip.conf"}}
	f := Facts{Now: fixedTestNow}
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatalf("apply 1:\n%s", xr1Outcomes(rs))
	}
	tr.File("/etc/pip.conf", edited, 0, 0, 0o640)
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatalf("apply 2:\n%s", xr1Outcomes(rs))
	}
	copies := map[string]string{}
	for _, n := range tr.Entries("/etc") {
		if strings.HasPrefix(n, "pip.conf.") {
			c, _ := tr.Read("/etc/" + n)
			copies[c] = n
		}
	}
	if copies[orig] == "" || copies[edited] == "" {
		t.Fatalf("setup: copies %v", copies)
	}
	live, _ := tr.Read("/etc/pip.conf")
	rs := ex.Remove(context.Background())
	var pip report.Result
	for _, r := range rs {
		if r.Dest == "/etc/pip.conf" {
			pip = r
		}
	}
	if pip.Outcome != report.Refused || !strings.Contains(pip.Detail, copies[orig]) || !strings.Contains(pip.Detail, copies[edited]) {
		t.Fatalf("XR1-4: remove of /etc/pip.conf: %q %q; want refused naming %s and %s\n%s", pip.Outcome, pip.Detail, copies[orig], copies[edited], xr1Outcomes(rs))
	}
	if got, _ := tr.Read("/etc/pip.conf"); got != live {
		t.Fatalf("XR1-4: the refused remove changed /etc/pip.conf to %q", got)
	}
	for c, n := range copies {
		if got, ok := tr.Read("/etc/" + n); !ok || got != c {
			t.Fatalf("XR1-4: copy %s gone or changed", n)
		}
	}
}

// XR1-6: a remove that finishes unlinks .lock while it holds the lock. A run
// that opened the old .lock just before can then lock the unlinked inode
// while another run makes and locks a new .lock. Here the swap happens
// between this run's open and its flock (the lockFchown hook runs in that
// window). On 0034821 the run held the unlinked inode, and a second open of
// .lock could take the lock too.
func TestXR1_6LockIsOnTheFileAtTheLockName(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dir(RecordDir, 0, 0, 0o755)
	saved := lockFchown
	t.Cleanup(func() { lockFchown = saved })
	swapped := 0
	lockFchown = func(fd, uid, gid int) error {
		if err := saved(fd, uid, gid); err != nil {
			return err
		}
		if swapped == 0 {
			swapped++
			if err := os.Remove(tr.Path(lockAbs)); err != nil {
				return err
			}
			tr.File(lockAbs, "", 0, 0, 0o600)
		}
		return nil
	}
	unlock, err := ex.lock()
	if err != nil {
		t.Fatalf("lock: %v", err)
	}
	defer unlock()
	if swapped != 1 {
		t.Fatalf("setup: the swap ran %d times", swapped)
	}
	fd, err := unix.Open(tr.Path(lockAbs), unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	if err == nil {
		t.Fatal("XR1-6: the run holds a lock on an unlinked .lock; another run locked the file at the lock's name")
	}
	if !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("flock: %v", err)
	}
}
