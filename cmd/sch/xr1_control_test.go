//go:build linux

package main

// Controls for review xmodel-root-1, user half (reports/v3/review-xmodel-
// root-1.md), adapted from the reviewer's probe. Each fails on 0034821 and
// passes after the fix, so this file uses only what 0034821 already had.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const (
	xr1UserRecDir = "/home/u/.config/supply-chain-hardening"
	xr1UserRec    = xr1UserRecDir + "/record.json"
)

var xr1Now = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

// TestHelperXR1User runs sch as the account it is started as, at a fixed
// time, with the root half stubbed out.
func TestHelperXR1User(t *testing.T) {
	args := testfs.ChildArgs(t)
	newResolver = func() (*trust.Resolver, error) { return trust.Open(args[0]) }
	homeOf = func(int) (homes, error) { return homes{dir: "/home/u", jvm: "/home/u"}, nil }
	runRootHelper = func(string, root.Options, bool, io.Writer, io.Writer) error { return nil }
	runRootRemoveHelper = func(string, bool, []string, io.Writer, io.Writer) error { return nil }
	selfExe = func() (*trust.Handle, error) { return nil, fmt.Errorf("none") }
	selfPath = func() (string, error) { return "/usr/local/bin/sch", nil }
	nowUTC = func() time.Time { return xr1Now }
	code, out, errs := runSch("", append([]string{"sch"}, args[1:]...)...)
	fmt.Printf("EXIT %d\n%s%s", code, out, errs)
}

func xr1UserHost(t *testing.T) *testfs.Tree {
	t.Helper()
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	tr.Dirs("/etc")
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	return tr
}

func xr1RunUser(t *testing.T, tr *testfs.Tree, args ...string) string {
	t.Helper()
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperXR1User", append([]string{tr.Root}, args...)...)
	if err != nil {
		t.Fatalf("sch %v: %v\n%s", args, err, out)
	}
	return out
}

func xr1UserNpmrc(pw string) string {
	return "ignore-scripts=false\n" + // a line sch drops, so it makes a 0600 copy
		"registry=https://registry.corp.invalid/\n" +
		"//registry.corp.invalid/:username=u\n" +
		"//registry.corp.invalid/:_password=" + base64.StdEncoding.EncodeToString([]byte(pw)) + "\n"
}

// XR1-1: the per-user record held backup_sha256 of the 0600 ~/.npmrc, and was
// 0644 in a 0755 directory below a 0755 home, so another account confirmed a
// guessed password offline. It is now 0600 in a 0700 directory, and a
// ~/.config sch makes is 0700.
func TestXR1_1UserRecordIsNotReadableByOthers(t *testing.T) {
	tr := xr1UserHost(t)
	tr.File("/home/u/.npmrc", xr1UserNpmrc("hunter2"), testfs.UID, testfs.UserGID, 0o600)
	if out := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(out, "EXIT 0") {
		t.Fatalf("apply:\n%s", out)
	}
	for p, want := range map[string]uint32{xr1UserRec: 0o600, xr1UserRecDir: 0o700, "/home/u/.config": 0o700} {
		st, ok := tr.Stat(p)
		if !ok || st.Mode&0o7777 != want {
			t.Errorf("XR1-1: %s: present %v, mode %04o; want %04o", p, ok, st.Mode&0o7777, want)
		}
	}
	child, err := testfs.RunAs(t, testfs.Nobody, testfs.OtherGID, "TestHelperXR1UserCrack", tr.Path("/home/u/.npmrc"), tr.Path(xr1UserRecDir))
	t.Logf("child (uid %d):\n%s", testfs.Nobody, child)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(child, "CONTROL FAILED") {
		t.Fatal("the child could read ~/.npmrc itself")
	}
	if strings.Contains(child, "CRACKED") {
		t.Errorf("XR1-1: account %d confirmed u's npm password from u's record", testfs.Nobody)
	}
}

var xr1Hex = regexp.MustCompile(`[0-9a-f]{64}`)

func TestHelperXR1UserCrack(t *testing.T) {
	args := testfs.ChildArgs(t)
	if _, err := os.ReadFile(args[0]); err == nil {
		fmt.Println("CONTROL FAILED: the child can read ~/.npmrc")
		return
	}
	hashes := map[string]bool{}
	ents, err := os.ReadDir(args[1])
	if err != nil {
		fmt.Println("cannot list the record directory:", err)
	}
	for _, e := range ents {
		raw, err := os.ReadFile(filepath.Join(args[1], e.Name()))
		if err != nil {
			fmt.Printf("cannot read %s: %v\n", e.Name(), err)
			continue
		}
		for _, h := range xr1Hex.FindAllString(string(raw), -1) {
			hashes[h] = true
		}
	}
	for _, g := range []string{"password", "123456", "letmein", "hunter1", "hunter2", "qwerty"} {
		s := sha256.Sum256([]byte(xr1UserNpmrc(g)))
		if hashes[hex.EncodeToString(s[:])] {
			fmt.Println("CRACKED password=" + g)
			return
		}
	}
	fmt.Println("not cracked")
}

// XR1-1: a record an earlier sch left 0644 in a 0755 directory ends 0600 in a
// 0700 directory after the next apply, even one that changes nothing else.
func TestXR1_1ExistingUserRecordNarrowedOnNextApply(t *testing.T) {
	tr := xr1UserHost(t)
	if out := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(out, "EXIT 0") {
		t.Fatalf("apply 1:\n%s", out)
	}
	if err := os.Chmod(tr.Path(xr1UserRec), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tr.Path(xr1UserRecDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if out := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(out, "EXIT 0") {
		t.Fatalf("apply 2:\n%s", out)
	}
	for p, want := range map[string]uint32{xr1UserRec: 0o600, xr1UserRecDir: 0o700} {
		if st, ok := tr.Stat(p); !ok || st.Mode&0o7777 != want {
			t.Errorf("XR1-1: %s after the next apply: present %v, mode %04o; want %04o", p, ok, st.Mode&0o7777, want)
		}
	}
}

// XR1-3, user half: a ~/.config/pip/pip.conf that already held exactly sch's
// content at 0600 was recorded as created by sch on 0034821 (Prior "absent")
// and removed by remove. It now stays, at 0600.
func TestXR1_3UserPreexistingIdenticalOtherModeNotRemoved(t *testing.T) {
	const pip = "/home/u/.config/pip/pip.conf"
	learn := xr1UserHost(t)
	if out := xr1RunUser(t, learn, "apply", "--home-only"); !strings.Contains(out, "EXIT 0") {
		t.Fatalf("apply (learning sch's content):\n%s", out)
	}
	content, ok := learn.Read(pip)
	if !ok || content == "" {
		t.Fatal("setup: sch wrote no pip.conf")
	}
	tr := xr1UserHost(t)
	tr.Dir("/home/u/.config", testfs.UID, testfs.UserGID, 0o700)
	tr.Dir("/home/u/.config/pip", testfs.UID, testfs.UserGID, 0o755)
	tr.File(pip, content, testfs.UID, testfs.UserGID, 0o600)
	if out := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(out, "EXIT 0") {
		t.Fatalf("apply:\n%s", out)
	}
	out := xr1RunUser(t, tr, "remove", "--home-only")
	got, ok := tr.Read(pip)
	if !ok || got != content {
		t.Fatalf("XR1-3: the pre-existing 0600 %s after remove: present %v\n%s", pip, ok, out)
	}
	if st, _ := tr.Stat(pip); st.Mode&0o7777 != 0o600 || st.Uid != testfs.UID {
		t.Fatalf("XR1-3: %s after remove is uid %d mode %04o; want uid %d 0600\n%s", pip, st.Uid, st.Mode&0o7777, testfs.UID, out)
	}
}

// XR1-4, user half: ~/.cargo/cooldown.toml with sch's header and a local
// rule is copied (B1) and replaced; the person edits it; a same-window
// re-apply copies the edit (B2) and writes sch's content again. On 0034821
// remove restored B1 and reported success, and B2 was named nowhere. Remove
// now refuses and names both.
func TestXR1_4UserSameWindowReapplyAfterEditRefusesAndNamesBoth(t *testing.T) {
	const cd = "/home/u/.cargo/cooldown.toml"
	tr := xr1UserHost(t)
	tr.Dir("/home/u/.cargo", testfs.UID, testfs.UserGID, 0o755)
	orig := cargoCooldownMarker + "\n[[allow.exact]]\nname = \"orig\"\n"
	tr.File(cd, orig, testfs.UID, testfs.UserGID, 0o644)
	if out := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(out, "EXIT 0") {
		t.Fatalf("apply 1:\n%s", out)
	}
	live, _ := tr.Read(cd)
	edited := live + "\n[[allow.exact]]\nname = \"edited\"\n"
	tr.File(cd, edited, testfs.UID, testfs.UserGID, 0o644)
	if out := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(out, "EXIT 0") {
		t.Fatalf("apply 2:\n%s", out)
	}
	copies := map[string]string{}
	for _, n := range tr.Entries("/home/u/.cargo") {
		if strings.HasPrefix(n, "cooldown.toml.") {
			c, _ := tr.Read("/home/u/.cargo/" + n)
			copies[c] = n
		}
	}
	if copies[orig] == "" || copies[edited] == "" {
		t.Fatalf("setup: copies %v", copies)
	}
	out := xr1RunUser(t, tr, "remove", "--home-only")
	var line string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, cd) {
			line = l
		}
	}
	if !strings.Contains(line, "refused") || !strings.Contains(line, copies[orig]) || !strings.Contains(line, copies[edited]) {
		t.Fatalf("XR1-4: remove of %s: %q; want refused naming %s and %s\n%s", cd, line, copies[orig], copies[edited], out)
	}
	if got, _ := tr.Read(cd); got != live {
		t.Fatalf("XR1-4: the refused remove changed %s to %q", cd, got)
	}
}
