package safefs

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// Another program of the account changes the folder while sch works in it. Each
// hook does so at the worst moment; what the other program put there stays.
func TestSwapsOnWindows(t *testing.T) {
	dir, _, h := folder(t)
	t.Cleanup(func() {
		testHookAfterWrite, testHookRename, testHookAfterMkdir, testHookBeforeHash, testHookBeforeRead = nil, nil, nil, nil, nil
	})
	at := func(name string) string { return filepath.Join(dir, name) }
	put := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(at(name), []byte(body), 0o600); err != nil {
			t.Error(err)
		}
	}
	swap := func(from, to string) {
		t.Helper()
		if err := os.Rename(at(from), at(to)); err != nil {
			t.Error(err)
		}
	}
	refused := func(what string, err error, why, name, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v, want a refusal with %q", what, err, why)
		}
		if b, _ := os.ReadFile(at(name)); string(b) != want {
			t.Errorf("%s: %s is %q, want %q", what, name, b, want)
		}
		if strings.Contains(names(t, dir), ".sch-tmp-") {
			t.Errorf("%s: left %s", what, names(t, dir))
		}
	}
	ours := own
	sum := sha256.Sum256([]byte("OURS"))
	ours.Prev = &sum

	testHookAfterWrite = func(int, string, int) { put("new", "another's") }
	_, err := CreateOrReplace(h, "new", []byte("ours"), own)
	refused("a name that appears", err, "appeared while the new file was written", "new", "another's")
	testHookAfterWrite = nil

	put("hashed", "PERSON")
	put("bait", "OURS")
	testHookBeforeHash = func(_ int, name string) {
		if name == "hashed" {
			swap("bait", "hashed")
		}
	}
	_, err = CreateOrReplace(h, "hashed", []byte("new"), ours)
	refused("a file swapped in before the hash", err, "changed while being examined", "hashed", "OURS")
	testHookBeforeHash = nil

	put("read", "ours")
	put("other", "token")
	testHookBeforeRead = func(_ int, name string) { swap("other", name) }
	_, b, err := ReadFile(h, "read", 100)
	refused("a file swapped in before the read", err, "changed while being examined", "read", "token")
	if b != nil {
		t.Errorf("read %q", b)
	}
	testHookBeforeRead = nil

	put("inplace", "OURS")
	put("later", "SWAPPED")
	testHookRename = func(bool) error {
		swap("later", "inplace")
		return unix.EBUSY
	}
	_, err = CreateOrReplace(h, "inplace", []byte("new"), ours)
	refused("a file swapped in before a write in place", err, "changed before it could be written in place", "inplace", "SWAPPED")
	testHookRename = nil

	testHookAfterMkdir = func(_ int, name string) { put(filepath.Join(name, "planted"), "x") }
	_, err = EnsureDir(h, "made", own)
	refused("a file in a new folder", err, "is not the empty directory just made", `made\planted`, "x")
	testHookAfterMkdir = nil

	// CONTROL: with nobody else at work each of these is done.
	put("fine", "OURS")
	if out, err := CreateOrReplace(h, "fine", []byte("new"), ours); err != nil || out != Replaced {
		t.Errorf("CONTROL: %v %v", out, err)
	}
	if out, err := EnsureDir(h, "folder", own); err != nil || out != Created {
		t.Errorf("CONTROL: %v %v", out, err)
	}
}

// What an interrupted run left is swept, and nothing that only looks like it.
func TestSweepOnWindows(t *testing.T) {
	dir, _, h := folder(t)
	left := ".sch-tmp-0123456789abcdef"
	for _, name := range []string{left, ".sch-tmp-aaaaaaaaaaaaaaaa", ".sch-tmp-short", "pip.ini"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(dir, ".sch-tmp-aaaaaaaaaaaaaaaa"), filepath.Join(dir, "keep")); err != nil {
		t.Fatal(err)
	}
	removed, err := SweepTemps(h)
	if err != nil || len(removed) != 1 || removed[0] != left {
		t.Errorf("removed %q: %v", removed, err)
	}
	if got, want := names(t, dir), ".sch-tmp-aaaaaaaaaaaaaaaa .sch-tmp-short keep pip.ini"; got != want {
		t.Errorf("left %q, want %q", got, want)
	}
}
