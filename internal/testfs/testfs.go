//go:build linux || darwin || windows

// Package testfs builds fake root trees for tests (engineering rule 2.5: fake
// roots only, never real system paths). Files, directories and links get the
// exact owners and modes asked for, so the tests need root; RequireRoot skips
// without it, or fails when SCH_REQUIRE_ROOT_TESTS is set (CI's root run), so
// a root test can never pass by being skipped.
package testfs

import (
	"os"
	filepath "path"
	"runtime"
	"strconv"
	"testing"
)

// Test accounts that own things in fake trees. Neither needs to exist.
const (
	UID      = 1000  // the "user"
	Nobody   = 65534 // another account
	RootUID  = 0
	RootGID  = 0
	UserGID  = 1000
	OtherGID = 65534
)

// RequireRoot skips a test that needs root, or fails it in a run that must
// not skip root tests.
func RequireRoot(t testing.TB) {
	t.Helper()
	if givesAway() {
		return
	}
	if os.Getenv("SCH_REQUIRE_ROOT_TESTS") != "" {
		t.Fatal("this test needs root, and SCH_REQUIRE_ROOT_TESTS is set")
	}
	t.Skip("needs root: the fake trees have files owned by other accounts")
}

// Tree is a fake root: Root is a root-owned 0755 directory on the host.
type Tree struct {
	t    testing.TB
	Root string
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Dirs makes root-owned 0755 directories for every element of each path.
func (tr *Tree) Dirs(paths ...string) {
	tr.t.Helper()
	for _, p := range paths {
		cur := "/"
		for _, c := range splitPath(p) {
			cur = filepath.Join(cur, c)
			if _, err := os.Lstat(tr.Path(cur)); err == nil {
				continue
			}
			tr.Dir(cur, 0, 0, 0o755)
		}
	}
}

func splitPath(p string) []string {
	var out []string
	for p != "/" && p != "." && p != "" {
		out = append([]string{filepath.Base(p)}, out...)
		p = filepath.Dir(p)
	}
	return out
}

// HardLink makes p another name for existing (both fake-root paths).
func (tr *Tree) HardLink(p, existing string) {
	tr.t.Helper()
	must(tr.t, os.Link(tr.Path(existing), tr.Path(p)))
}

// Read returns a file's content ("" and false if it cannot be read).
func (tr *Tree) Read(p string) (string, bool) {
	b, err := os.ReadFile(tr.Path(p))
	return string(b), err == nil
}

// Exists reports whether anything (a dangling link included) is at p.
func (tr *Tree) Exists(p string) bool {
	_, err := os.Lstat(tr.Path(p))
	return err == nil
}

// Entries lists a directory's entry names.
func (tr *Tree) Entries(p string) []string {
	tr.t.Helper()
	des, err := os.ReadDir(tr.Path(p))
	must(tr.t, err)
	var out []string
	for _, d := range des {
		out = append(out, d.Name())
	}
	return out
}

// SameSnapshot fails the test if the tree differs from before.
func (tr *Tree) SameSnapshot(before map[string]string) {
	tr.t.Helper()
	after := tr.Snapshot()
	for k, v := range before {
		if after[k] != v {
			tr.t.Errorf("changed: %s\n  before: %s\n  after:  %s", k, v, after[k])
		}
	}
	for k, v := range after {
		if _, ok := before[k]; !ok {
			tr.t.Errorf("appeared: %s (%s)", k, v)
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// NotOnWindows skips a test there, and why says what it would need.
func NotOnWindows(t testing.TB, why string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip(why)
	}
}
