//go:build linux || darwin || windows

package trust_test

import (
	"runtime"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// MissingInSticky (review 2E-zshenv-followup2-5, ZFU2e-10): true only for a
// name missing from a root-owned sticky directory inside a trusted one.
func TestMissingInSticky(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/a", "/b")
	tr.Dir("/a/s", 0, 0, 0o1777)
	tr.Dir("/a/us", u, u, 0o1777)
	tr.Dir("/a/w", 0, 0, 0o777)
	tr.Dir("/b/open", 0, 0, 0o777)
	tr.Dir("/b/open/s", 0, 0, 0o1777)
	tr.File("/a/s/f", "x", testfs.Nobody, testfs.Nobody, 0o644)
	tr.Link("/a/s/l", "/nowhere", testfs.Nobody, testfs.Nobody)
	// A dangling link the directory's owner owns: fs.protected_symlinks
	// lets that one be followed (another's gives EACCES), so only this case
	// tells a link that is there from a name that is missing (review 6,
	// mutant T04).
	tr.Link("/a/s/l0", "/nowhere", 0, 0)
	tr.Link("/a/ls", "s", 0, 0)
	r := resolver(t, tr)
	for _, tc := range []struct {
		dir, name string
		want      bool
		policy    trust.Policy
	}{
		{"/a/s", "none", true, trust.User(u)},
		{"/a/s", "none", true, trust.Root()},
		{"/a/s", "f", false, trust.User(u)},
		{"/a/s", "l", false, trust.User(u)},
		{"/a/s", "l0", false, trust.User(u)},
		{"/a/us", "none", false, trust.User(u)},
		{"/a/w", "none", false, trust.User(u)},
		{"/a", "none", false, trust.User(u)},
		{"/a/ls", "none", false, trust.User(u)},
		{"/b/open/s", "none", false, trust.User(u)},
		{"/a/nodir", "none", false, trust.User(u)},
		{"/a/s", "..", false, trust.User(u)},
		{"/a/s", "x/y", false, trust.User(u)},
		{"/", "none", false, trust.User(u)},
		{"a/s", "none", false, trust.User(u)},
	} {
		if got := r.MissingInSticky(tc.dir, tc.name, tc.policy); got != tc.want {
			t.Errorf("MissingInSticky(%q, %q) = %v, want %v", tc.dir, tc.name, got, tc.want)
		}
	}
}

// PrivateDir (decision 63.1): true only for a directory owned by the user
// with no group or other bits, in a root-owned parent only root may write,
// reached with no link, through trusted directories or root-owned sticky
// ones: pam_tmpdir's /tmp/user/<uid>, systemd's /run/user/<uid>.
func TestPrivateDir(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/run/user")
	tr.Dir("/tmp", 0, 0, 0o1777)
	tr.Dir("/tmp/user", 0, 0, 0o711)
	tr.Dir("/tmp/user/1000", u, u, 0o700)
	tr.Dir("/tmp/user/65534", testfs.Nobody, testfs.Nobody, 0o700)
	tr.Dir("/tmp/user/1000/sub", u, u, 0o700)
	tr.Dir("/run/user/1000", u, u, 0o700)
	tr.Dir("/tmp/mine", u, u, 0o700)
	tr.Dir("/tmp/opent", 0, 0, 0o777)
	tr.Dir("/tmp/opent/1000", u, u, 0o700)
	tr.Dir("/tmp/grp", 0, 0, 0o731)
	tr.Dir("/tmp/grp/1000", u, u, 0o700)
	tr.Dir("/tmp/ush", u, u, 0o1777)
	tr.Dir("/tmp/ush/x", 0, 0, 0o755)
	tr.Dir("/tmp/ush/x/1000", u, u, 0o700)
	tr.Dir("/tmp/user2", 0, 0, 0o711)
	tr.Dir("/tmp/user2/1000", u, u, 0o750)
	tr.Dir("/tmp/user3", 0, 0, 0o711)
	tr.Dir("/tmp/user3/1000", u, u, 0o701)
	tr.Dir("/w", 0, 0, 0o777)
	tr.Dir("/w/user", 0, 0, 0o711)
	tr.Dir("/w/user/1000", u, u, 0o700)
	tr.Link("/tmp/ln", "user/1000", 0, 0)
	tr.Link("/tmp/lp", "user", 0, 0)
	tr.File("/tmp/user/f", "x", u, u, 0o600)
	r := resolver(t, tr)
	for _, tc := range []struct {
		dir  string
		uid  int
		want bool
	}{
		{"/tmp/user/1000", u, true},
		{"/run/user/1000", u, true},
		{"/tmp/user/1000", testfs.Nobody, false},
		{"/tmp/user/65534", u, false},
		{"/tmp/user/1000/sub", u, false},
		{"/tmp/mine", u, false},
		{"/tmp/opent/1000", u, false},
		{"/tmp/grp/1000", u, false},
		{"/tmp/ush/x/1000", u, false},
		{"/tmp/user2/1000", u, false},
		{"/tmp/user3/1000", u, runtime.GOOS == "windows"}, // to go through it means nothing there
		{"/w/user/1000", u, false},
		{"/tmp/ln", u, false},
		{"/tmp/lp/1000", u, false},
		{"/tmp/user/f", u, false},
		{"/tmp/user/none", u, false},
		{"/tmp/user/1000/", u, false},
		{"/tmp/user/../user/1000", u, false},
		{"tmp/user/1000", u, false},
		{"/tmp", u, false},
		{"/tmp/user/1000", 0, false},
	} {
		if got := r.PrivateDir(tc.dir, tc.uid, trust.User(u)); got != tc.want {
			t.Errorf("PrivateDir(%q, %d) = %v, want %v", tc.dir, tc.uid, got, tc.want)
		}
	}
}
