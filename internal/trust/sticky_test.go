//go:build linux || darwin

package trust_test

import (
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
