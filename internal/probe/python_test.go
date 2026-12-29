//go:build linux || darwin || windows

package probe

import (
	"slices"
	"testing"
)

// pip 26.2 and later on macOS, in a session with XDG_DATA_HOME.
func TestPipDataDir(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"/u/d", "/u/d/pip"}, {" /u/d/\t", "/u/d/pip"}, {"/u/none", "/u/.config/pip"},
		{"", ""}, {" ", ""}, {"d", ""}, {"/u/x/../d", ""},
	} {
		exists := func(dir string) bool { return dir == "/u/d/pip" }
		if got := pipDataDir("/u", tc.value, true, exists); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.value, got, tc.want)
		}
		if got := pipDataDir("/u", tc.value, false, exists); got != "" {
			t.Errorf("%q moves pip's folder on Linux: %q", tc.value, got)
		}
	}
}

func TestPythonDirs(t *testing.T) {
	const app = "/u/Library/Application Support"
	for _, tc := range []struct {
		mac, appExists   bool
		xdg, pip, poetry string
	}{
		{false, false, "", "/u/.config/pip", "/u/.config/pypoetry"},
		{false, false, "/x", "/x/pip", "/x/pypoetry"},
		{true, false, "", "/u/.config/pip", app + "/pypoetry"},
		{true, true, "", app + "/pip", app + "/pypoetry"},
	} {
		p, q := pythonDirs("/u", tc.xdg, tc.mac, func(dir string) bool { return tc.appExists && dir == app+"/pip" })
		if p != tc.pip || q != tc.poetry {
			t.Fatalf("%+v: %s %s", tc, p, q)
		}
	}
}

// Under LC_ALL=C pip 26.2 fails at a pip.conf with a letter outside ASCII.
// LANG=C alone keeps its answers in English.
func TestPipLocale(t *testing.T) {
	child := []string{"HOME=/home/u", "LC_ALL=C", "LANG=C"}
	want := []string{"HOME=/home/u", "LANG=C", "_PIP_RUNNING_IN_SUBPROCESS=1"}
	if got := PipChildEnv(child); !slices.Equal(got, want) || child[1] != "LC_ALL=C" {
		t.Errorf("%q, the other tools get %q", got, child)
	}
}
