//go:build linux || darwin

package probe

import "testing"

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
