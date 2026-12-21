//go:build linux || darwin

package probe

import "testing"

func FuzzYarnStartup(f *testing.F) {
	for _, s := range []string{"", "ignorePath: false", "yarn-path './local'", "plugins: []", "npmScopes:\n  example:\n    npmAuthToken: test", "\xff\x00"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16<<10 {
			return
		}
		var modern, classic YarnStartup
		readable := modern.read(data, true)
		_ = classic.read(data, false)
		selected := YarnStartup{selected: true, ignored: true}
		if !readable && !selected.ProjectMayDelegate(data) {
			t.Fatal("unreadable project was treated as safe")
		}
		selected.fixedIgnore = true
		if selected.ProjectMayDelegate(data) {
			t.Fatal("project displaced an explicit ignore setting")
		}
		var withPlugin YarnStartup
		if withPlugin.read(append([]byte("plugins: [local]\n"), data...), true) {
			t.Fatal("unexpected permission to probe with a plugin")
		}
	})
}
