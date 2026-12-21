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
		if classic.read(append(append([]byte{}, data...), []byte("\nyarn-path './local'\n")...), false) {
			t.Fatal("Classic path was accepted")
		}
		selected := YarnStartup{selected: true, ignored: true}
		if !readable && !selected.ProjectMayDelegate(data) {
			t.Fatal("unreadable project was treated as safe")
		}
		if readable && modern.seenIgnore && !modern.ignored && !selected.ProjectMayDelegate(data) {
			t.Fatal("project can reactivate a path")
		}
		if !selected.ProjectMayDelegate(append([]byte("ignorePath: false\n"), data...)) {
			t.Fatal("lost an explicit ignorePath override")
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
