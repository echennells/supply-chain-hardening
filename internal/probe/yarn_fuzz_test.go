//go:build linux || darwin || windows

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
		modern.read(data, true)
		if classic.read(append(append([]byte{}, data...), []byte("\nyarn-path './local'\n")...), false) {
			t.Fatal("Classic path was accepted")
		}
		var withPlugin YarnStartup
		if withPlugin.read(append([]byte("plugins: [local]\n"), data...), true) {
			t.Fatal("unexpected permission to probe with a plugin")
		}
	})
}
