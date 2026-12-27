//go:build darwin

package main

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func TestPythonSettingsDarwin(t *testing.T) {
	testfs.RequireRoot(t)
	const app = "/home/u/Library/Application Support"
	const poetry = app + "/pypoetry/config.toml"
	for _, which := range []string{"fallback", "existing"} {
		t.Run(which, func(t *testing.T) {
			tr := fakeHost(t)
			tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0644)
			tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0644)
			pip, other := "/home/u/.config/pip/pip.conf", app+"/pip/pip.conf"
			if which == "existing" {
				for _, dir := range []string{"/home/u/Library", app, app + "/pip"} {
					tr.Dir(dir, testfs.UID, testfs.UserGID, 0700)
				}
				pip, other = other, pip
			}
			before := tr.Snapshot()
			for _, p := range []struct{ hours, days, cutoff string }{
				{"48", "2", "2026-12-08T00:00:00Z"},
				{"168", "7", "2026-12-03T00:00:00Z"},
				{"168", "7", "2026-12-03T00:00:00Z"},
			} {
				out := mac2RunUser(t, tr, "apply", "--home-only", "--release-age-hours="+p.hours)
				if !strings.Contains(out, "EXIT 0") {
					t.Fatal(out)
				}
				if got, _ := tr.Read(pip); !strings.Contains("\n"+got+"\n", "\nuploaded-prior-to = "+p.cutoff+"\n") || tr.Exists(other) {
					t.Fatalf("expected only %s to contain pip policy:\n%s", pip, out)
				}
				// XDG_CONFIG_HOME moves Poetry's file, so the second place
				// is for sessions that have it. pip does not follow it.
				for _, file := range []string{poetry, "/home/u/.config/pypoetry/config.toml"} {
					if got, _ := tr.Read(file); !strings.Contains("\n"+got+"\n", "\nmin-release-age = "+p.days+"\n") {
						t.Fatalf("expected %s days in %s:\n%s", p.days, file, out)
					}
				}
			}
			if out := mac2RunUser(t, tr, "remove", "--home-only"); !strings.Contains(out, "EXIT 0") {
				t.Fatal(out)
			}
			assertSameFS(t, tr, before)
		})
	}
}
