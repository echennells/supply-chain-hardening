//go:build linux || darwin

package projectscan

import (
	"os"
	"testing"
)

func TestProjectRecheck(t *testing.T) {
	t.Chdir(t.TempDir())
	if !UserAllowed() {
		report, check := InspectForLaunch(true)
		if report.Complete || check() {
			t.Fatal("privileged review was accepted")
		}
		return
	}
	for _, which := range []string{"unchanged", "same-size", "identical-copy", "new", "deleted", "symlink", "extended", "init-entry", "empty-to-selected", "out-of-scope"} {
		t.Run(which, func(t *testing.T) {
			t.Chdir(t.TempDir())
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			write := func(file, value string) { check(os.WriteFile(file, []byte(value), 0600)) }
			const name, data = "package.json", `{"name":"a"}`
			if which != "empty-to-selected" {
				write(name, data)
			}
			r, again := InspectForLaunch(which == "extended")
			if r.ExitCode(true) != 0 {
				t.Fatalf("fixture: %+v", r)
			}
			switch which {
			case "same-size":
				write(name, `{"name":"b"}`)
			case "identical-copy":
				write("other", data)
				check(os.Rename("other", name))
			case "new", "empty-to-selected":
				write("vite.config.js", "")
			case "deleted":
				check(os.Remove(name))
			case "symlink":
				check(os.Rename(name, "other"))
				check(os.Symlink("other", name))
			case "extended":
				write(".npmrc", "ignore-scripts=true")
			case "init-entry":
				check(os.Mkdir("init", 0700))
				write("init/index.json", "{}")
			case "out-of-scope":
				write("README.md", "ordinary")
			}
			if again() != (which == "unchanged" || which == "out-of-scope") || again() {
				t.Fatal("incorrect recheck or reuse")
			}
		})
	}
}
