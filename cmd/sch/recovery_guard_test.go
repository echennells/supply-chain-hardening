//go:build linux

package main

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func configRun(t *testing.T, tr *testfs.Tree, xdg string, args ...string) string {
	t.Helper()
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithXDG", append([]string{tr.Root, xdg}, args...)...)
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return out
}
func TestChangedConfigLocation(t *testing.T) {
	for _, pair := range [][2]string{{"/home/u/cfg", ""}, {"", "/home/u/cfg"}, {"/home/u/cfg", "/home/u/other"}} {
		tr := xr1UserHost(t)
		orig := xr1UserNpmrc("test")
		tr.File("/home/u/.npmrc", orig, testfs.UID, testfs.UserGID, 0600)
		if out := configRun(t, tr, pair[0], "apply", "--home-only"); !strings.Contains(out, "EXIT 0") {
			t.Fatal(out)
		}
		before := tr.Snapshot()
		for _, args := range [][]string{{"remove", "--home-only"}, {"apply", "--home-only", "--skip-refused"}} {
			out := configRun(t, tr, pair[1], args...)
			if !strings.Contains(out, "EXIT 1") || !strings.Contains(out, "XDG_CONFIG_HOME") {
				t.Fatal(out)
			}
			tr.SameSnapshot(before)
		}
		if out := configRun(t, tr, pair[0], "remove", "--home-only"); !strings.Contains(out, "EXIT 0") {
			t.Fatal(out)
		}
		if got, _ := tr.Read("/home/u/.npmrc"); got != orig || tr.Exists("/home/u/"+locationFile) {
			t.Fatal("original or location guard not restored")
		}
	}
}
func TestInterruptedUserApply(t *testing.T) {
	tr := xr1UserHost(t)
	tr.File("/home/u/"+safefs.ApplyPending, "pending", testfs.UID, testfs.UserGID, 0600)
	before := tr.Snapshot()
	for _, args := range [][]string{{"remove", "--home-only"}, {"preflight", "--home-only"}, {"apply", "--home-only", "--skip-refused"}} {
		if out := xr1RunUser(t, tr, args...); !strings.Contains(out, "EXIT 1") || !strings.Contains(out, "unfinished apply") {
			t.Fatal(out)
		}
		tr.SameSnapshot(before)
	}
}
func TestNpmRewriteDoesNotAccumulateCopies(t *testing.T) {
	tr := xr1UserHost(t)
	p2d2UserApply(t, tr)
	tr.File("/home/u/.npmrc", "ignore-scripts=true\n//example.invalid/:_authToken=marker928\n", testfs.UID, testfs.UserGID, 0600)
	before := tr.Snapshot()
	for i := 0; i < 2; i++ {
		if out := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(out, "EXIT 1") || strings.Contains(out, "marker928") {
			t.Fatal("unsafe reapply")
		}
		tr.SameSnapshot(before)
	}
}

func TestPythonXDGPolicy(t *testing.T) {
	// A session without the variable reads the second place and cannot apply
	// itself (TestChangedConfigLocation), so one apply keeps both alike.
	const base, second = "/home/u/cfg", "/home/u/.config"
	const poetry, pip = "/pypoetry/config.toml", "/pip/pip.conf"
	tr := xr1UserHost(t)
	apply := func(hours string) string {
		return configRun(t, tr, base, "apply", "--home-only", "--release-age-hours="+hours)
	}
	for _, p := range []struct{ hours, days string }{{"48", "2"}, {"168", "7"}, {"168", "7"}} {
		if out := apply(p.hours); !strings.Contains(out, "EXIT 0") {
			t.Fatal(out)
		}
		for file, want := range map[string]string{poetry: "min-release-age = " + p.days, pip: "uploaded-prior-to = "} {
			got, _ := tr.Read(base + file)
			if !strings.Contains(got, want) {
				t.Fatal(got)
			}
			if other, _ := tr.Read(second + file); other != got {
				t.Fatalf("%s for the other kind of session:\n%s", file, other)
			}
		}
	}
	if out := configRun(t, tr, base, "remove", "--home-only"); !strings.Contains(out, "EXIT 0") {
		t.Fatal(out)
	}
	for _, file := range []string{base + poetry, base + pip, second + poetry, second + pip} {
		if tr.Exists(file) {
			t.Fatal("left after remove: " + file)
		}
	}
}

func TestPoetryPersonalOrEdited(t *testing.T) {
	const path = "/home/u/.config/pypoetry/config.toml"
	for _, prior := range []bool{true, false} {
		tr := xr1UserHost(t)
		if prior {
			tr.Dir("/home/u/.config", testfs.UID, testfs.UserGID, 0700)
			tr.Dir("/home/u/.config/pypoetry", testfs.UID, testfs.UserGID, 0700)
		} else if out := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(out, "EXIT 0") {
			t.Fatal(out)
		}
		const self = "[solver]\nmin-release-age = 12\n"
		tr.File(path, self, testfs.UID, testfs.UserGID, 0600)
		out := xr1RunUser(t, tr, "apply", "--home-only", "--release-age-hours=168")
		if !strings.Contains(out, "EXIT 0") {
			t.Fatal(out)
		}
		// A file sch made and the person changed is still in the record, so
		// remove refuses it instead of saying that all is gone.
		if out := xr1RunUser(t, tr, "remove", "--home-only"); strings.Contains(out, "EXIT 0") != prior {
			t.Fatal(out)
		}
		if got, _ := tr.Read(path); got != self {
			t.Fatal("changed personal file")
		}
	}
}

func TestExternalPythonDirs(t *testing.T) {
	tr, run := mixedUser(t)
	out := run(0, "apply", "--home-only", "--accept-user-overwrite")
	if !strings.Contains(out, "pip configuration skipped") || !strings.Contains(out, "Poetry configuration skipped") {
		t.Fatal(out)
	}
	for _, d := range []string{"/extxdg", "/home/u/.config"} {
		if tr.Exists(d+"/pip/pip.conf") || tr.Exists(d+"/pypoetry/config.toml") {
			t.Fatal("unexpected Python settings")
		}
	}
	run(0, "apply", "--accept-user-overwrite")
	run(0, "remove", "--home-only")
	if !tr.Exists("/extxdg/pip/pip.conf") || !tr.Exists("/extxdg/pypoetry/config.toml") {
		t.Fatal("full installation lost")
	}
	run(0, "remove")
	if tr.Exists("/extxdg/pip/pip.conf") || tr.Exists("/extxdg/pypoetry/config.toml") {
		t.Fatal("full installation left behind")
	}
}
