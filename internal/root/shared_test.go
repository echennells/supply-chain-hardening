//go:build linux

package root

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"golang.org/x/sys/unix"
)

// Who may read a file that --accept-overwrite replaces is the same after
// sch remove, also after a second apply, or the file is refused.
func TestAcceptedOverwriteKeepsReaders(t *testing.T) {
	const secret = "index-url = \"https://u:p@pypi.example/simple\"\n"
	for _, path := range []string{"/etc/uv/uv.toml", "/etc/pip.conf", "/etc/containers/policy.json"} {
		for _, c := range []struct {
			uid, gid int
			mode     uint32
			ok       bool
		}{
			{0, 0, 0o600, true},
			{0, testfs.UserGID, 0o640, true},
			{0, testfs.UserGID, 0o604, true}, // the group may not read it
			{0, testfs.UserGID, 0o644, true},
			{testfs.UID, testfs.UserGID, 0o644, path != "/etc/pip.conf"},
			{testfs.UID, testfs.UserGID, 0o640, false},
			{testfs.UID, 0, 0o600, false},
			{testfs.UID, testfs.UserGID, 0o044, false},
		} {
			t.Run(fmt.Sprintf("%s %d:%d %04o", path, c.uid, c.gid, c.mode), func(t *testing.T) {
				tr, ex := hostTree(t)
				tr.Dirs("/etc/uv", "/etc/containers")
				tr.File(path, secret, c.uid, c.gid, c.mode)
				before := tr.Snapshot()
				f := Facts{Now: fixedTestNow}
				o := Options{ReleaseAgeHours: 48, Configs: true, Podman: true, AcceptOverwrite: []string{path}}
				rs := ex.Apply(context.Background(), o, f)
				if !c.ok {
					if res := xf1Result(rs, path); res.Outcome != report.Refused || !strings.Contains(res.Detail, "left as it is") && path != "/etc/pip.conf" {
						t.Fatalf("not refused:\n%s", xr1Outcomes(rs))
					}
					tr.SameSnapshot(before)
					return
				}
				for _, hours := range []int{96, 72} {
					if report.AnyRefused(rs) {
						t.Fatal(xr1Outcomes(rs))
					}
					if st, _ := tr.Stat(path); st.Uid != 0 || int(st.Gid) != c.gid || st.Mode&0o7777 != 0o644 {
						t.Errorf("after apply %d:%d %04o", st.Uid, st.Gid, st.Mode&0o7777)
					}
					if body, _ := tr.Read(path); strings.Contains(body, "pypi.example") {
						t.Error("not replaced")
					}
					o.ReleaseAgeHours = hours
					rs = ex.Apply(context.Background(), o, f)
				}
				if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
					t.Fatal(xr1Outcomes(rs))
				}
				st, _ := tr.Stat(path)
				if body, _ := tr.Read(path); body != secret || st.Uid != 0 || int(st.Gid) != c.gid || st.Mode&0o7777 != c.mode {
					t.Errorf("after remove %d:%d %04o %q", st.Uid, st.Gid, st.Mode&0o7777, body)
				}
			})
		}
	}
}

// An access list cannot be kept, so a file with one is refused.
func TestAcceptedOverwriteRefusesACL(t *testing.T) {
	const path = "/etc/uv/uv.toml"
	for _, c := range [][2]string{{path, "access"}, {"/etc/uv", "default"}} {
		tr, ex := hostTree(t)
		tr.Dirs("/etc/uv")
		tr.File(path, "offline = true\n", 0, 0, 0o644)
		if err := unix.Setxattr(tr.Path(c[0]), "system.posix_acl_"+c[1], posixACL(testfs.Nobody, 0, 4), 0); err != nil {
			t.Fatal(err)
		}
		before := tr.Snapshot()
		for _, dry := range []bool{true, false} {
			ex.DryRun = dry
			rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true, AcceptOverwrite: []string{path}}, Facts{Now: fixedTestNow})
			if res := xf1Result(rs, path); res.Outcome != report.Refused || !strings.Contains(res.Detail, "ACL") {
				t.Errorf("%s, dry=%t:\n%s", c[1], dry, xr1Outcomes(rs))
			}
			tr.SameSnapshot(before)
		}
	}
}

// The system files count for every account: the npm or yarn of the person who
// applies next does not take a setting out of them that an apply wrote.
func TestSystemFilesKeepWaits(t *testing.T) {
	npmFiles := []string{"/etc/npmrc", "/usr/local/etc/npmrc", "/etc/environment", envLayerPath}
	const yarnrc = RootHome + "/.yarnrc.yml"
	has := func(tr *testfs.Tree, path, setting string) bool {
		body, _ := tr.Read(path)
		return strings.Contains(strings.ToLower(strings.ReplaceAll("\n"+body, "_", "-")), setting)
	}
	opts := func(npm, yarn string, hours int) Options {
		o := Options{ReleaseAgeHours: hours, Configs: true, EnvLayer: true, YarnVersion: yarn, NpmGlobalPath: "/usr/local/etc/npmrc"}
		if npm != "" {
			o.NpmVersions = strings.Split(npm, " ")
		}
		return o
	}
	for _, c := range []struct {
		npm, yarn   string // of the second person
		note, ynote string
	}{
		{"11.6.2", "1.22.22", "keeps min-release-age and allow-git from", "keeps enableHardenedMode from"},
		{"11.9.0", "2.4.3", "keeps min-release-age from", "keeps npmMinimalAgeGate and enableHardenedMode from"},
		{"11.19.1", "4.19.0", "", ""},
		{"", "", "", ""},
	} {
		t.Run(c.npm+" "+c.yarn, func(t *testing.T) {
			tr, ex := hostTree(t)
			tr.Dirs(RootHome, "/usr/local/etc")
			f := Facts{Now: fixedTestNow, HasRootHome: true}
			if rs := ex.Apply(context.Background(), opts("11.19.1", "4.19.0", 48), f); report.AnyRefused(rs) {
				t.Fatal(xr1Outcomes(rs))
			}
			for _, dry := range []bool{true, false, false} {
				ex.DryRun = dry
				rs := ex.Apply(context.Background(), opts(c.npm, c.yarn, 96), f)
				if report.AnyRefused(rs) {
					t.Fatal(xr1Outcomes(rs))
				}
				if got := xf1Result(rs, "/etc/npmrc").Detail; c.note == "" && strings.Contains(got, "keeps") || !strings.Contains(got, c.note) {
					t.Errorf("npm, dry=%t: %q", dry, got)
				}
				if got := xf1Result(rs, yarnrc).Detail; c.ynote == "" && got != "" || !strings.Contains(got, c.ynote) {
					t.Errorf("yarn, dry=%t: %q", dry, got)
				}
				if n := strings.Count(xr1Outcomes(rs), "keeps"); (c.note != "") != (n == 2) {
					t.Errorf("dry=%t:\n%s", dry, xr1Outcomes(rs))
				}
			}
			for _, path := range npmFiles {
				if !has(tr, path, "min-release-age=4\n") || !has(tr, path, "allow-git=none\n") {
					t.Errorf("%s lost a setting", path)
				}
			}
			if !has(tr, yarnrc, "\nnpmminimalagegate: 5760\n") || !has(tr, yarnrc, "\nenablehardenedmode: true\n") {
				t.Error("root's yarn config lost a setting")
			}
		})
	}
	t.Run("not there", func(t *testing.T) {
		tr, ex := hostTree(t)
		tr.Dirs(RootHome, "/usr/local/etc", "/usr/etc")
		// Lines of an administrator are not sch's.
		tr.File("/usr/etc/npmrc", "min-release-age=1\nallow-git=none\n", 0, 0, 0o644)
		f := Facts{Now: fixedTestNow, HasRootHome: true}
		rs := ex.Apply(context.Background(), opts("11.6.2", "2.4.3", 48), f)
		if report.AnyRefused(rs) || strings.Contains(xr1Outcomes(rs), "keeps") {
			t.Fatal(xr1Outcomes(rs))
		}
		for _, path := range npmFiles {
			if has(tr, path, "\nmin-release-age=") || has(tr, path, "\nallow-git=") || has(tr, path, "npm-config-min-release-age=") {
				t.Errorf("%s has a setting that this npm warns about", path)
			}
		}
		if has(tr, yarnrc, "\nnpmminimalagegate") || has(tr, yarnrc, "\nenablehardenedmode") {
			t.Error("root's yarn config has a setting that Yarn 2 stops at")
		}
		// One file is enough: the others get the setting back.
		if rs := ex.Apply(context.Background(), opts("11.19.1", "", 48), f); report.AnyRefused(rs) {
			t.Fatal(xr1Outcomes(rs))
		}
		if err := os.Remove(tr.Path("/etc/npmrc")); err != nil {
			t.Fatal(err)
		}
		if rs := ex.Apply(context.Background(), opts("11.6.2", "", 48), f); report.AnyRefused(rs) || !has(tr, "/etc/npmrc", "\nmin-release-age=2\n") {
			t.Fatal(xr1Outcomes(rs))
		}
	})
}
