//go:build linux || darwin || windows

package probe

import (
	"os"
	filepath "path"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestProbeProjectPrograms(t *testing.T) {
	const uid, gid = testfs.UID, testfs.UserGID
	for _, tc := range []struct {
		name, wd string
		marked   bool
		allow    bool
	}{
		{"installed", "/home/u", false, true},
		{"checkout", "/home/u", true, false},
		{"unknown working directory", "", false, false},
		{"current directory", "/home/u/work", false, false},
		{"working directory alias", "/home/u/alias", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dirs("/home", "/usr/bin")
			for _, dir := range []string{"/home/u", "/home/u/work", "/home/u/work/bin", "/home/u/bin", "/home/u/.bun", "/home/u/.bun/bin", "/home/u/installed"} {
				tr.Dir(dir, uid, gid, 0o755)
			}
			tr.Link("/home/u/alias", "work", uid, gid)
			if tc.marked {
				tr.File("/home/u/work/.git", "fixture", uid, gid, 0o600)
			}
			marker := filepath.Join(t.TempDir(), "asked")
			for _, tool := range []string{"pnpm", "bun", "yarn", "ruby"} {
				version := "2.11.4"
				if tool == "ruby" {
					version = "Bundler version 2.11.4"
				}
				body := "#!/bin/sh\necho " + tool + " >> " + marker + "\necho " + version + "\n"
				tr.File("/home/u/work/bin/"+tool, body, uid, gid, 0o755)
			}
			tr.Link("/home/u/.bun/bin/bun", "../../work/bin/bun", uid, gid)
			tr.Link("/home/u/bin/yarn", "../work/bin/yarn", uid, gid)
			tr.Link("/home/u/bin/ruby", "../work/bin/ruby", uid, gid)
			tr.File("/usr/bin/bundle", "#!/usr/bin/env ruby\n", 0, 0, 0o755)
			tr.File("/home/u/installed/ruby", "#!/bin/sh\necho 'Bundler version 2.10.3'\n", uid, gid, 0o755)
			r, err := trust.Open(tr.Root)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			env := map[string]string{"PATH": "/home/u/bin:/home/u/alias/bin:/home/u/installed"}
			got := runWith(r, trust.User(uid), "/home/u", tc.wd, uid, env, &sysDirs{binDirs: []string{"/usr/bin"}})
			data, err := os.ReadFile(marker)
			if got.DiscoveryWithheld == tc.allow {
				t.Errorf("project exclusion notice = %t, want %t", got.DiscoveryWithheld, !tc.allow)
			}
			if tc.allow {
				if err != nil || got.PnpmVersion == nil || got.BunVersion == nil || got.YarnVersion == nil || got.BundlerVersion == nil {
					t.Fatalf("installed control did not run every tool, calls %q", data)
				}
				return
			}
			if !os.IsNotExist(err) {
				t.Errorf("project calls %q, read error %v", data, err)
			}
			if tc.wd == "" {
				if got.BundlerVersion != nil {
					t.Error("unexpected query without working directory")
				}
				return
			}
			if got.BundlerVersion == nil || got.BundlerVersion.String() != "2.10.3" {
				t.Error("expected the installed interpreter to remain available")
			}
		})
	}
}

func TestProbeProjectHandoff(t *testing.T) {
	const uid, gid = testfs.UID, testfs.UserGID
	for _, helper := range []string{"python3.12", "npm"} {
		for _, project := range []bool{false, true} {
			tr := testfs.New(t)
			tr.Dirs("/home", "/usr/bin")
			for _, dir := range []string{"/home/u", "/home/u/bin", "/home/u/work"} {
				tr.Dir(dir, uid, gid, 0o755)
			}
			marker := filepath.Join(t.TempDir(), "ran")
			body := "#!/usr/bin/env " + helper + "\n"
			if helper == "npm" {
				body = "#!/bin/sh\nnpm via-helper\n"
			}
			tr.File("/usr/bin/bundle", body, 0, 0, 0o755)
			guard := ""
			if helper == "npm" {
				guard = "[ \"$1\" = via-helper ] || exit 1\n"
			}
			tr.File("/home/u/work/"+helper, "#!/bin/sh\n"+guard+"echo asked > "+marker+"\necho 2.5.3\n", uid, gid, 0o755)
			tr.Link("/home/u/bin/"+helper, "../work/"+helper, uid, gid)
			r, err := trust.Open(tr.Root)
			if err != nil {
				t.Fatal(err)
			}
			wd := "/home/u"
			if project {
				wd += "/work"
			}
			env := map[string]string{"PATH": "/home/u/bin"}
			runWith(r, trust.User(uid), "/home/u", wd, uid, env, &sysDirs{binDirs: []string{"/usr/bin"}})
			r.Close()
			if _, err := os.Stat(marker); (project && !os.IsNotExist(err)) || (!project && err != nil) {
				t.Errorf("%s project=%t unexpected marker status: %v", helper, project, err)
			}
		}
	}
}

func TestTrustedChildPathIsOneDirectory(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/opt/bin", "/opt/one:/opt/two")
	tr.Link("/opt/alias", "/opt/one:/opt/two", 0, 0)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dirs, host := filterTrustedDirs(r, trust.Root(), []string{"/opt/alias", "/opt/bin"})
	if len(dirs) != 1 || dirs[0] != "/opt/bin" || len(host) != 1 || host[0] != tr.Path("/opt/bin") {
		t.Errorf("one directory could become multiple PATH entries: %v, %v", dirs, host)
	}
}

func TestProbeHelperTrustAfterProjectExclusion(t *testing.T) {
	const uid, gid = testfs.UID, testfs.UserGID
	tr := testfs.New(t)
	tr.Dirs("/home", "/usr/bin")
	for _, dir := range []string{"/home/u", "/home/u/first", "/home/u/second", "/home/u/work", "/home/u/last"} {
		tr.Dir(dir, uid, gid, 0o755)
	}
	tr.Dir("/home/other", testfs.Nobody, testfs.OtherGID, 0o755)
	marker := filepath.Join(t.TempDir(), "ran")
	tr.File("/home/other/ruby", "#!/bin/sh\necho asked > "+marker+"\n", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.Link("/home/u/second/ruby", "../../other/ruby", uid, gid)
	tr.File("/usr/bin/bundle", "#!/usr/bin/env ruby\n", 0, 0, 0o755)
	for _, dir := range []string{"first", "last"} {
		version := "2.10.3"
		if dir == "last" {
			version = "2.11.3"
		}
		tr.File("/home/u/"+dir+"/ruby", "#!/bin/sh\necho 'Bundler version "+version+"'\n", uid, gid, 0o755)
	}
	tr.File("/home/u/work/git", "#!/bin/sh\n", uid, gid, 0o755)
	tr.Link("/home/u/first/git", "../work/git", uid, gid)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	env := map[string]string{"PATH": "/home/u/first:/home/u/second:/home/u/last"}
	got := runWith(r, trust.User(uid), "/home/u", "/home/u/work", uid, env, &sysDirs{binDirs: []string{"/usr/bin"}})
	if _, err := os.Stat(marker); !os.IsNotExist(err) || got.BundlerVersion == nil || got.BundlerVersion.String() != "2.11.3" {
		t.Errorf("expected a trusted interpreter, marker error %v", err)
	}
}

func TestProbeInterpreterBehindHelper(t *testing.T) {
	const uid, gid = testfs.UID, testfs.UserGID
	for _, project := range []bool{false, true} {
		tr := testfs.New(t)
		tr.Dirs("/home", "/usr/bin")
		for _, dir := range []string{"/home/u", "/home/u/bin", "/home/u/work"} {
			tr.Dir(dir, uid, gid, 0o755)
		}
		marker := filepath.Join(t.TempDir(), "ran")
		tr.File("/usr/bin/bundle", "#!/bin/sh\npython --version\n", 0, 0, 0o755)
		tr.File("/home/u/bin/python", "#!/usr/bin/env python3.12\n", uid, gid, 0o755)
		tr.File("/home/u/work/python3.12", "#!/bin/sh\necho asked > "+marker+"\necho 2.5.3\n", uid, gid, 0o755)
		tr.Link("/home/u/bin/python3.12", "../work/python3.12", uid, gid)
		if project {
			tr.File("/home/u/work/.git", "fixture", uid, gid, 0o600)
		}
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		env := map[string]string{"PATH": "/home/u/bin"}
		runWith(r, trust.User(uid), "/home/u", "/home/u", uid, env, &sysDirs{binDirs: []string{"/usr/bin"}})
		r.Close()
		if _, err := os.Stat(marker); (project && !os.IsNotExist(err)) || (!project && err != nil) {
			t.Errorf("project=%t unexpected helper status: %v", project, err)
		}
	}
}

func TestProbeUnrelatedLinkKeepsInstalledNode(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/local/bin", "/home/u")
	tr.Dir("/opt", 0, 0, 0o755)
	tr.Dir("/opt/yarn", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.File("/opt/yarn/yarn", "#!/bin/sh\nexit 72\n", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.Link("/usr/local/bin/yarn", "/opt/yarn/yarn", 0, 0)
	tr.File("/usr/local/bin/node", "#!/bin/sh\necho 11.21.3\n", 0, 0, 0o755)
	tr.File("/usr/local/bin/npm", "#!/usr/bin/env node\n", 0, 0, 0o755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got := runWith(r, trust.User(testfs.UID), "/home/u", "/", testfs.UID, nil, &sysDirs{binDirs: []string{"/usr/local/bin"}})
	if got.YarnVersion != nil || got.NpmVersion == nil || got.NpmVersion.String() != "11.21.3" {
		t.Errorf("expected installed npm alone, got npm=%v yarn=%v", got.NpmVersion, got.YarnVersion)
	}
}

func TestEnvInterpreterAmbiguous(t *testing.T) {
	for _, line := range []string{"#!/usr/bin/env -Spython3", "#!/usr/bin/env -S 'python3'", "#!/usr/bin/env -S PATH=/other python3"} {
		if _, ok := EnvInterpreter(line); ok {
			t.Error("ambiguous selection treated as safe")
		}
	}
}

func TestProbeSameNameLaterLink(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home/u/.local/bin", "/usr/bin")
	tr.Dir("/home/other", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.File("/home/other/bundle", "#!/bin/sh\nexit 72\n", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.Link("/home/u/.local/bin/bundle", "/home/other/bundle", testfs.UID, testfs.UserGID)
	tr.File("/usr/bin/bundle", "#!/bin/sh\ncase \"$PATH\" in *'.local/bin'*) exit 70;; esac\necho 'Bundler version 2.11.3'\n", 0, 0, 0o755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got := runWith(r, trust.User(testfs.UID), "/home/u", "/", testfs.UID, nil, &sysDirs{binDirs: []string{"/usr/bin"}})
	if got.BundlerVersion == nil || got.BundlerVersion.String() != "2.11.3" {
		t.Error("expected system Bundler with the untrusted handoff removed")
	}
}

func TestProbeInterpreterOnFilteredPath(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home/u/.local/bin", "/usr/bin", "/opt/bin")
	tr.Dir("/home/other", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.File("/home/other/bundle", "#!/bin/sh\nexit 72\n", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.Link("/home/u/.local/bin/bundle", "/home/other/bundle", testfs.UID, testfs.UserGID)
	tr.File("/home/u/.local/bin/ruby", "#!/bin/sh\necho 'Bundler version 2.10.0'\n", 0, 0, 0o755)
	tr.File("/usr/bin/bundle", "#!/usr/bin/env ruby\n", 0, 0, 0o755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	run := func() Result {
		env := map[string]string{"PATH": "/opt/bin"}
		return runWith(r, trust.User(testfs.UID), "/home/u", "/", testfs.UID, env, &sysDirs{binDirs: []string{"/usr/bin"}})
	}
	if got := run(); got.BundlerVersion != nil || !got.DiscoveryWithheld {
		t.Error("expected a notice when only the omitted directory has Ruby")
	}
	tr.File("/opt/bin/ruby", "#!/bin/sh\necho 'Bundler version 2.11.3'\n", 0, 0, 0o755)
	if got := run(); got.BundlerVersion == nil || got.BundlerVersion.String() != "2.11.3" || got.DiscoveryWithheld {
		t.Error("expected the trusted Ruby remaining on child PATH")
	}
}

func TestDirectInterpreterProject(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/bin", "/opt/bin", "/work/checkout/bin", "/work/checkout/.git")
	tr.File("/work/checkout/bin/python", "fixture", 0, 0, 0755)
	tr.File("/opt/bin/python", "fixture", 0, 0, 0755)
	tr.Link("/opt/bin/alias", "/work/checkout/bin/python", 0, 0)
	tr.File("/opt/bin/launcher", "#!/opt/bin/alias\n", 0, 0, 0755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, tc := range []struct {
		path  string
		allow bool
	}{
		{"/opt/bin/python", true},
		{"/work/checkout/bin/python", false},
		{"/opt/bin/alias", false},
		{"/opt/bin/launcher", false},
		{"./python", false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			tr.File("/usr/bin/poetry", "#!"+tc.path+" -I\n", 0, 0, 0755)
			search := toolSearch{r: r, pol: trust.User(testfs.UID), rootHost: tr.Root,
				projects: NewProjectPaths(r, "/home/u", "/"), untrusted: map[string]map[string]bool{}}
			// Resolve only. No synthetic interpreter is executed.
			if ok := search.resolveUserExec("/usr/bin/poetry") != ""; ok != tc.allow {
				t.Errorf("discovery accepted = %t", ok)
			}
			bad := search.projects.UnsafeChildDirs([]string{"/usr/bin"}, search.trustedHead)
			if bad["/usr/bin"] == tc.allow {
				t.Errorf("child directory excluded = %t", bad["/usr/bin"])
			}
		})
	}
}
