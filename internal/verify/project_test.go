//go:build linux || darwin

package verify

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/render"
)

func TestProjectLimits(t *testing.T) {
	for _, tc := range []struct{ file, data, gate, grade string }{
		{"package.json", `{"scripts":{"postinstall":"TestMarker928"}}`, "yarn lifecycle scripts blocked", StatusGAP},
		{"package.json", `{"dependenciesMeta":{"TestMarker928":{"built":true}}}`, "yarn lifecycle scripts blocked", StatusGAP},
		{"package.json", `{"dependenciesMeta":{"TestMarker928":{"built":false}},"scripts":{"test":"TestMarker928"}}`, "yarn lifecycle scripts blocked", StatusOK},
		{"package.json", `{"packageManager":"yarn@4.9.4"}`, "yarn age gate", StatusWEAK},
		{"package.json", `{"packageManager":"yarn@4.19.0+sha512.TestMarker928"}`, "yarn age gate", StatusOK},
		{"package.json", `{TestMarker928`, "yarn age gate", StatusWEAK},
		{".npmrc", "@TestMarker928:registry=https://TestMarker928/", "npm age gate", StatusWEAK},
		{".npmrc", "registry=https://TestMarker928/", "npm age gate", StatusWEAK},
		{".npmrc", "color=true", "npm age gate", StatusOK},
		{"pnpm-workspace.yaml", "registry: https://TestMarker928/", "pnpm age gate", StatusWEAK},
		{"pnpm-workspace.yaml", "registries:\n  default: https://TestMarker928/", "pnpm age gate", StatusWEAK},
	} {
		t.Run(tc.gate+" "+tc.grade, func(t *testing.T) {
			s := projectSession(t)
			s.files["/work/ws/"+tc.file] = tc.data
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			if row := findRow(t, r, tc.gate); row.Status != tc.grade {
				t.Errorf("%+v", row)
			}
			for _, row := range r.Rows {
				if strings.Contains(row.Detail, "TestMarker928") {
					t.Errorf("exposed project data in %s", row.Protection)
				}
			}
		})
	}
}

func TestComposerOperationsEvent(t *testing.T) {
	for _, tc := range []struct{ events, want string }{
		{render.ComposerSkipScripts, StatusOK},
		{strings.ReplaceAll(render.ComposerSkipScripts, ",pre-operations-exec", ""), StatusGAP},
	} {
		r, _ := d631Run(t, d631With(d631All(t), map[string]string{"COMPOSER_SKIP_SCRIPTS": tc.events}))
		if row := findRow(t, r, "composer lifecycle scripts blocked"); row.Status != tc.want {
			t.Errorf("%+v", row)
		}
	}
}

func TestPipShellMismatch(t *testing.T) {
	s := projectSession(t)
	s.files["/opt/python/bin/pip"] = "#!/bin/sh\n"
	r, ran := d631Run(t, d631With(s, map[string]string{"PATH": "/opt/python/bin:/usr/bin"}))
	if row := findRow(t, r, "pip native age gate"); row.Status != StatusWEAK || !strings.Contains(row.Detail, "python3 -m pip") {
		t.Errorf("%+v", row)
	}
	if _, ok := ran["pip"]; ok {
		t.Fatal("launched a second pip")
	}
}

func TestSeparatePipWithoutModule(t *testing.T) {
	s := projectSession(t)
	s.tools["python3"] = map[string]string{}
	s.files["/usr/bin/pip3"] = "#!/bin/sh\n"
	r, ran := d631Run(t, s)
	for _, name := range []string{"pip native age gate", "pip source-build blocking"} {
		if row := findRow(t, r, name); row.Status != StatusWEAK || !strings.Contains(row.Detail, "pip3") {
			t.Errorf("%+v", row)
		}
	}
	if _, ok := ran["pip3"]; ok {
		t.Fatal("launched another pip")
	}
}

func TestProjectPythonTakesPrecedenceOverSeparatePip(t *testing.T) {
	s := projectSession(t)
	s.files["/work/ws/node_modules/.bin/python3"] = "#!/bin/sh\n"
	s.files["/usr/bin/pip3"] = "#!/bin/sh\n"
	r, ran := d631Run(t, d631With(s, map[string]string{"PATH": "/work/ws/node_modules/.bin:/usr/bin"}))
	for _, name := range []string{"pip native age gate", "pip source-build blocking"} {
		if row := findRow(t, r, name); row.Status != StatusGAP || !strings.Contains(row.Detail, "project directory") {
			t.Errorf("%+v", row)
		}
	}
	for _, tool := range []string{"python3", "pip3"} {
		if _, ok := ran[tool]; ok {
			t.Errorf("launched %s", tool)
		}
	}
}

func TestYarnProjectBoundary(t *testing.T) {
	const script = `{"scripts":{"postinstall":"TestMarker928"}}`
	const approval = `{"dependenciesMeta":{"sample":{"built":true}}}`
	const workspace = `{"workspaces":["ws"],"scripts":{"install":"TestMarker928"}}`
	for _, tc := range []struct {
		name, parent, child, lock, grade string
	}{
		{"clean", "{}", "{}", "/work/ws", StatusOK},
		{"outer script", script, "{}", "/work/ws", StatusOK},
		{"outer approval", approval, "{}", "/work/ws", StatusOK},
		{"outer workspaces", workspace, "{}", "/work/ws", StatusOK},
		{"outer invalid", "{", "{}", "/work/ws", StatusOK},
		{"active script", "{}", script, "/work/ws", StatusGAP},
		{"active approval", "{}", approval, "/work/ws", StatusGAP},
		{"workspace root", workspace, "{}", "/work", StatusGAP},
		{"workspace child", `{"workspaces":["ws"]}`, script, "/work", StatusGAP},
		{"uninspected workspaces", `{"workspaces":["ws"]}`, "{}", "/work", StatusWEAK},
		{"before first install", "{}", script, "", StatusGAP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			for k := range s.tools {
				if k != "yarn" && k != "node" {
					delete(s.tools, k)
				}
			}
			s.files["/work/package.json"] = tc.parent
			s.files["/work/ws/package.json"] = tc.child
			if tc.lock != "" {
				s.files[tc.lock+"/yarn.lock"] = ""
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			want := 0
			if tc.grade == StatusGAP {
				want = 1
			}
			cfg, _ := r.GapCounts()
			row := findRow(t, r, "yarn lifecycle scripts blocked")
			if row.Status != tc.grade || cfg != want || r.ExitCode(false, "config") != want || r.ExitCode(false, "any") != want {
				t.Errorf("want %s and %d configuration gaps, got %d and %+v", tc.grade, want, cfg, row)
			}
		})
	}
}

func TestYarnVersionSelection(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		shim, disabled, outer bool
		want                  string
	}{
		{"standalone", false, false, false, StatusWEAK},
		{"enabled", true, false, false, StatusGAP},
		{"disabled", true, true, false, StatusOK},
		{"standalone nested", false, false, true, StatusOK},
		{"corepack ancestor", true, false, true, StatusGAP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			s.files["/work/ws/yarn.lock"] = ""
			d := "/work/ws"
			if tc.outer {
				s.files["/work/ws/package.json"] = "{}"
				d = "/work"
			}
			s.files[d+"/package.json"] = `{"packageManager":"yarn@4.9.4"}`
			if tc.shim {
				s.links = map[string]string{"/usr/bin/yarn": "/opt/corepack/shims/yarn"}
				s.files["/opt/corepack/shims/yarn"] = "#!/usr/bin/env node\n"
			}
			if tc.disabled {
				s.env = map[string]string{"COREPACK_ENABLE_PROJECT_SPEC": "0"}
			}
			r, _ := d631Run(t, s)
			row := findRow(t, r, "yarn age gate")
			if tc.disabled {
				// The independent session warning stays in effect.
				if row.Status != StatusWEAK || !strings.Contains(row.Detail, "COREPACK_ENABLE_PROJECT_SPEC") {
					t.Errorf("missing session warning: %+v", row)
				}
				row = pre631(row)
			}
			if row.Status != tc.want || !strings.Contains(row.Detail, "4.19.0") {
				t.Errorf("want %s, got %+v", tc.want, row)
			}
		})
	}
}

func TestCorepackYarnManifestPriority(t *testing.T) {
	const devOld = `{"devEngines":{"packageManager":{"name":"yarn","version":"4.9.4"}}}`
	const modern = `{"packageManager":"yarn@4.19.0"}`
	const old = `{"packageManager":"yarn@4.9.4"}`
	large := strings.Repeat(" ", maxConfigBytes) + "{}"
	for _, tc := range []struct{ name, child, outer, want string }{
		{"closest", old, large, StatusGAP},
		{"modern", modern, large, StatusOK},
		{"closer unknown", large, old, StatusWEAK},
		{"fallback", devOld, "", StatusGAP},
		{"outer fallback", "{}", devOld, StatusGAP},
		{"explicit wins", modern, devOld, StatusOK},
		{"ancestor explicit wins", devOld, modern, StatusOK},
		{"unknown range", `{"devEngines":{"packageManager":{"name":"yarn","version":"*"}}}`, "", StatusWEAK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			s.links = map[string]string{"/usr/bin/yarn": "/opt/corepack/shims/yarn"}
			s.files["/opt/corepack/shims/yarn"] = "#!/usr/bin/env node\n"
			s.files["/work/ws/yarn.lock"] = ""
			s.files["/work/ws/package.json"] = tc.child
			if tc.outer != "" {
				s.files["/work/package.json"] = tc.outer
			}
			r, _ := d631Run(t, s)
			row := findRow(t, r, "yarn age gate")
			if row.Status != tc.want || !strings.Contains(row.Detail, "4.19.0") {
				t.Errorf("want %s, got %+v", tc.want, row)
			}
		})
	}
}

func TestYarnWorkspaceMembership(t *testing.T) {
	for _, tc := range []struct{ name, workspaces, want string }{
		{"unrelated", `["packages/app"]`, StatusWEAK},
		{"declared", `["packages", "packages/app"]`, StatusGAP},
		{"pattern", `["packages/*"]`, StatusWEAK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			s.workDir = "/work/packages/app"
			s.files["/work/yarn.lock"] = ""
			s.files["/work/package.json"] = `{"workspaces":` + tc.workspaces + `}`
			s.files["/work/packages/package.json"] = `{"scripts":{"install":"TestMarker928"}}`
			s.files["/work/packages/app/package.json"] = "{}"
			r, _ := d631Run(t, s)
			if row := findRow(t, r, "yarn age gate"); row.Status != StatusOK {
				t.Errorf("workspace membership changed age grade: %+v", row)
			}
			if row := findRow(t, r, "yarn lifecycle scripts blocked"); row.Status != tc.want {
				t.Errorf("want %s, got %+v", tc.want, row)
			}
		})
	}
}

func TestYarnHomeProject(t *testing.T) {
	for _, own := range []bool{false, true} {
		s := projectSession(t)
		s.workDir = "/home/u/app"
		s.files["/home/u/yarn.lock"] = ""
		s.files["/home/u/package.json"] = `{"scripts":{"install":"TestMarker928"},"packageManager":"yarn@4.9.4"}`
		s.files["/home/u/app/package.json"] = "{}"
		s.links = map[string]string{"/usr/bin/yarn": "/opt/corepack/shims/yarn"}
		s.files["/opt/corepack/shims/yarn"] = "#!/usr/bin/env node\n"
		want := StatusGAP
		if own {
			s.files["/home/u/app/yarn.lock"] = ""
			s.files["/home/u/app/package.json"] = `{"packageManager":"yarn@4.19.0"}`
			want = StatusOK
		}
		r, _ := d631Run(t, s)
		for _, key := range []string{"yarn lifecycle scripts blocked", "yarn age gate"} {
			if row := findRow(t, r, key); row.Status != want {
				t.Errorf("want %s, got %+v", want, row)
			}
		}
	}
}

func TestYarnIndependentManifestFields(t *testing.T) {
	for _, tc := range []struct{ name, outer, middle, child, want string }{
		{"array selector", "{}", "{}", `{"devEngines":{"packageManager":[{"name":"npm"}]},"scripts":{"install":"sample"}}`, StatusGAP},
		{"unreadable root", strings.Repeat(" ", maxConfigBytes) + "{}", `{"scripts":{"install":"sample"}}`, "{}", StatusWEAK},
		{"invalid root", "{", `{"scripts":{"install":"sample"}}`, "{}", StatusWEAK},
		{"known script", "{}", "{}", `{"scripts":{"install":"sample"}}`, StatusGAP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			s.workDir = "/work/ws/child"
			s.files["/work/yarn.lock"] = ""
			s.files["/work/package.json"] = tc.outer
			s.files["/work/ws/package.json"] = tc.middle
			s.files["/work/ws/child/package.json"] = tc.child
			r, _ := d631Run(t, s)
			if row := findRow(t, r, "yarn lifecycle scripts blocked"); row.Status != tc.want {
				t.Errorf("want %s, got %+v", tc.want, row)
			}
		})
	}
}

func TestYarnCorepackAfterSystemHandoff(t *testing.T) {
	const shims = "/home/u/.nodenv/shims"
	for _, tc := range []struct{ name, version, dir, want string }{
		{"system", "system", "/work/ws", StatusGAP},
		{"system ancestor", "system", "/work", StatusGAP},
		{"installed", "11.9.0", "/work", StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			s.env = map[string]string{"NODENV_VERSION": tc.version, "PATH": shims + ":/usr/bin"}
			s.files[shims+"/yarn"] = d631Shim("nodenv", "/home/u/.nodenv")
			s.files["/home/u/.nodenv/versions/11.9.0/bin/yarn"] = "#!/bin/sh\n"
			s.links = map[string]string{"/usr/bin/yarn": "/opt/corepack/dist/yarn.js"}
			s.files["/opt/corepack/dist/yarn.js"] = "#!/usr/bin/env node\n"
			s.files["/work/ws/yarn.lock"] = ""
			s.files["/work/ws/package.json"] = "{}"
			s.files[tc.dir+"/package.json"] = `{"packageManager":"yarn@4.9.4"}`
			r, _ := d631Run(t, s)
			row := findRow(t, r, "yarn age gate")
			if row.Status != tc.want || !strings.Contains(row.Detail, "4.19.0") {
				t.Errorf("want %s, got %+v", tc.want, row)
			}
		})
	}
}

func TestYarnPossibleHandoffDoesNotProvePin(t *testing.T) {
	const mise = "/home/u/.local/share/mise/shims"
	s := projectSession(t)
	s.env = map[string]string{"PATH": mise + ":/usr/bin"}
	s.files[mise+"/yarn"] = "#!/bin/sh\n"
	s.files["/home/u/.config/mise/config.toml"] = "[tools]\nyarn = \"4.19.0\"\npython = \"system\"\n"
	s.links = map[string]string{"/usr/bin/yarn": "/opt/corepack/dist/yarn.js"}
	s.files["/opt/corepack/dist/yarn.js"] = "#!/usr/bin/env node\n"
	s.files["/work/ws/yarn.lock"] = ""
	s.files["/work/ws/package.json"] = "{}"
	s.files["/work/package.json"] = `{"packageManager":"yarn@4.9.4"}`
	r, _ := d631Run(t, s)
	row := findRow(t, r, "yarn age gate")
	if row.Status != StatusWEAK || !strings.Contains(row.Detail, "4.19.0") {
		t.Errorf("possible handoff should leave version unconfirmed, got %+v", row)
	}
}

func TestYarnCorepackSelectionEvidence(t *testing.T) {
	const nodenv = "/home/u/.nodenv/shims"
	const volta = "/home/u/.volta/bin"
	const mise = "/home/u/.local/share/mise/shims"
	for _, tc := range []struct{ name, dir, selector, version, want string }{
		{"Volta flag by presence", volta, "VOLTA_BYPASS", "", StatusGAP},
		{"Volta flag", volta, "VOLTA_BYPASS", "1", StatusGAP},
		{"Volta fallback", volta, "", "", StatusWEAK},
		{"global system selection", nodenv, "version", "system\n", StatusGAP},
		{"mixed global", nodenv, "version", "11.9.0:system", StatusWEAK},
		{"direct then possible", mise, "direct", "", StatusGAP},
		{"tool-specific selection", mise, ".tool-versions", "yarn system\n", StatusGAP},
		{"unconfirmed override", mise, "MISE_YARN_VERSION", "unknown", StatusWEAK},
		{"unrelated selection", mise, ".tool-versions", "python system\n", StatusWEAK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			s.env = map[string]string{"PATH": tc.dir + ":/usr/bin"}
			s.files[tc.dir+"/yarn"] = "#!/bin/sh\n"
			s.links = map[string]string{"/usr/bin/yarn": "/opt/corepack/shims/yarn"}
			s.files["/opt/corepack/shims/yarn"] = "#!/usr/bin/env node\n"
			switch tc.selector {
			case "version":
				s.files["/home/u/.nodenv/version"] = tc.version
			case "MISE_YARN_VERSION":
				s.files["/home/u/.tool-versions"] = "yarn system\n"
				s.env[tc.selector] = tc.version
			case "VOLTA_BYPASS":
				s.env[tc.selector] = tc.version
			case ".tool-versions":
				s.files["/home/u/.tool-versions"] = tc.version
			case "direct":
				delete(s.files, tc.dir+"/yarn")
				s.links[tc.dir+"/yarn"] = "/opt/corepack/shims/yarn"
				s.files["/home/u/.tool-versions"] = "python system\n"
			}
			s.files["/work/ws/package.json"] = `{"packageManager":"yarn@4.9.4"}`
			r, _ := d631Run(t, s)
			row := findRow(t, r, "yarn age gate")
			if row.Status != tc.want || !strings.Contains(row.Detail, "4.19.0") {
				t.Errorf("want %s, got %+v", tc.want, row)
			}
		})
	}
}

func TestPipPathKeepsReasons(t *testing.T) {
	const fixed = "global.uploaded-prior-to='2026-12-06T00:00:00Z'\ninstall.only-binary=':all:'\n"
	for _, tc := range []struct {
		name, config, installed, mismatch string
	}{
		{"same directory", fixed, "pip pip3", ""},
		{"pip elsewhere", fixed, "pip3", "pip"},
		{"pip3 elsewhere", fixed, "pip", "pip3"},
		{"both elsewhere", fixed, "", "pip pip3"},
		{"short wait", "global.uploaded-prior-to='P1D'\n", "", "pip"},
		{"disabled wait", "global.uploaded-prior-to='P0D'\n", "", "pip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{
				tools: map[string]map[string]string{"python3": {
					"-m pip --version":                   "pip 26.3.1 from /usr/lib/python3/dist-packages/pip (python 3.12)\n",
					"-m pip config list --log /dev/null": tc.config,
				}},
				env:   map[string]string{"PATH": "/opt/PrivateSentinel/bin:/usr/bin"},
				files: map[string]string{},
			}
			for _, cmd := range strings.Fields(tc.installed) {
				s.files["/usr/bin/"+cmd] = "#!/bin/sh\n"
			}
			control, _ := d631Run(t, s)
			if tc.name == "disabled wait" {
				for _, gate := range pipRows {
					if gapClass(t, control, gate) != ClassConfig {
						t.Fatalf("expected configuration gap for %s", gate)
					}
				}
			}
			for _, cmd := range strings.Fields(tc.mismatch) {
				s.files["/opt/PrivateSentinel/bin/"+cmd] = "#!/bin/sh\n"
			}
			r, ran := d631Run(t, s)
			assertCountInvariant(t, r)
			for _, cmd := range []string{"pip", "pip3"} {
				if _, ok := ran[cmd]; ok {
					t.Fatal("ran " + cmd)
				}
			}
			for _, gate := range pipRows {
				before, after := findRow(t, control, gate), findRow(t, r, gate)
				if after.Status != before.Status || after.Evidence != before.Evidence || !strings.Contains(after.Detail, before.Detail) || strings.Contains(after.Detail, "PrivateSentinel") {
					t.Errorf("original %+v, new %+v", before, after)
				}
				if tc.mismatch == "" {
					if strings.Contains(after.Detail, "on PATH") {
						t.Errorf("unexpected warning: %+v", after)
					}
				} else if !strings.Contains(after.Detail, strings.ReplaceAll(tc.mismatch, " ", " and ")+" on PATH") || strings.Count(after.Detail, "python3 -m pip") != 1 {
					t.Errorf("missing or duplicate interpreter warning: %+v", after)
				}
			}
		})
	}
}
