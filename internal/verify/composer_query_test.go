//go:build linux || darwin || windows

package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// Unit-test executables only. The offline integration suite uses the
// exact release hashes embedded in the production binary.
func composerFixture(version string) string {
	return "#!/usr/bin/env php\n# Composer fixture " + version + "\nexit 90\n"
}

func init() {
	for _, v := range probe.ComposerBuilds() {
		sum := sha256.Sum256([]byte(composerFixture(v)))
		composerBuilds[hex.EncodeToString(sum[:])] = v
	}
}

func testProgram(name string, fixture map[string]string) string {
	if name == "composer" {
		version := fixture["fixture"]
		if version == "" {
			version = "2.11.4"
		}
		return composerFixture(version)
	}
	return "#!/bin/sh\n"
}

func TestComposerFileSelection(t *testing.T) {
	testfs.NotOnWindows(t, "Composer reads no XDG variable there")
	testfs.RequireRoot(t)
	const legacy = "/home/u/.composer/config.json"
	const xdg = "/home/u/.config/composer/config.json"
	const custom = "/home/u/other settings/composer/config.json"
	for _, tc := range []struct {
		name string
		env  map[string]string
		path string
	}{
		{"legacy", nil, legacy},
		{"XDG with legacy fallback", map[string]string{"XDG_CONFIG_HOME": "/home/u/other settings"}, legacy},
		{"session XDG", map[string]string{"XDG_CACHE_HOME": ""}, xdg},
		{"custom XDG", map[string]string{"XDG_CONFIG_HOME": "/home/u/other settings"}, custom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{legacy: `{"config":{"allow-plugins":true}}`, tc.path: `{"config":{"allow-plugins":false}}`}
			rep := d58RunWith(t, map[string]map[string]string{"composer": nil}, tc.env, files, nil, func(o *Options) {
				o.RunToolFn = func(string, []string, ...string) (string, bool) { t.Fatal("unexpected subprocess"); return "", false }
			})
			row := findRow(t, rep, "composer plugin execution blocked")
			if cfg := findRow(t, rep, "composer config in effect"); cfg.Status == StatusGAP || cfg.Status == StatusNA || row.Status == StatusGAP || row.Status == StatusNA {
				t.Errorf("wrong file selected: %+v, %+v", cfg, row)
			}
			files[tc.path] = `{"config":{"allow-plugins":true}}`
			bad := d58Run(t, map[string]map[string]string{"composer": nil}, tc.env, files, nil)
			if r := findRow(t, bad, "composer plugin execution blocked"); r.Status != StatusGAP {
				t.Errorf("missed explicit permission in selected file: %+v", r)
			}
		})
	}
}

func TestComposerIncompleteFile(t *testing.T) {
	testfs.RequireRoot(t)
	for _, data := range []string{"", "null", "{", "{}{}", "{\"config\":false}", strings.Repeat(" ", maxConfigBytes) + "{}"} {
		rep := d55Run(t, map[string]map[string]string{"composer": nil}, nil, map[string]string{"/home/u/.composer/config.json": data})
		if r := findRow(t, rep, "composer config in effect"); r.Status != StatusGAP {
			t.Errorf("invalid file: %+v", r)
		}
	}
}

func TestComposerAdjacentConfig(t *testing.T) {
	testfs.NotOnWindows(t, "Composer has one folder there, and it is not .composer")
	testfs.RequireRoot(t)
	const auth = "/home/u/.composer/auth.json"
	const cfg = "/home/u/.composer/config.json"
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"missing", "", true},
		{"normal", "{\"http-basic\":{\"private.invalid\":{\"username\":\"HiddenMarker\",\"password\":\"HiddenMarker\"}}}", true},
		{"empty group", "{\"policy\":{\"abandoned\":{}}}", false},
		{"exemption", "{\"audit\":{\"ignore-abandoned\":[\"*\"]}}", false},
		{"literal policy key", `{"policy.cooldown.period":172800}`, false},
		{"literal audit key", `{"audit.block-insecure":true}`, false},
		{"literal plugin key", `{"allow-plugins.HiddenMarker":true}`, false},
		{"plugin rule", "{\"allow-plugins\":true}", false},
		{"malformed", "HiddenMarker", false},
		{"large", strings.Repeat(" ", maxConfigBytes) + "{}", false},
		{"directory", "", false},
		{"link loop", "", false},
		{"empty list", "[]", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{cfg: "{\"config\":{\"audit\":{\"block-insecure\":true}}}"}
			links := map[string]string{}
			if tc.name == "link loop" {
				links[auth] = "auth.json"
			} else if tc.body != "" {
				files[auth] = tc.body
			} else if tc.name == "directory" {
				files[auth+"/file"] = "HiddenMarker"
			}
			rep := d58Run(t, map[string]map[string]string{"composer": nil}, nil, files, links)
			row := findRow(t, rep, "composer config in effect")
			if strings.Contains(d54Text(t, rep), "HiddenMarker") {
				t.Error("private setting in output")
			}
			if tc.valid {
				if row.Status != StatusOK || findRow(t, rep, "composer audit blocking").Status != StatusOK {
					t.Error("ordinary authentication must preserve the settings check")
				}
			} else if row.Status != StatusGAP || !strings.Contains(row.Detail, "auth.json") {
				t.Errorf("unconfirmed settings got %+v", row)
			}
		})
	}
}

func TestQueryEnvironmentScope(t *testing.T) {
	testfs.RequireRoot(t)
	tools := map[string]map[string]string{"composer": nil, "go": nil, "bun": nil, "bundle": nil}
	seen := make(map[string]bool)
	files := map[string]string{"/home/u/.composer/config.json": "{}"}
	queries := 0
	d58RunWith(t, tools, nil, files, nil, func(o *Options) {
		o.RunToolFn = func(bin string, env []string, args ...string) (string, bool) {
			name := bin[strings.LastIndex(bin, "/")+1:]
			seen[name] = true
			for _, entry := range env {
				key, _, _ := strings.Cut(entry, "=")
				switch key {
				case "COMPOSER_ALLOW_SUPERUSER", "COMPOSER_HOME", "COMPOSER", "COLUMNS", "LINES", "TMPDIR":
					if name != "composer" {
						t.Errorf("%s received Composer setting %s", name, key)
					}
				case "TEST_TELEMETRY_DIR":
					if name != "go" {
						t.Errorf("%s received Go setting %s", name, key)
					}
				}
			}
			if name == "composer" {
				queries++
			}
			return "", false
		}
	})
	if queries != 0 {
		t.Errorf("got %d Composer calls, want none", queries)
	}
	for name := range tools {
		if name != "composer" && !seen[name] {
			t.Errorf("expected a query for %s", name)
		}
	}
}

func TestComposerPluginPermissions(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct {
		name, settings, want string
	}{
		{"all denied", `{"allow-plugins":false}`, StatusOK},
		{"empty map", `{"allow-plugins":{}}`, StatusOK},
		{"denied map", `{"allow-plugins":{"vendor/example":false}}`, StatusOK},
		{"second line", `{"allow-plugins":true,"config":{"allow-plugins":false}}`, StatusGAP},
		{"missing permission", `{"allow-plugins":{"HiddenMarker":true}}`, StatusGAP},
		{"misleading listing", `{"allow-plugins":true}`, StatusGAP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := testComposerSettings(t, "2.11.4", tc.settings, nil)
			if row := findRow(t, rep, "composer plugin execution blocked"); row.Status != tc.want || strings.Contains(d54Text(t, rep), "HiddenMarker") {
				t.Errorf("plugin status %s, want %s, or private data disclosed", row.Status, tc.want)
			}
		})
	}
}

func TestComposerUnknownBuild(t *testing.T) {
	testfs.RequireRoot(t)
	files := map[string]string{"/usr/bin/composer": "#!/bin/sh\necho 'Composer version 2.11.4'\n", "/home/u/.composer/config.json": `{"config":{"allow-plugins":false,"audit":{"block-insecure":true},"policy":{"cooldown":{"period":172800}}}}`}
	calls := 0
	rep := d58RunWith(t, nil, nil, files, nil, func(o *Options) {
		o.RunToolFn = func(string, []string, ...string) (string, bool) { calls++; return "Composer version 2.11.4", true }
	})
	if calls != 0 {
		t.Errorf("started %d processes for Composer", calls)
	}
	if row := findRow(t, rep, "composer lifecycle scripts blocked"); row.Status != StatusGAP {
		t.Errorf("inactive session protection: %+v", row)
	}
	if age := findRow(t, rep, "composer publish-age gate"); age.Status != StatusWEAK ||
		!strings.Contains(age.Detail, "policy.cooldown.period=172800s") || !strings.Contains(condenseDetail(age.Detail), "enforcement unconfirmed") {
		t.Errorf("lost the checked setting or its limitation: %+v", age)
	}
	for _, name := range composerRows {
		if r := findRow(t, rep, name); r.Status == StatusOK || r.Status == StatusNA {
			t.Errorf("unknown Composer: %+v", r)
		}
	}
}

func TestComposerMissingInterpreter(t *testing.T) {
	testfs.RequireRoot(t)
	rep := d58Run(t, nil, nil, map[string]string{"/usr/bin/composer": composerFixture("2.11.4"), "/home/u/.composer/config.json": `{"config":{"allow-plugins":false,"audit":{"block-insecure":true},"policy":{"cooldown":{"period":172800}}}}`}, nil)
	if row := findRow(t, rep, "composer config in effect"); row.Status != StatusGAP || !strings.Contains(row.Detail, "PHP") || !strings.Contains(row.Detail, "2.11.4") {
		t.Errorf("missing PHP: %+v", row)
	}
	for i, row := range rep.Rows {
		if row.Protection != "composer config in effect" {
			continue
		}
		single := Report{Rows: []Row{row}, meta: []rowMeta{rep.meta[i]}}
		single.Result = ComputeResult(single.Rows, single.meta)
		if single.ExitCode(false, "any") != 1 || single.ExitCode(true, "any") != 1 || single.ExitCode(false, "config") != 0 {
			t.Errorf("missing interpreter must be a toolchain gap")
		}
	}
	for _, name := range composerRows {
		if findRow(t, rep, name).Status == StatusOK {
			t.Errorf("confirmed %s without PHP", name)
		}
	}
}

// A PHP interpreter outside the caller's search path is a missing
// prerequisite, even when sch finds Composer in a system directory.
func TestComposerInterpreterOutOfSession(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	testfs.RequireRoot(t)
	tools := map[string]map[string]string{"composer": nil}
	files := map[string]string{"/home/u/.composer/config.json": `{"config":{"allow-plugins":false}}`}
	for _, path := range []string{"/usr/bin", "/other"} {
		rep := d58Run(t, tools, map[string]string{"PATH": path}, files, nil)
		row := findRow(t, rep, "composer config in effect")
		if path == "/usr/bin" {
			if row.Status != StatusOK {
				t.Errorf("invalid control: %+v", row)
			}
		} else if row.Status != StatusGAP || !strings.Contains(row.Detail, "PHP") {
			t.Errorf("missing interpreter: %+v", row)
		}
	}
}

func TestComposerEvidence(t *testing.T) {
	testfs.RequireRoot(t)
	const good = `{"audit":{"block-insecure":true},"policy":{"cooldown":{"period":172800}}}`
	rep := testComposerSettings(t, "2.11.4", good, nil)
	for _, name := range composerRows {
		if row := findRow(t, rep, name); row.Evidence != "STATIC" {
			t.Errorf("%s: %s evidence without running the tool", name, row.Evidence)
		}
	}
	for _, body := range []string{"", "{", `{"config":null}`} {
		files := map[string]string{"/home/u/.composer/auth.json": `{"policy":false}`}
		if body != "" {
			files["/home/u/.composer/config.json"] = body
		}
		rep := d55Run(t, map[string]map[string]string{"composer": nil}, map[string]string{"COMPOSER_POLICY_COOLDOWN_PERIOD": "172800", "COMPOSER_POLICY_COOLDOWN_BLOCK": "1"}, files)
		if cfg := findRow(t, rep, "composer config in effect"); !strings.Contains(cfg.Detail, "2.11.4") || cfg.Status != StatusGAP {
			t.Errorf("missing version or grade: %+v", cfg)
		}
		for _, r := range rep.Rows {
			if r.Protection == "composer publish-age gate" && r.Status == StatusOK {
				t.Error("confirmed an age from session alone with unconfirmed global policy")
			}
		}
	}
}

func TestComposerUnknownConfigFailures(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct{ name, cooldown, events, age, scripts string }{
		{"incomplete", `{"period":604800}`, "pre-update-cmd", StatusWEAK, StatusGAP},
		{"disabled", `{"period":0}`, render.ComposerSkipScripts, StatusGAP, StatusWEAK},
		{"off", `{"period":604800,"block":false}`, render.ComposerSkipScripts, StatusGAP, StatusWEAK},
		{"absent", `{}`, render.ComposerSkipScripts, StatusGAP, StatusWEAK},
		{"malformed ignore", `{"period":604800,"ignore":false}`, render.ComposerSkipScripts, StatusGAP, StatusWEAK},
		{"negative and off", `{"period":-1,"block":false}`, render.ComposerSkipScripts, StatusGAP, StatusWEAK},
		{"negative and wildcard", `{"period":-1,"ignore":["*"]}`, render.ComposerSkipScripts, StatusGAP, StatusWEAK},
		{"complete", `{"period":604800}`, render.ComposerSkipScripts, StatusWEAK, StatusWEAK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"/usr/bin/composer": "#!/bin/sh\n", "/home/u/.composer/config.json": `{"config":{"policy":{"cooldown":` + tc.cooldown + `}}}`}
			rep := d58Run(t, nil, map[string]string{"COMPOSER_SKIP_SCRIPTS": tc.events}, files, nil)
			for name, want := range map[string]string{"composer publish-age gate": tc.age, "composer lifecycle scripts blocked": tc.scripts} {
				checkComposerUnknownGrade(t, rep, name, want)
			}
		})
	}
}

func TestComposerIndependentDiagnostics(t *testing.T) {
	testfs.RequireRoot(t)
	const cfg = "/home/u/.composer/config.json"
	for _, files := range []map[string]string{{}, {cfg: "{"}, {cfg: "{}", "/home/u/.composer/auth.json": `{"policy":false}`}} {
		files["/usr/bin/composer"] = composerFixture("2.11.4")
		files["/work/ws/composer.json"] = `{"config":{"allow-plugins":true}}`
		rep := d58Run(t, nil, nil, files, nil)
		if r := findRow(t, rep, "composer config in effect"); r.Status != StatusGAP || !strings.Contains(r.Detail, "PHP") {
			t.Errorf("missing PHP diagnosis: %+v", r)
		}
		for name, want := range map[string]string{"composer lifecycle scripts blocked": StatusGAP, "composer publish-age gate": StatusGAP} {
			if r := findRow(t, rep, name); r.Status != want {
				t.Errorf("want %s, got %+v", want, r)
			}
		}
	}
}

func TestComposerUnknownAudit(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct{ name, settings, want string }{
		{"base settings", `{"allow-plugins":{},"policy":{"cooldown":{"period":604800}}}`, StatusWEAK},
		{"malformed ignore", `{"audit":{"block-insecure":false},"policy":{"advisories":{"ignore":false},"cooldown":{"period":604800}}}`, StatusGAP},
		{"valid ignore", `{"audit":{"block-insecure":false},"policy":{"advisories":{"ignore":[]},"cooldown":{"period":604800}}}`, StatusWEAK},
		{"disabled", `{"audit":{"block-insecure":false},"policy":{"advisories":{"block":false}}}`, StatusGAP},
		{"enabled", `{"audit":{"block-insecure":true},"policy":{"advisories":{"block":true}}}`, StatusWEAK},
		{"legacy only", `{"audit":{"block-insecure":true},"policy":{"advisories":{"block":false}}}`, StatusWEAK},
		{"modern only", `{"audit":{"block-insecure":false},"policy":{"advisories":{"block":true}}}`, StatusWEAK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"/usr/bin/composer": "#!/bin/sh\n", "/home/u/.composer/config.json": `{"config":` + tc.settings + `}`}
			rep := d58Run(t, nil, nil, files, nil)
			checkComposerUnknownGrade(t, rep, "composer audit blocking", tc.want)
		})
	}
}

func checkComposerUnknownGrade(t *testing.T, rep Report, name, want string) {
	t.Helper()
	row := findRow(t, rep, name)
	if row.Status != want {
		t.Errorf("want %s, got %+v", want, row)
	}
	for i, r := range rep.Rows {
		if r.Protection != name {
			continue
		}
		single := Report{Rows: []Row{r}, meta: []rowMeta{rep.meta[i]}}
		single.Result = ComputeResult(single.Rows, single.meta)
		for _, mode := range []string{"any", "config"} {
			if (single.ExitCode(false, mode) == 1) != (want == StatusGAP) {
				t.Errorf("%s exit for %s", mode, name)
			}
		}
	}
}
