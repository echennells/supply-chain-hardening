//go:build linux || darwin || windows

package verify

import (
	"slices"
	"strings"
	"testing"
)

func TestSelectorSeparateRoots(t *testing.T) {
	s := d631Setup{
		tools: map[string]map[string]string{"npm": d59NpmPrefix["npm"], "yarn": zfu3Yarn["yarn"]},
		files: map[string]string{
			"/home/u/.nodenv/shims/npm":               "#!/bin/sh\n",
			"/home/u/.nodenv/versions/22.1.0/.keep":   "x",
			"/home/u/other/.nodenv/shims/yarn":        "#!/bin/sh\n",
			"/home/u/other/.nodenv/versions/20/.keep": "x",
		},
		env: map[string]string{"PATH": "/home/u/.nodenv/shims:/home/u/other/.nodenv/shims:/usr/bin"},
	}
	base := d631Base(t, s, "npm age gate", "yarn age gate")
	s.env["NODENV_VERSION"] = "22.1.0"
	rep, calls := d631Run(t, s)
	const kv = "NODENV_VERSION=22.1.0"
	if !slices.Contains(calls["npm"], kv) || slices.Contains(calls["yarn"], kv) {
		t.Fatal("selector did not match installed releases")
	}
	r := zfu3Row(rep, d64Selectors)
	if r.Status != StatusWEAK || !strings.Contains(r.Detail, "NODENV_VERSION (nodenv shim: yarn)") ||
		!strings.Contains(r.Detail, "verify followed NODENV_VERSION (nodenv shim: npm)") || strings.Contains(r.Detail, "22.1.0") {
		t.Errorf("wrong per-tool status: %+v", r)
	}
	if zfu3Row(rep, "npm age gate") != zfu3Row(base, "npm age gate") || zfu3Row(rep, "yarn age gate").Status != StatusWEAK {
		t.Errorf("wrong gate scope: npm %v, yarn %v", zfu3Row(rep, "npm age gate"), zfu3Row(rep, "yarn age gate"))
	}
}

func TestSelectorInterpreter(t *testing.T) {
	s := d631Setup{
		tools: map[string]map[string]string{"npm": d59NpmPrefix["npm"]},
		files: map[string]string{
			"/usr/bin/npm":                          "#!/usr/bin/env node\n",
			"/home/u/.nodenv/shims/node":            "#!/bin/sh\n",
			"/home/u/.nodenv/versions/22.1.0/.keep": "x",
		},
		env: map[string]string{"PATH": "/home/u/.nodenv/shims:/usr/bin"},
	}
	for _, version := range []string{"22.1.0", "20.0.0"} {
		s.env["NODENV_VERSION"] = version
		rep, calls := d631Run(t, s)
		r := zfu3Row(rep, d64Selectors)
		want := StatusWEAK
		if version == "22.1.0" {
			want = StatusOK
		}
		if slices.Contains(calls["npm"], "NODENV_VERSION="+version) != (want == StatusOK) || r.Status != want ||
			!invNames(r.Detail, "NODENV_VERSION") || zfu3Row(rep, "npm age gate").Status != want {
			t.Errorf("node selector %s: %+v, npm %+v", version, r, zfu3Row(rep, "npm age gate"))
		}
	}
}

func TestSelectorDefaultAsdfConfig(t *testing.T) {
	s := d631Setup{
		tools: map[string]map[string]string{"npm": d59NpmPrefix["npm"]},
		files: map[string]string{"/home/u/.asdf/shims/npm": "#!/bin/sh\n"},
		env:   map[string]string{"PATH": "/home/u/.asdf/shims:/usr/bin"},
	}
	base := d631Base(t, s, "npm age gate")
	s.env["ASDF_CONFIG_FILE"] = "/home/u/.asdfrc"
	rep, _ := d631Run(t, s)
	if zfu3Row(rep, "npm age gate") != zfu3Row(base, "npm age gate") || zfu3Row(rep, d64Selectors).Status != "" {
		t.Error("explicit default changed the grade")
	}
	s.env["ASDF_CONFIG_FILE"] += "/"
	rep, _ = d631Run(t, s)
	if zfu3Row(rep, "npm age gate").Status != StatusWEAK {
		t.Error("a trailing slash is not the file default")
	}
}

func TestSelectorHandOver(t *testing.T) {
	const version = "ASDF_GOLANG_VERSION=1.24.0"
	s := d631Setup{
		tools: map[string]map[string]string{"go": d631All(t).tools["go"]},
		files: map[string]string{
			"/home/u/.goenv/shims/go":                    "#!/bin/sh\n",
			"/home/u/.asdf/shims/go":                     "#!/bin/sh\n",
			"/home/u/.asdf/installs/golang/1.24.0/.keep": "x",
		},
		env: map[string]string{
			"PATH":          "/home/u/.goenv/shims:/home/u/.asdf/shims:/usr/bin",
			"GOENV_VERSION": "system", "ASDF_GOLANG_VERSION": "1.24.0",
		},
		answer: d631Picked("go", version, map[string]string{
			"env GOTOOLCHAIN": "local",
			d60GoEnvArgs:      strings.Replace(d60GoEnvOut, "sum.golang.org", "off", 1),
		}),
	}
	rep, calls := d631Run(t, s)
	if !slices.Contains(calls["go"], version) || !slices.Contains(calls["go"], "GOENV_VERSION=system") ||
		zfu3Row(rep, "go checksum verification").Status != StatusGAP {
		t.Errorf("wrong handover: %+v", zfu3Row(rep, "go checksum verification"))
	}
	r := zfu3Row(rep, d64Selectors)
	if r.Status != StatusOK || !invNames(r.Detail, "ASDF_GOLANG_VERSION") || !invNames(r.Detail, "GOENV_VERSION") {
		t.Errorf("selectors: %+v", r)
	}
	s.env["ASDF_GOLANG_VERSION"] = "1.22.0"
	rep, calls = d631Run(t, s)
	if zfu3Row(rep, d64Selectors).Status != StatusWEAK || zfu3Row(rep, "go checksum verification").Status != StatusWEAK ||
		slices.Contains(calls["go"], "ASDF_GOLANG_VERSION=1.22.0") {
		t.Error("an unavailable second selector must remain unconfirmed")
	}
}

func TestSelectorAsdfSystemPerTool(t *testing.T) {
	s := d631Setup{
		tools: map[string]map[string]string{"go": d631All(t).tools["go"]},
		files: map[string]string{
			"/home/u/.asdf/shims/go":                     "#!/bin/sh\n",
			"/home/u/.asdf/installs/golang/1.24.0/.keep": "x",
			"/home/u/.goenv/shims/go":                    "#!/bin/sh\n",
		},
		env: map[string]string{
			"PATH":          "/home/u/.asdf/shims:/home/u/.goenv/shims:/usr/bin",
			"GOENV_VERSION": "missing", "ASDF_GOLANG_VERSION": "1.24.0",
		},
	}
	for _, body := range []string{"golang 1.24.0\npython system\n", "golang system\n", "golang 1.24.0 # system\n"} {
		s.files["/home/u/.tool-versions"] = body
		rep, _ := d631Run(t, s)
		r := zfu3Row(rep, d64Selectors)
		if r.Status != StatusOK || invNames(r.Detail, "GOENV_VERSION") || zfu3Row(rep, "go checksum verification").Status != StatusOK {
			t.Errorf("explicit Go selection with %q: %+v", body, r)
		}
	}
	delete(s.env, "ASDF_GOLANG_VERSION")
	s.files["/home/u/.tool-versions"] = "golang 1.24.0\npython system\n"
	rep, _ := d631Run(t, s)
	if zfu3Row(rep, "go checksum verification").Status != StatusOK {
		t.Error("Python selected the downstream Go shim")
	}
	s.files["/home/u/.tool-versions"] = "python 3.11.0\ngolang system\n"
	rep, _ = d631Run(t, s)
	if zfu3Row(rep, "go checksum verification").Status != StatusWEAK || !invNames(zfu3Row(rep, d64Selectors).Detail, "GOENV_VERSION") {
		t.Error("missed an actual downstream Go selection")
	}
}

// A shim on PATH does not establish that verify asked it for a release.
// Keep a real query in the second case to check the per-tool distinction.
func TestSelectorPresenceOnly(t *testing.T) {
	s := d631Setup{
		files: map[string]string{
			"/home/u/.asdf/shims/gradle":                "#!/bin/sh\n",
			"/home/u/.asdf/installs/gradle/8.9.0/.keep": "x",
		},
		env: map[string]string{"PATH": "/home/u/.asdf/shims:/usr/bin", "ASDF_GRADLE_VERSION": "8.9.0"},
	}
	for _, mixed := range []bool{false, true} {
		if mixed {
			s.files["/home/u/.asdf/shims/go"] = "#!/bin/sh\n"
			s.tools = d631All(t).tools
		}
		rep, seen := d631Run(t, s)
		r := findRow(t, rep, d64Selectors)
		if _, ok := seen["gradle"]; ok {
			t.Error("unexpected Gradle invocation")
		}
		if r.Status != StatusWEAK || !strings.Contains(r.Detail, "not queried") || !strings.Contains(r.Detail, "asdf shim: gradle") || strings.Contains(r.Detail, "8.9.0") {
			t.Errorf("presence-only shim: %+v", r)
		}
		if mixed != slices.Contains(seen["go"], "ASDF_GRADLE_VERSION=8.9.0") || mixed != strings.Contains(r.Detail, "verify followed ASDF_GRADLE_VERSION (asdf shim: go)") {
			t.Errorf("mixed=%v: query and report disagree: %+v", mixed, r)
		}
	}
}

// XDG_CONFIG_HOME is part of the common probe environment when clean.
// It can reach a mise shim without being a verified release selector.
func TestSelectorCommonEnvironment(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		for _, clean := range []bool{false, true} {
			const name = "XDG_CONFIG_HOME"
			path := "relative-zzv"
			if clean {
				path = "/home/u/zzv"
			}
			s := d631Setup{
				tools: map[string]map[string]string{"go": d631All(t).tools["go"]},
				files: map[string]string{"/home/u/.local/share/mise/shims/go": "#!/bin/sh\n"},
				env:   map[string]string{"PATH": "/home/u/.local/share/mise/shims:/usr/bin", name: path},
			}
			if mixed {
				s.files["/home/u/.local/share/mise/shims/gradle"] = "#!/bin/sh\n"
			}
			rep, seen := d631Run(t, s)
			received := slices.ContainsFunc(seen["go"], func(v string) bool {
				return strings.HasPrefix(v, name+"=") && strings.HasSuffix(v, path)
			})
			if len(seen["go"]) == 0 || received != clean || len(seen["gradle"]) != 0 {
				t.Fatalf("probe control: mixed=%v clean=%v received=%v", mixed, clean, received)
			}
			r := findRow(t, rep, d64Selectors)
			if r.Status != StatusWEAK || strings.Contains(r.Detail, "zzv") ||
				!strings.Contains(r.Detail, name+" (mise shim: go)") ||
				mixed != strings.Contains(r.Detail, name+" (mise shim: gradle)") ||
				received != strings.Contains(r.Detail, "query environment") ||
				received == strings.Contains(r.Detail, "without") {
				t.Errorf("mixed=%v received=%v: %+v", mixed, received, r)
			}
		}
	}
}

func TestSelectorReceivedAndOmitted(t *testing.T) {
	const dir = "/home/u/.local/share/mise/shims"
	s := d631Setup{
		tools: map[string]map[string]string{"go": d631All(t).tools["go"]},
		files: map[string]string{dir + "/go": "#!/bin/sh\n", dir + "/gradle": "#!/bin/sh\n"},
		env:   map[string]string{"PATH": dir + ":/usr/bin", "XDG_CONFIG_HOME": "/home/u/zzv", "MISE_ENV": "zzv"},
	}
	rep, seen := d631Run(t, s)
	r := findRow(t, rep, d64Selectors)
	if len(seen["gradle"]) > 0 || !slices.ContainsFunc(seen["go"], func(v string) bool {
		return strings.HasPrefix(v, "XDG_CONFIG_HOME=") && strings.HasSuffix(v, "/home/u/zzv")
	}) || slices.ContainsFunc(seen["go"], func(v string) bool { return strings.HasPrefix(v, "MISE_ENV=") }) {
		t.Fatal("mixed probe control failed")
	}
	for _, part := range []string{
		"not queried: MISE_ENV, XDG_CONFIG_HOME (mise shim: gradle)",
		"Included in the query environment with unconfirmed effect: XDG_CONFIG_HOME (mise shim: go)",
		"without these settings: MISE_ENV (mise shim: go)",
	} {
		if !strings.Contains(r.Detail, part) || r.Status != StatusWEAK || strings.Contains(r.Detail, "zzv") {
			t.Errorf("want %q on WEAK selector row, got %+v", part, r)
		}
	}
}

// The runner can fail before the tool starts. We know which settings
// were supplied to the runner, even when the tool gave no answer.
func TestSelectorFailedQueryDescription(t *testing.T) {
	const dir = "/home/u/.local/share/mise/shims"
	rep, seen := d631Run(t, d631Setup{
		files: map[string]string{dir + "/go": "#!/bin/sh\n"},
		env:   map[string]string{"PATH": dir + ":/usr/bin", "XDG_CONFIG_HOME": "/home/u/zzv"},
	})
	r := findRow(t, rep, d64Selectors)
	if len(seen["go"]) == 0 || r.Status != StatusWEAK || strings.Contains(r.Detail, "received") ||
		!strings.Contains(r.Detail, "query environment") || strings.Contains(r.Detail, "zzv") {
		t.Errorf("failed query: %+v", r)
	}
	var out strings.Builder
	FormatTable(&out, rep, FormatOptions{})
	if !strings.Contains(out.String(), "PRESENT = file, tool or settings check (enforcement unverified)") {
		t.Error("the evidence legend must cover settings as well as files")
	}
}

func TestSelectorMiseSystemPerTool(t *testing.T) {
	const root = "/home/u/.local/share/mise"
	const tools = "/home/u/.tool-versions"
	const config = "/home/u/.config/mise/config.toml"
	for _, tc := range []struct {
		name, version, body, toml string
		handoff                   bool
	}{
		{"unrelated system", "1.24.0", "go 1.24.0\npython system\n", "", false},
		{"installed selection overrides file", "1.24.0", "go system\n", "", false},
		{"installed selection overrides global", "1.24.0", "", "[tools]\npython = 'system'\n", false},
		{"file selection", "", "go 1.24.0\npython system\n", "", false},
		{"file hands off", "", "go system\npython 3.11.0\n", "", true},
		{"global still checked", "", "go 1.24.0\npython system\n", "[tools]\ngo = 'system'\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{
				tools: map[string]map[string]string{"go": d631All(t).tools["go"]},
				files: map[string]string{
					root + "/shims/go":                 "#!/bin/sh\n",
					root + "/installs/go/1.24.0/.keep": "x",
					"/home/u/.goenv/shims/go":          "#!/bin/sh\n",
					tools:                              tc.body, config: tc.toml,
				},
				env: map[string]string{"PATH": root + "/shims:/home/u/.goenv/shims:/usr/bin", "GOENV_VERSION": "missing"},
			}
			if tc.version != "" {
				s.env["MISE_GO_VERSION"] = tc.version
			}
			rep, seen := d631Run(t, s)
			r := zfu3Row(rep, d64Selectors)
			want := StatusOK
			if tc.handoff {
				want = StatusWEAK
			}
			if invNames(r.Detail, "GOENV_VERSION") != tc.handoff ||
				slices.Contains(seen["go"], "MISE_GO_VERSION=1.24.0") != (tc.version != "") ||
				zfu3Row(rep, "go checksum verification").Status != want ||
				zfu3Row(rep, "go toolchain switching").Status != want {
				t.Errorf("selectors %+v, Go %+v", r, zfu3Row(rep, "go checksum verification"))
			}
		})
	}
}
