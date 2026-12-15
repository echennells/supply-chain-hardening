//go:build linux || darwin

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
			"/home/u/.asdf/shims/cargo":                "#!/bin/sh\n",
			"/home/u/.asdf/installs/rust/1.90.0/.keep": "x",
		},
		env: map[string]string{"PATH": "/home/u/.asdf/shims:/usr/bin", "ASDF_RUST_VERSION": "1.90.0"},
	}
	for _, mixed := range []bool{false, true} {
		if mixed {
			s.files["/home/u/.asdf/shims/go"] = "#!/bin/sh\n"
			s.tools = d631All(t).tools
		}
		rep, seen := d631Run(t, s)
		r := findRow(t, rep, d64Selectors)
		if _, ok := seen["cargo"]; ok {
			t.Error("unexpected Cargo invocation")
		}
		if r.Status != StatusWEAK || !strings.Contains(r.Detail, "not queried") || !strings.Contains(r.Detail, "asdf shim: cargo") || strings.Contains(r.Detail, "1.90.0") {
			t.Errorf("presence-only shim: %+v", r)
		}
		if mixed != slices.Contains(seen["go"], "ASDF_RUST_VERSION=1.90.0") || mixed != strings.Contains(r.Detail, "verify followed ASDF_RUST_VERSION (asdf shim: go)") {
			t.Errorf("mixed=%v: query and report disagree: %+v", mixed, r)
		}
	}
}
