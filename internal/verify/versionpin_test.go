//go:build linux || darwin || windows

package verify

import (
	"strings"
	"testing"
)

// A project can bring an older Yarn, or ask for an older Bundler or Rust, and
// the tool then starts that one (MEASURED: Yarn 4.19.0 to 4.9.4, Bundler 4.1.2
// to 2.6.9).
func TestProjectAsksForAnOlderVersion(t *testing.T) {
	const yarnWait, yarnScripts, bundler, cargo = "yarn age gate", "yarn lifecycle scripts blocked", "bundler publish-age gate", "cargo publish-age gate"
	const path = "yarnPath: .yarn/releases/yarn-"
	lock := func(v string) string { return "GEM\n  specs:\n\nBUNDLED WITH\n   " + v + "\n" }
	for _, tc := range []struct {
		name  string
		files map[string]string
		env   map[string]string
		row   string
		want  string // "" for no warning
	}{
		{"an old Yarn", map[string]string{".yarnrc.yml": path + "4.9.4.cjs\n"}, nil, yarnWait, "this project asks for yarn 4.9.4 (/work/ws/.yarnrc.yml), and yarn 4.19.0 hands over to it. That one knows no waiting period"},
		{"its scripts stay blocked", map[string]string{".yarnrc.yml": path + "4.9.4.cjs\n"}, nil, yarnScripts, ""},
		{"a new Yarn", map[string]string{".yarnrc.yml": path + "4.12.0.cjs\n"}, nil, yarnWait, ""},
		{"quoted", map[string]string{".yarnrc.yml": "yarnPath: \"./.yarn/releases/yarn-3.2.0.cjs\"\r\n"}, nil, yarnWait, "asks for yarn 3.2.0"},
		{"Yarn 1", map[string]string{".yarnrc.yml": path + "1.22.22.cjs\n"}, nil, yarnScripts, "That one runs every install script: use yarn install --ignore-scripts there"},
		{"any other name", map[string]string{".yarnrc.yml": "yarnPath: ./tools/y.cjs\n"}, nil, yarnWait, "sch does not know which version that is"},
		{"the path ignored", map[string]string{".yarnrc.yml": path + "4.9.4.cjs\n"}, map[string]string{"YARN_IGNORE_PATH": "1"}, yarnWait, ""},
		{"no yarnPath", map[string]string{".yarnrc.yml": "nodeLinker: node-modules\n"}, nil, yarnWait, ""},

		{"an old Bundler", map[string]string{"Gemfile": "", "Gemfile.lock": lock("2.6.9")}, nil, bundler, "this project asks for Bundler 2.6.9 (/work/ws/Gemfile.lock), and Bundler 4.1.2 hands over to it. That one has no waiting period"},
		{"with CRLF", map[string]string{"Gemfile": "", "Gemfile.lock": strings.ReplaceAll(lock("2.6.9"), "\n", "\r\n")}, nil, bundler, "asks for Bundler 2.6.9"},
		{"a new Bundler", map[string]string{"Gemfile": "", "Gemfile.lock": lock("4.0.13")}, nil, bundler, ""},
		{"gems.rb", map[string]string{"gems.rb": "", "gems.locked": lock("2.5.1")}, nil, bundler, "/work/ws/gems.locked"},
		{"a lock file alone", map[string]string{"Gemfile.lock": lock("2.6.9")}, nil, bundler, ""},
		{"told to stay", map[string]string{"Gemfile": "", "Gemfile.lock": lock("2.6.9")}, map[string]string{"BUNDLE_VERSION": "system"}, bundler, ""},

		{"an old Rust", map[string]string{"rust-toolchain.toml": "[toolchain]\nchannel = \"1.85.0\"\n"}, nil, cargo, "this project asks for Rust 1.85.0 (/work/ws/rust-toolchain.toml), and rustup starts its cargo. That one has no waiting period"},
		{"the old file", map[string]string{"rust-toolchain": "1.70\n"}, nil, cargo, "asks for Rust 1.70 (/work/ws/rust-toolchain)"},
		{"a new Rust", map[string]string{"rust-toolchain.toml": "[toolchain]\nchannel = \"1.100\"\n"}, nil, cargo, ""},
		{"stable", map[string]string{"rust-toolchain.toml": "[toolchain]\nchannel = \"stable\"\ncomponents = [\"clippy\"]\n"}, nil, cargo, ""},
		{"an old nightly", map[string]string{"rust-toolchain": "nightly-2025-06-01"}, nil, cargo, "One from before 12 November 2026 may have no waiting period"},
		{"a new nightly", map[string]string{"rust-toolchain": "nightly-2026-12-01"}, nil, cargo, ""},
		{"an old Rust after a byte order mark", map[string]string{"rust-toolchain.toml": "\ufeff[toolchain]\nchannel = \"1.80.0\"\n"}, nil, cargo, "this project asks for Rust 1.80.0"},
		{"an old Rust in one line", map[string]string{"rust-toolchain.toml": "toolchain = {channel = \"1.80.0\"}\n"}, nil, cargo, "this project asks for Rust 1.80.0"},
		{"an old Rust with a dot", map[string]string{"rust-toolchain.toml": "toolchain.channel = \"1.80.0\"\n"}, nil, cargo, "this project asks for Rust 1.80.0"},
		{"an old Rust and a long string", map[string]string{"rust-toolchain.toml": "[toolchain]\nchannel = \"1.80.0\"\nprofile = \"\"\"minimal\"\"\"\n"}, nil, cargo, "cannot tell which Rust"},
		{"an old Rust as a long string", map[string]string{"rust-toolchain.toml": "[toolchain]\nchannel = \"\"\"1.80.0\"\"\"\n"}, nil, cargo, "cannot tell which Rust"},
		{"an old Rust with an escape", map[string]string{"rust-toolchain.toml": "[toolchain]\nchannel = \"1.8\\u0030.0\"\n"}, nil, cargo, "cannot tell which Rust"},
		{"an old Rust in an escaped table", map[string]string{"rust-toolchain.toml": "[\"toolch\\u0061in\"]\nchannel = \"1.80.0\"\n"}, nil, cargo, "cannot tell which Rust"},
		{"a folder of its own", map[string]string{"rust-toolchain.toml": "[toolchain]\npath = \"/x/zz\"\n"}, nil, cargo, "names a cargo of its own"},
		{"components alone", map[string]string{"rust-toolchain.toml": "[toolchain]\ncomponents = [\"clippy\"]\n"}, nil, cargo, ""},
	} {
		s := projectSession(t)
		if s.tools["yarn"] == nil && strings.HasPrefix(tc.row, "yarn") {
			continue // this tool needs root here
		}
		s.workDir = "/work/ws/src"
		s.files["/work/ws/src/file"] = ""
		s.files["/usr/bin/rustup"], s.files["/home/u/.rustup/settings.toml"] = "#!/bin/sh\n", ""
		s.files["/home/u/.cargo/config.toml"] = "[registry]\nglobal-min-publish-age = \"48 hours\"\n"
		s.files["/home/u/.gemrc"], s.files["/home/u/.bundle/config"] = ":cooldown: 2\n", "---\nBUNDLE_COOLDOWN: \"2\"\n"
		s.tools["cargo"] = map[string]string{"--version": "cargo 1.100.0\n"}
		if s.env == nil {
			s.env = map[string]string{}
		}
		for k, v := range tc.env {
			s.env[k] = v
		}
		base, _ := d631Run(t, s)
		for n, body := range tc.files {
			s.files["/work/ws/"+n] = body
		}
		rep, _ := d631Run(t, s)
		was, r := findRow(t, base, tc.row), findRow(t, rep, tc.row)
		if tc.want == "" {
			if r != was {
				t.Errorf("%s: %+v, want %+v", tc.name, r, was)
			}
		} else if r.Status != StatusWEAK || !strings.Contains(r.Detail, tc.want) {
			t.Errorf("%s: %+v", tc.name, r)
		}
	}
}
