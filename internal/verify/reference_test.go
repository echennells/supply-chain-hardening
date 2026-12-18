//go:build linux || darwin

package verify

import (
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func TestReferenceSessionMetadata(t *testing.T) {
	all := d631All(t)
	goOnly := d631Setup{applyRun: true, tools: map[string]map[string]string{"go": all.tools["go"]}}
	for _, s := range []d631Setup{goOnly, all} {
		base := d631Base(t, s, "go checksum verification", "go toolchain switching")
		for _, name := range []string{
			"GIT_PAGER", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
			"GOMAXPROCS", "GOOS", "GOARCH", "GOLDEN_BUILD_ID", "GOOGLE_CLOUD_PROJECT", "GOPHER_EVENT",
			"BASH_VERSION", "PYTHONUNBUFFERED", "XDG_SEAT_PATH", "SSH_TTY", "GIT_EDITOR",
			"XDG_BIN_HOME", "XDG_DESKTOP_DIR", "XDG_DOWNLOAD_DIR", "XDG_TEMPLATES_DIR", "XDG_PUBLICSHARE_DIR",
			"XDG_DOCUMENTS_DIR", "XDG_MUSIC_DIR", "XDG_PICTURES_DIR", "XDG_VIDEOS_DIR",
		} {
			rep, calls := d631Run(t, d631With(s, map[string]string{name: "private-setting"}))
			if !slices.Equal(d631GateOK(base), d631GateOK(rep)) || base.ExitCode(true, "any") != rep.ExitCode(true, "any") || !slices.Equal(base.Result.ToolsSeen, rep.Result.ToolsSeen) {
				t.Errorf("%s changed grades: %s", name, zfu3Row(rep, "env unvouched variables").Detail)
			}
			if strings.Contains(d54Text(t, rep), "private-setting") {
				t.Errorf("%s: printed a value", name)
			}
			for tool, env := range calls {
				if strings.Contains(strings.Join(env, "\n"), "private-setting") {
					t.Errorf("%s: %s received the value", name, tool)
				}
			}
		}
	}
	for _, name := range []string{"GIT_FUTURE", "GIT_AUTHOR_NAME_MORE", "GIT_PAGER_ALT", "BASH_FUTURE", "SSH_FUTURE", "XDG_FUTURE", "GO_FUTURE", "GOFUTURE", "GOTOOLCHAIN_FUTURE"} {
		rep, _ := d631Run(t, d631With(goOnly, map[string]string{name: "private-setting"}))
		if r := zfu3Row(rep, "go checksum verification"); r.Status != StatusWEAK || !invNames(r.Detail, name) {
			t.Errorf("%s lost its warning: %+v", name, r)
		}
	}
	rep, _ := d631Run(t, d631With(goOnly, map[string]string{"GOOGLE_CLOUD_PROJECT": "demo", "GIT_AUTHOR_NAME": "name", "GOTOOLCHAIN": "auto"}))
	if r := zfu3Row(rep, "go toolchain switching"); r.Status != StatusGAP {
		t.Fatalf("explicit toolchain change: %+v", r)
	}
}

// A desktop session can also redirect configuration or carry an unknown
// setting. Only the reviewed names should disappear from the warnings.
func TestReferenceXDGSettings(t *testing.T) {
	s := d631All(t)
	d631Base(t, s, d631Need...)
	// Even an empty desktop variable selects Composer's XDG layout.
	s.files["/home/u/.config/composer/config.json"] = s.files["/home/u/.composer/config.json"]
	// Only the XDG file query can return a successful answer.
	const fileQuery = "--no-ansi --no-plugins config --list --file "
	comp := s.tools["composer"]
	comp[fileQuery+"/home/u/.config/composer/config.json"] = comp[fileQuery+"/home/u/.composer/config.json"]
	delete(comp, fileQuery+"/home/u/.composer/config.json")
	for _, name := range []string{"XDG_BIN_HOME", "XDG_DESKTOP_DIR"} {
		rep, _ := d631Run(t, d631With(s, map[string]string{name: ""}))
		if zfu3Row(rep, "composer config in effect").Status != StatusOK {
			t.Errorf("%s: missing Composer XDG configuration", name)
		}
	}
	desktop := d631With(s, map[string]string{
		"XDG_BIN_HOME":    "/home/u/.local/bin",
		"XDG_DESKTOP_DIR": "/home/u/Desktop",
	})
	for _, tc := range []struct{ name, value string }{
		{"XDG_CONFIG_HOME", "/work/config"},
		{"XDG_RUNTIME_DIR", "/work/missing"},
		{"XDG_BIN_HOME_EXTRA", "example"},
		{"XDG_DESKTOP_DIRS", "example"},
		{"XDG_FUTURE_DIR", "example"},
	} {
		rep, _ := d631Run(t, d631With(desktop, map[string]string{tc.name: tc.value}))
		for _, gate := range []string{"npm age gate", "npm lifecycle scripts blocked", "go checksum verification"} {
			r := zfu3Row(rep, gate)
			if r.Status != StatusWEAK || !invNames(r.Detail, tc.name) || invNames(r.Detail, "XDG_BIN_HOME") || invNames(r.Detail, "XDG_DESKTOP_DIR") {
				t.Errorf("%s with %s: %+v", gate, tc.name, r)
			}
		}
	}
	for _, tc := range []struct{ name, gate string }{
		{"XDG_CACHE_HOME", "pnpm age gate"},
		{"XDG_DATA_HOME", "yarn age gate"},
	} {
		rep, _ := d631Run(t, d631With(desktop, map[string]string{tc.name: "/work/custom"}))
		if r := zfu3Row(rep, tc.gate); r.Status != StatusGAP {
			t.Errorf("%s should retain its redirect grade: %+v", tc.name, r)
		}
	}
}

// Runtime sockets are unrelated to a tool's policy only when the runtime
// directory passes the existing private-directory check.
func TestReferenceRuntimeDirectory(t *testing.T) {
	s := d631All(t)
	s.prep = func(tr *testfs.Tree) {
		d631Prep(tr)
		tr.Dir("/run/user/foreign", 0, 0, 0700)
		tr.Dir("/run/user/open", testfs.UID, testfs.UserGID, 0755)
		tr.Dir("/home/u/parent", testfs.UID, testfs.UserGID, 0700)
		tr.Dir("/home/u/parent/runtime", testfs.UID, testfs.UserGID, 0700)
		tr.Link("/run/user/link", "1000", 0, 0)
	}
	for _, dir := range []string{"/run/user/1000", "/run/user/foreign", "/run/user/open", "/run/user/link", "/run/user/missing", "/run/user/1000/", "/home/u/parent/runtime", ""} {
		rep, _ := d631Run(t, d631With(s, map[string]string{"XDG_RUNTIME_DIR": dir}))
		for _, gate := range []string{"npm age gate", "npm lifecycle scripts blocked", "go checksum verification"} {
			row := zfu3Row(rep, gate)
			if dir == "/run/user/1000" {
				if row.Status != StatusOK {
					t.Errorf("%s: %+v", dir, row)
				}
			} else if row.Status != StatusWEAK || !invNames(row.Detail, "XDG_RUNTIME_DIR") {
				t.Errorf("unconfirmed runtime directory %q: %+v", dir, row)
			}
		}
	}
}
