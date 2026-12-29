//go:build linux || darwin || windows

package verify

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func TestUVIndexStrategy(t *testing.T) {
	const file = "/home/u/.config/uv/uv.toml"
	const config = "no-build=true\nexclude-newer='48 hours'\n"
	const first = "index-strategy='first-index'\n"
	const unsafe = "index-strategy='unsafe-best-match'\n"
	const pip = "[pip]\n"
	const gate = "uv dependency-confusion gate"
	tools := map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}}
	for _, tc := range []struct {
		name, settings, session, status, reason string
	}{
		{"implicit", "", "", "", ""},
		{"unrelated", "[other]\n" + unsafe, "", "", ""},
		{"default", first, "", StatusWEAK, "first-index"},
		{"command only", pip + first, "", StatusWEAK, "[pip]"},
		{"unsafe default", unsafe, "", StatusGAP, "index-strategy"},
		{"unsafe command", pip + unsafe, "", StatusGAP, "[pip]"},
		{"unsafe command beats default", first + pip + unsafe, "", StatusGAP, "[pip]"},
		{"safe command leaves default", unsafe + pip + first, "", StatusGAP, "default"},
		{"both unsafe", unsafe + pip + unsafe, "", StatusGAP, "[pip]"},
		{"dotted", "pip.index-strategy='unsafe-first-match'", "", StatusGAP, "[pip]"},
		{"inline", "pip={index-strategy='unsafe-best-match'}", "", StatusGAP, "[pip]"},
		{"unknown", first + pip + "index-strategy='PrivateSentinel'", "", StatusWEAK, "unconfirmed"},
		{"session protects both", unsafe + pip + unsafe, "first-index", StatusWEAK, "UV_INDEX_STRATEGY"},
		{"session overrides command", pip + first, "unsafe-best-match", StatusGAP, "UV_INDEX_STRATEGY"},
		{"session overrides command too", pip + first, "unsafe-first-match", StatusGAP, "UV_INDEX_STRATEGY"},
		{"session overrides default", first, "unsafe-first-match", StatusGAP, "UV_INDEX_STRATEGY"},
		{"session without key", "", "unsafe-best-match", StatusGAP, "UV_INDEX_STRATEGY"},
		{"mixed case rejected", first, "First-Index", StatusWEAK, "unconfirmed"},
		{"padded rejected", first, " first-index ", StatusWEAK, "unconfirmed"},
		{"padded cannot mask", unsafe, " first-index ", StatusGAP, "default"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{tools: tools, files: map[string]string{file: config + tc.settings}}
			if tc.session != "" {
				s.env = map[string]string{"UV_INDEX_STRATEGY": tc.session}
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			count, want, exit := 0, 0, 0
			if tc.status != "" {
				want = 1
			}
			if tc.status == StatusGAP {
				exit = 1
			}
			for _, row := range r.Rows {
				if strings.Contains(row.Detail, "PrivateSentinel") || strings.Contains(row.Detail, "unsafe-best-match") || strings.Contains(row.Detail, "unsafe-first-match") {
					t.Errorf("disclosed strategy in %s", row.Protection)
				}
				if row.Protection == gate {
					count++
					if row.Status != tc.status || !strings.Contains(row.Detail, tc.reason) {
						t.Errorf("got %+v, want %s mentioning %q", row, tc.status, tc.reason)
					}
				}
			}
			c, h := r.GapCounts()
			if count != want || c != exit || h != 0 || r.ExitCode(false, "any") != exit || r.ExitCode(false, "config") != exit || r.ExitCode(true, "any") != 1 {
				t.Errorf("gate count %d want %d, gaps %d/%d want %d/0, exits %d/%d/%d", count, want, c, h, exit, r.ExitCode(false, "any"), r.ExitCode(false, "config"), r.ExitCode(true, "any"))
			}
		})
	}
	for _, installed := range []bool{false, true} {
		s := d631Setup{env: map[string]string{"UV_INDEX_STRATEGY": "unsafe-best-match"}}
		if installed {
			s.tools = tools
		}
		r, _ := d631Run(t, s)
		row := zfu3Row(r, gate)
		if (row.Status == StatusGAP) != installed {
			t.Errorf("uv installed %v, no file: %+v", installed, row)
		}
	}
}

func TestUVIndexStrategyLayers(t *testing.T) {
	const command = `pip={extra-index-url=["https://example.invalid/\u0061"]}`
	const good = "index-strategy='first-index'\n"
	const bad = "index-strategy='unsafe-first-match'\n"
	const pip = "[pip]\n"
	for _, tc := range []struct {
		name, user, system, xdg, key, value, want string
	}{
		{"inherit default", "", bad, "", "", "", StatusGAP},
		{"inherit command", good, pip + bad, "", "", "", StatusGAP},
		{"protect command only", pip + good, bad, "", "", "", StatusGAP},
		{"replace default", good, bad, "", "", "", StatusWEAK},
		{"replace command", pip + good, pip + bad, "", "", "", StatusWEAK},
		{"system disabled", good, pip + bad, "", "UV_NO_SYSTEM_CONFIG", "1", StatusWEAK},
		{"system enabled", good, pip + bad, "", "UV_NO_SYSTEM_CONFIG", "false", StatusGAP},
		{"system enabled short no", good, pip + bad, "", "UV_NO_SYSTEM_CONFIG", "n", StatusGAP},
		{"system enabled short false", good, pip + bad, "", "UV_NO_SYSTEM_CONFIG", "F", StatusGAP},
		{"system disabled short yes", good, pip + bad, "", "UV_NO_SYSTEM_CONFIG", "Y", StatusWEAK},
		{"system disabled short true", good, pip + bad, "", "UV_NO_SYSTEM_CONFIG", "t", StatusWEAK},
		{"unparsed command", good + command, pip + bad, "", "", "", StatusGAP},
		{"unparsed command override", good + command, pip + bad, "", "UV_INDEX_STRATEGY", "first-index", StatusWEAK},
		{"session beats both", bad, pip + bad, "", "UV_INDEX_STRATEGY", "first-index", StatusWEAK},
		{"xdg command", good, good, pip + bad, "", "", StatusGAP},
		{"xdg replaces system file", "", pip + bad, good, "", "", StatusWEAK},
		{"xdg not searched", "", bad, good, "XDG_CONFIG_DIRS", "/missing", StatusGAP},
		{"desktop search", good, good, pip + bad, "XDG_CONFIG_DIRS", "/missing:/etc/xdg", StatusGAP},
		{"empty list entries skip xdg", good, pip + bad, good, "XDG_CONFIG_DIRS", ":", StatusGAP},
		{"invalid encoding uses xdg", good, good, pip + bad, "XDG_CONFIG_DIRS", "/missing/\xff", StatusGAP},
		{"invalid encoding skips fallback", good, pip + bad, good, "XDG_CONFIG_DIRS", "/missing/\xff", StatusWEAK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.xdg != "" || tc.key == "XDG_CONFIG_DIRS" {
				testfs.NotOnWindows(t, "uv reads no XDG variable there")
			}
			s := d631Setup{
				tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}},
				files: map[string]string{
					"/home/u/.config/uv/uv.toml": "no-build=true\nexclude-newer='48 hours'\n" + tc.user,
					"/etc/uv/uv.toml":            tc.system,
				},
			}
			if tc.xdg != "" {
				s.files["/etc/xdg/uv/uv.toml"] = tc.xdg
			}
			s.env = map[string]string{}
			if tc.key != "" {
				s.env[tc.key] = tc.value
			}
			// Isolate the index result from the separate age check.
			if strings.Contains(tc.user, command) {
				s.env["UV_EXCLUDE_NEWER"] = "48 hours"
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			row := zfu3Row(r, "uv dependency-confusion gate")
			if row.Status != tc.want || (r.ExitCode(false, "config") == 1) != (tc.want == StatusGAP) {
				t.Errorf("got %+v want %s", row, tc.want)
			}
		})
	}
}

func TestUVUnparsedIndexTable(t *testing.T) {
	// A complex command table leaves the index unconfirmed. The age
	// check independently reports a GAP for the unreadable cutoff.
	s := d631Setup{
		tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}},
		files: map[string]string{"/home/u/.config/uv/uv.toml": "no-build=true\nexclude-newer='48 hours'\nindex-strategy='first-index'\npip={other={a=1},index-strategy='PrivateSentinel'}"},
	}
	r, _ := d631Run(t, s)
	row := findRow(t, r, "uv dependency-confusion gate")
	if row.Status != StatusGAP || !strings.Contains(row.Detail, "[pip] index-strategy unconfirmed") || strings.Contains(row.Detail, "PrivateSentinel") {
		t.Errorf("%+v", row)
	}
	if age := findRow(t, r, "uv age gate"); age.Status != StatusGAP {
		t.Errorf("%+v", age)
	}
}

func TestUVIndexUnresolvedSystem(t *testing.T) {
	const user = "/home/u/.config/uv/uv.toml"
	const system = "/etc/uv/uv.toml"
	const good = "index-strategy='first-index'\n"
	const bad = "[pip]\nindex-strategy='unsafe-first-match'\n"
	for _, tc := range []struct {
		name, path, body, dirs string
		link                   bool
	}{
		{"symlink", system, bad, "", true},
		{"multiline string", system, "exclude-newer=\"\"\"48 hours\"\"\"\n" + bad, "", false},
		{"xdg multiline", "/etc/xdg/uv/uv.toml", "exclude-newer=\"\"\"48 hours\"\"\"\n" + bad, "", false},
		{"parent traversal", system, bad, "/missing/../etc/xdg", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.path != system || tc.dirs != "" {
				testfs.NotOnWindows(t, "uv reads no XDG variable there")
			}
			s := d631Setup{
				tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}},
				files: map[string]string{user: "no-build=true\npip.exclude-newer='48 hours'\nexclude-newer='48 hours'\n" + good},
				env:   map[string]string{},
			}
			if tc.link {
				s.links = map[string]string{tc.path: "PrivateSentinel"}
				s.files["/etc/uv/PrivateSentinel"] = tc.body
			} else {
				s.files[tc.path] = tc.body
			}
			if tc.dirs != "" {
				s.env["XDG_CONFIG_DIRS"] = tc.dirs
				s.files["/etc/xdg/uv/uv.toml"] = good
			}
			why := "cannot check inherited [pip]"
			if goosWindows && tc.link {
				why = "system [pip] index-strategy allows later indexes" // sch reads through a link there
			}
			check := func(gap bool) {
				t.Helper()
				r, _ := d631Run(t, s)
				assertCountInvariant(t, r)
				row := findRow(t, r, "uv dependency-confusion gate")
				if (row.Status == StatusGAP) != gap || (r.ExitCode(false, "config") == 1) != gap ||
					strings.Contains(row.Detail, "PrivateSentinel") || (gap && !strings.Contains(row.Detail, why)) {
					t.Errorf("%+v", row)
				}
			}
			check(true)
			s.env["UV_INDEX_STRATEGY"] = "first-index"
			check(false)
			delete(s.env, "UV_INDEX_STRATEGY")
			s.files[user] += "[pip]\n" + good
			check(false)
		})
	}
}

func TestUVIndexUnresolvedUser(t *testing.T) {
	const user = "/home/u/.config/uv/uv.toml"
	const file = "no-build=true\nexclude-newer='48 hours'\nindex-strategy='first-index'\n"
	const override = "[pip]\nindex-strategy='unsafe-best-match'\n"
	for _, tc := range []struct {
		name, body, session, want string
	}{
		{"absent", "", "", StatusWEAK},
		{"empty", "# empty", "", StatusWEAK},
		{"unreadable", override + "#" + strings.Repeat("x", maxConfigBytes), "", StatusGAP},
		{"unparsed", "exclude-newer=\"\"\"48 hours\"\"\"\n" + override, "", StatusGAP},
		{"overridden", override + "#" + strings.Repeat("x", maxConfigBytes), "first-index", StatusWEAK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{
				tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}},
				files: map[string]string{"/etc/uv/uv.toml": file},
			}
			if tc.body != "" {
				s.files[user] = tc.body
			}
			if tc.session != "" {
				s.env = map[string]string{"UV_INDEX_STRATEGY": tc.session}
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			row := findRow(t, r, "uv dependency-confusion gate")
			if row.Status != tc.want || (tc.want == StatusGAP && (!strings.Contains(row.Detail, "cannot check user") || r.ExitCode(false, "config") != 1)) {
				t.Errorf("%+v", row)
			}
		})
	}
}
