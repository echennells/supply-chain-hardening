//go:build linux || darwin

package verify

import (
	"strings"
	"testing"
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
		{"complex command table", first + "pip={other={a=1},index-strategy='PrivateSentinel'}", "", StatusWEAK, "unconfirmed"},
		{"session protects both", unsafe + pip + unsafe, "first-index", StatusWEAK, "UV_INDEX_STRATEGY"},
		{"session overrides command", pip + first, "unsafe-best-match", StatusGAP, "UV_INDEX_STRATEGY"},
		{"session overrides command too", pip + first, "unsafe-first-match", StatusGAP, "UV_INDEX_STRATEGY"},
		{"session overrides default", first, "unsafe-first-match", StatusGAP, "UV_INDEX_STRATEGY"},
		{"session without key", "", "unsafe-best-match", StatusGAP, "UV_INDEX_STRATEGY"},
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
