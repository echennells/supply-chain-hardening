//go:build linux || darwin || windows

package verify

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func TestUVInheritedPolicy(t *testing.T) {
	const home = "/home/u/.config/uv/uv.toml"
	const etc = "/etc/uv/uv.toml"
	const xdg = "/etc/xdg/uv/uv.toml"
	const build = "no-build=true\n"
	const age = "exclude-newer='48 hours'\n"
	const first = "index-strategy='first-index'\n"
	const safe = build + age + first
	const short = "[pip]\nexclude-newer='0 hours'\n"
	const unsafe = "[pip]\nindex-strategy='unsafe-best-match'\n"
	const current = "0.13.15"
	for _, tc := range []struct {
		name, version, user, fallback, desktop, key, value string
		gaps, ageSource, buildSource                       string
	}{
		{"system command", current, safe, short, "", "", "", "age", etc, home},
		{"desktop command", current, safe, "", short, "", "", "age", xdg, home},
		{"user command wins", current, safe + "[pip]\n" + age, short, "", "", "", "", home, home},
		{"system defaults", current, first, safe, "", "", "", "", etc, etc},
		{"desktop only", current, "", "", safe, "", "", "", xdg, xdg},
		{"desktop replaces fallback", current, first, safe + short, safe, "", "", "", xdg, xdg},
		{"desktop ends search", current, first, safe, build, "", "", "age", "", xdg},
		{"desktop skipped", current, first, safe, short, "XDG_CONFIG_DIRS", "/missing", "", etc, etc},
		{"user build only", current, build, age + first, "", "", "", "", etc, home},
		{"user build off", current, "no-build=false\n", safe, "", "", "", "build", etc, home},
		{"false keeps inherited build", current, first, safe, "", "UV_NO_BUILD", "false", "", etc, etc},
		{"zero keeps user build", current, safe, "", "", "UV_NO_BUILD", "0", "", home, home},
		{"session alone insufficient", current, "no-build=false\n", safe, "", "UV_NO_BUILD", "1", "build", etc, home},
		{"disabled", current, safe, short, "", "UV_NO_SYSTEM_CONFIG", "true", "", home, home},
		{"only system control", current, "", safe, "", "", "", "", etc, etc},
		{"disabled protective system", current, "", safe, "", "UV_NO_SYSTEM_CONFIG", "true", "age build index", "UV_NO_SYSTEM_CONFIG", "UV_NO_SYSTEM_CONFIG"},
		{"disabled only system", current, "", safe + unsafe, "", "UV_NO_SYSTEM_CONFIG", "1", "age build index", "UV_NO_SYSTEM_CONFIG", "UV_NO_SYSTEM_CONFIG"},
		{"old ignores switch", "0.11.15", safe, short, "", "UV_NO_SYSTEM_CONFIG", "1", "age", etc, home},
		{"old system needed", "0.11.15", "", safe, "", "UV_NO_SYSTEM_CONFIG", "1", "", etc, etc},
		{"first supported", "0.11.16", safe, short, "", "UV_NO_SYSTEM_CONFIG", "1", "", home, home},
		{"session cutoff", current, safe, short, "", "UV_EXCLUDE_NEWER", "48 hours", "", "UV_EXCLUDE_NEWER", home},
		{"unsupported system", current, safe, "key=\"\"\"private-marker\"\"\"\n" + short, "", "", "", "age index", "[pip]", home},
		{"shadow unsupported", current, safe + "[pip]\n" + age + first, "key=\"\"\"private-marker\"\"\"\n" + short, "", "", "", "", home, home},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.desktop != "" {
				testfs.NotOnWindows(t, "uv reads no XDG variable there")
			}
			s := d631Setup{
				tools: map[string]map[string]string{"uv": {"--version": "uv " + tc.version + "\n"}},
				files: map[string]string{},
			}
			for path, content := range map[string]string{home: tc.user, etc: tc.fallback, xdg: tc.desktop} {
				if content != "" {
					s.files[path] = content
				}
			}
			if tc.key != "" {
				s.env = map[string]string{tc.key: tc.value}
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			for i, name := range []string{"build", "age", "index"} {
				row := findRow(t, r, uvRows[i])
				want := StatusWEAK
				if strings.Contains(tc.gaps, name) {
					want = StatusGAP
				}
				source := unix.Native(fixturePath([]string{tc.buildSource, tc.ageSource, ""}[i]))
				if row.Status != want || row.Evidence != EvidencePresent || !strings.Contains(row.Detail, source) || strings.Contains(row.Detail, "private-marker") {
					t.Errorf("want %s from %q, got %+v", want, source, row)
				}
				if tc.user == "" && tc.gaps == "age build index" &&
					(!strings.Contains(row.Detail, "UV_NO_SYSTEM_CONFIG") || strings.Contains(row.Detail, unix.Native(fixturePath(etc))) || strings.Contains(row.Detail, "allows later indexes")) {
					t.Errorf("credited an inactive setting in %+v", row)
				}
			}
			exit := 0
			if tc.gaps != "" {
				exit = 1
			}
			cfg, other := r.GapCounts()
			if cfg != len(strings.Fields(tc.gaps)) || other != 0 || r.ExitCode(false, "any") != exit || r.ExitCode(false, "config") != exit {
				t.Errorf("config %d, toolchain %d, want %q", cfg, other, tc.gaps)
			}
		})
	}
}

// Exercise the actual default user file without a root-owned tree or
// simulated tool. The offline CLI test also measures package selection.
func TestUVRenderedPolicy(t *testing.T) {
	files, err := render.Render(render.Defaults(), render.Facts{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	var user uvFile
	for _, f := range files {
		if f.Name == render.UserPrefix+string(selfcheck.UV) {
			user = uvFile{path: "user uv.toml", values: readTOMLSettings(string(f.Data), true)}
		}
	}
	if user.values == nil {
		t.Fatal("missing or unparseable user uv.toml")
	}
	const short = "[pip]\nexclude-newer='0 hours'\n"
	for _, tc := range []struct {
		name, system, session, want string
	}{
		{"default", "", "", StatusWEAK},
		{"system default shadowed", "exclude-newer='0 hours'", "", StatusWEAK},
		{"command inherited", short, "", StatusGAP},
		{"session covers both", short, "48 hours", StatusWEAK},
		{"session disables both", "", "false", StatusGAP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := runCtx{opts: Options{Now: fixedNow}, report: &Report{}, wantHours: 48, uvVer: policy.MustVersion("0.13.15")}
			if tc.session != "" {
				c.env = map[string]string{"UV_EXCLUDE_NEWER": tc.session}
			}
			c.checkUVSettings(uvLayers{user: user, system: uvFile{path: "system uv.toml", values: readTOMLSettings(tc.system, true)}}, "0.13.15")
			for _, name := range uvRows {
				row := findRow(t, *c.report, name)
				want := StatusWEAK
				if name == "uv age gate" {
					want = tc.want
				}
				if row.Status != want || row.Evidence != EvidencePresent {
					t.Errorf("want %s PRESENT, got %+v", want, row)
				}
			}
		})
	}
}

func TestUVSessionReplacesSkippedSettings(t *testing.T) {
	s := d631Setup{
		tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}},
		env:   map[string]string{"UV_NO_SYSTEM_CONFIG": "1", "UV_EXCLUDE_NEWER": "48 hours", "UV_INDEX_STRATEGY": "first-index"},
		files: map[string]string{"/etc/uv/uv.toml": "no-build=true\nexclude-newer='0 hours'\nindex-strategy='unsafe-first-match'\n"},
	}
	r, _ := d631Run(t, s)
	for i, want := range []string{StatusGAP, StatusWEAK, StatusWEAK} {
		row := findRow(t, r, uvRows[i])
		if row.Status != want || strings.Contains(row.Detail, unix.Native(fixturePath("/etc/uv/uv.toml"))) {
			t.Errorf("want %s from session, got %+v", want, row)
		}
	}
}

// An unknown version may read the system file or skip it. Only the
// checks that rely on its keys should change.
func TestUVUncertainSystemOptOut(t *testing.T) {
	const age = "exclude-newer='48 hours'\n"
	const build = "no-build=true\n"
	const safe = age + build + "index-strategy='first-index'\n"
	for _, tc := range []struct {
		name, output, system, user string
		success, session           bool
		gaps                       string
	}{
		{"failed", "uv 0.11.15", safe, "", false, false, "build age index"},
		{"empty", "", safe, "", true, false, "build age index"},
		{"unparsed", "unknown", safe, age, true, false, "build index"},
		{"protected user", "", safe, safe, true, false, ""},
		{"user with command override", "", safe + "[pip]\nexclude-newer='0 hours'\n", safe, true, false, "age"},
		{"session and user cover all", "", safe, build, true, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{
				tools: map[string]map[string]string{"uv": {}},
				env:   map[string]string{"UV_NO_SYSTEM_CONFIG": "1"},
				files: map[string]string{"/etc/uv/uv.toml": tc.system},
				answer: func(tool string, env []string, args string) (string, bool, bool) {
					return tc.output, tc.success, tool == "uv" && args == "--version"
				},
			}
			if tc.user != "" {
				s.files["/home/u/.config/uv/uv.toml"] = tc.user
			}
			if tc.session {
				s.env["UV_EXCLUDE_NEWER"], s.env["UV_INDEX_STRATEGY"] = "48 hours", "first-index"
			}
			r, _ := d631Run(t, s)
			for i, key := range []string{"build", "age", "index"} {
				row := findRow(t, r, uvRows[i])
				gap := strings.Contains(tc.gaps, key)
				if (row.Status == StatusGAP) != gap || strings.Contains(row.Detail, "UV_NO_SYSTEM_CONFIG") != gap {
					t.Errorf("%s gap expected %v, got %+v", key, gap, row)
				}
			}
			for _, mode := range []string{"any", "config"} {
				if (r.ExitCode(false, mode) == 1) != (tc.gaps != "") {
					t.Errorf("%s exit disagrees with expected gaps %q", mode, tc.gaps)
				}
			}
		})
	}
}

func TestUVUnresolvedKeyInheritance(t *testing.T) {
	const safe = "no-build=true\nexclude-newer='48 hours'\nindex-strategy='first-index'\n"
	for _, tc := range []struct {
		name, user, gate string
	}{
		{"age", `"exclude\u002dnewer"='0 hours'`, "uv age gate"},
		{"build", `"no\u002dbuild"=false`, "uv sdist builds blocked"},
		{"index", `"index\u002dstrategy"='unsafe-first-match'`, "uv dependency-confusion gate"},
		{"command", `["p\u0069p"]` + "\nexclude-newer='0 hours'", "uv age gate"},
		{"dotted", `"p\u0069p".exclude-newer='0 hours'`, "uv age gate"},
		{"byte order mark", "\ufeffexclude-newer='0 hours'", "uv age gate"},
		{"value", `cache-dir="dir\u002dname"`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{
				tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}},
				files: map[string]string{"/etc/uv/uv.toml": safe, "/home/u/.config/uv/uv.toml": tc.user},
			}
			r, _ := d631Run(t, s)
			if tc.gate != "" && findRow(t, r, tc.gate).Status != StatusGAP {
				t.Errorf("missed override for %s", tc.gate)
			}
			if (r.ExitCode(false, "config") == 1) != (tc.gate != "") {
				t.Errorf("wrong configuration exit for %q", tc.gate)
			}
		})
	}
}

func TestUVSkippedConfigDirectory(t *testing.T) {
	s := d631Setup{
		tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}},
		files: map[string]string{
			"/home/u/.config/uv/uv.toml": "no-build=true\nexclude-newer='48 hours'\nindex-strategy='first-index'\n",
			"/work/config/uv/uv.toml":    "[pip]\nexclude-newer='0 hours'\n",
		},
		env: map[string]string{"XDG_CONFIG_DIRS": "/work/config"},
	}
	for _, off := range []bool{false, true} {
		if off {
			s.env["UV_NO_SYSTEM_CONFIG"] = "true"
		}
		r, _ := d631Run(t, s)
		for _, gate := range uvRows {
			row := findRow(t, r, gate)
			if (row.Status == StatusGAP) == off || strings.Contains(row.Detail, "XDG_CONFIG_DIRS") == off {
				t.Errorf("system disabled %t, got %+v", off, row)
			}
		}
	}
}
