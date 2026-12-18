//go:build linux || darwin

package verify

import (
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// Stub paths are relative to the test root. Check the selected filename
// as well as the flags when matching the configured answer.
func testQueryArgs(root string, args []string) string {
	if len(args) >= 2 && args[len(args)-2] == "--file" {
		args = slices.Clone(args)
		args[len(args)-1] = strings.TrimPrefix(args[len(args)-1], root)
	}
	return strings.Join(args, " ")
}

func TestComposerFileQuery(t *testing.T) {
	testfs.RequireRoot(t)
	const legacy = "/home/u/.composer/config.json"
	const xdg = "/home/u/.config/composer/config.json"
	const custom = "/home/u/other settings/composer/config.json"
	const listing = "[audit.block-insecure] true\n[policy.cooldown.period] 172800\n"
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
			files := map[string]string{legacy: "{}", tc.path: "{}"}
			queries := 0
			d58RunWith(t, map[string]map[string]string{"composer": nil}, tc.env, files, nil, func(o *Options) {
				o.RunToolFn = func(bin string, env []string, args ...string) (string, bool) {
					if !strings.HasSuffix(bin, "/composer") {
						return "", false
					}
					if !slices.Contains(env, "COMPOSER_HOME=/dev/null/sch-no-composer-home") || !slices.Contains(env, "COMPOSER=/dev/null/nonexistent-composer.json") {
						t.Error("Composer startup must be isolated from user and project files")
					}
					if slices.Equal(args, []string{"--no-ansi", "--no-plugins", "--version"}) {
						return "Composer version 2.11.4\n", true
					}
					queries++
					want := strings.TrimSuffix(bin, "/usr/bin/composer") + tc.path
					if !slices.Equal(args, []string{"--no-ansi", "--no-plugins", "config", "--list", "--file", want}) {
						t.Errorf("wrong settings query %q", args)
					}
					return listing, true
				}
			})
			if queries != 1 {
				t.Errorf("got %d settings queries, want one", queries)
			}
		})
	}
}

func TestComposerIncompleteReply(t *testing.T) {
	testfs.RequireRoot(t)
	const prefix = "[audit.block-insecure] true\n[description] "
	limit := prefix + strings.Repeat("x", probe.ToolOutputLimit-len(prefix))
	for _, output := range []string{"", "  \n", limit, limit[:len(limit)-1]} {
		rep := d58RunWith(t, map[string]map[string]string{"composer": nil}, nil, map[string]string{"/home/u/.composer/config.json": "{}"}, nil, func(o *Options) {
			o.RunToolFn = func(bin string, env []string, args ...string) (string, bool) {
				if slices.Contains(args, "--version") {
					return "Composer version 2.11.4\n", true
				}
				return output, true
			}
		})
		if len(output) == probe.ToolOutputLimit-1 {
			for _, gate := range []string{"composer config in effect", "composer plugin execution blocked"} {
				if row := findRow(t, rep, gate); row.Status != StatusOK {
					t.Errorf("complete reply of %d bytes got %+v", len(output), row)
				}
			}
			continue
		}
		if row := findRow(t, rep, "composer config in effect"); row.Status != StatusGAP {
			t.Errorf("incomplete reply of %d bytes got %+v", len(output), row)
		}
		for _, row := range rep.Rows {
			if strings.HasPrefix(row.Protection, "composer ") && row.Status == StatusOK {
				t.Errorf("unconfirmed setting got %+v", row)
			}
		}
	}
}

func TestComposerAdjacentConfig(t *testing.T) {
	testfs.RequireRoot(t)
	const auth = "/home/u/.composer/auth.json"
	const cfg = "/home/u/.composer/config.json"
	for _, tc := range []struct {
		name, body string
		query      bool
	}{
		{"missing", "", true},
		{"normal", "{\"http-basic\":{\"private.invalid\":{\"username\":\"HiddenMarker\",\"password\":\"HiddenMarker\"}}}", true},
		{"empty group", "{\"policy\":{\"abandoned\":{}}}", false},
		{"exemption", "{\"audit\":{\"ignore-abandoned\":[\"*\"]}}", false},
		{"plugin rule", "{\"allow-plugins\":true}", false},
		{"malformed", "HiddenMarker", false},
		{"large", strings.Repeat(" ", maxConfigBytes) + "{}", false},
		{"directory", "", false},
		{"link loop", "", false},
		{"empty list", "[]", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{cfg: "{\"config\":{\"audit\":{\"block-abandoned\":true}}}"}
			links := map[string]string{}
			if tc.name == "link loop" {
				links[auth] = "auth.json"
			} else if tc.body != "" {
				files[auth] = tc.body
			} else if tc.name == "directory" {
				files[auth+"/file"] = "HiddenMarker"
			}
			queried := false
			rep := d58RunWith(t, map[string]map[string]string{"composer": nil}, nil, files, links, func(o *Options) {
				o.RunToolFn = func(bin string, env []string, args ...string) (string, bool) {
					if slices.Contains(args, "--version") {
						return "Composer version 2.11.4\n", true
					}
					queried = true
					return "[audit.block-abandoned] true\n", true
				}
			})
			row := findRow(t, rep, "composer config in effect")
			if queried != tc.query || strings.Contains(d54Text(t, rep), "HiddenMarker") {
				t.Errorf("unexpected settings query or disclosure, queried=%t", queried)
			}
			if tc.query {
				if row.Status != StatusOK || findRow(t, rep, "composer audit blocking").Status != StatusOK {
					t.Error("ordinary authentication must preserve the settings check")
				}
			} else if row.Status != StatusGAP || !strings.Contains(row.Detail, "auth.json") {
				t.Errorf("unconfirmed settings got %+v", row)
			}
		})
	}
}
