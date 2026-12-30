//go:build linux || darwin || windows

package verify

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFileOtherRegistry(t *testing.T) {
	for body, want := range map[string]bool{
		"":                                            false,
		"registry=https://registry.npmjs.org/":        false,
		"registry=https://registry.yarnpkg.com":       false,
		"registry=https://example.invalid/npm/":       true,
		"  registry = \"https://example.invalid/\"\n": true,
		"@demo:registry=https://example.invalid/":     true,
		"# registry=https://example.invalid/\n; registry=https://example.invalid/":                 false,
		"//example.invalid/:_authToken=x\nproxy=http://example.invalid:80":                         false,
		"registry: https://example.invalid/":                                                       true,
		"registries: {default: \"https://example.invalid/npm/\"}":                                  true,
		"registries: {\"@demo\": \"https://example.invalid/npm/\"}":                                true,
		"registries:\n  default: https://registry.npmjs.org/\n  '@demo': https://example.invalid/": true,
		"registries:\n  default: https://registry.npmjs.org/\nhttps-proxy: http://example.invalid": false,
		"namedRegistries:\n  demo: https://example.invalid/":                                       true,
		"@demo:registry=${REG}":                                        true,
		"registry=${REG:-https://registry.npmjs.org/}":                 true,
		"registries:\n  '@demo': ${REG}":                               true,
		"//registry.npmjs.org/:_authToken=${TOKEN}\nregistry=\n":       false,
		"minimumReleaseAge: 2880 # registry: https://example.invalid/": false,
	} {
		if got := fileOtherRegistry([]byte(body)); got != want {
			t.Errorf("%q: %v", body, got)
		}
	}
}

func TestUVExempts(t *testing.T) {
	for body, want := range map[string]bool{
		"exclude-newer = '2 days'\n":                                                      false,
		"exclude-newer-package = { demo = false }\n":                                      true,
		"exclude-newer-package = {}\n":                                                    false,
		"[exclude-newer-package]\ndemo = '2100-01-01'\n":                                  true,
		"exclude-newer-package.demo = false\n":                                            true,
		"# exclude-newer-package = { demo = false }\n":                                    false,
		"[[index]]\nurl = 'https://example.invalid'\nexclude-newer = false\n":             true,
		"[[index]]\nurl = 'https://example.invalid'\n[pip]\nexclude-newer = '2 days'\n":   false,
		"index = [{url = 'https://example.invalid', exclude-newer = false}]\n":            true,
		"index = [\n  {url = 'https://example.invalid',\n   exclude-newer = false},\n]\n": true,
		"index = [\n  {url = 'https://example.invalid'},\n]\nexclude-newer = '2 days'\n":  false,
		"[[ index ]]\nurl = 'https://example.invalid'\nexclude-newer = false\n":           true,
	} {
		if got := uvExempts(body); got != want {
			t.Errorf("%q: %v", body, got)
		}
	}
}

func TestPoetryExempts(t *testing.T) {
	for body, want := range map[string]bool{
		"[solver]\nmin-release-age = 2\n":                                              false,
		"[solver]\nmin-release-age = 2\nmin-release-age-exclude = [\"demo\"]\n":        true,
		"[solver]\nmin-release-age = 2\nmin-release-age-exclude = []\n":                false,
		"[solver]\nmin-release-age = 2\nmin-release-age-exclude-source = [\"pypi\"]\n": true,
	} {
		if got := poetryExempts([]byte(body)); got != want {
			t.Errorf("%q: %v", body, got)
		}
	}
}

func TestUVFindLinks(t *testing.T) {
	for body, want := range map[string]bool{
		"find-links = [\"/srv/w\"]\n":                                true,
		"find-links = [ # wheels\n \"/srv/w\"]\n":                    true,
		"[pip]\nfind-links = [\"/srv/w\"]\n":                         true,
		"pip = { find-links = [\"/srv/w\"] }\n":                      true,
		"\"find-links\"=['/srv/w']\n":                                true,
		"pip.find-links = [\"/srv/w\"]\n":                            true,
		"find-links = [ ]\n":                                         false,
		"[[index]]\nurl = \"/srv/w\"\nformat = \"flat\"\n":           true,
		"index = [{ url = \"/srv/w\", format = 'flat' }]\n":          true,
		"[[index]]\nurl = \"https://x/flat\"\nformat = \"simple\"\n": false,
		"# find-links = [\"/srv/w\"]\n":                              false,
		"exclude-newer = \"2 days\"\n":                               false,
	} {
		if got := uvFindLinks(body); got != want {
			t.Errorf("%q: %v", body, got)
		}
	}
}

// pip lists where a folder of wheels is set. The rest of the index still waits.
func TestPipFindLinks(t *testing.T) {
	for line, want := range map[string]string{
		"":                                                    StatusOK,
		"global.find-links='/srv/zzv'\n":                      StatusWEAK,
		"install.find-links='/srv/zzv'\n":                     StatusWEAK,
		"download.find-links='/srv/zzv'\n":                    StatusWEAK,
		"global.find-links='file:///zzv'\n":                   StatusWEAK,
		"global.find-links='https://x/zzv'\n":                 StatusOK,
		"global.find-links='\\nhttps://x/zzv\\n/srv/zzv'\n":   StatusWEAK,
		"global.find-links='\\nhttps://x/zzv\\nHTTP://y/z'\n": StatusOK,
		"global.find-links=''\n":                              StatusOK,
		"list.find-links='/srv/zzv'\n":                        StatusOK,
	} {
		s := projectSession(t)
		const list = "-m pip config list --log /dev/null"
		s.tools["python3"][list] += line
		r, _ := d631Run(t, s)
		row := findRow(t, r, "pip native age gate")
		if row.Status != want || strings.Contains(row.Detail, pipFindLinksDoes) != (want == StatusWEAK) || strings.Contains(row.Detail, "zzv") {
			t.Errorf("%q: %+v", line, row)
		}
	}
}

// An exception in the account's own files lowers the row that it opens.
func TestOwnExceptions(t *testing.T) {
	pnpm := "/home/u/.config/pnpm/config.yaml"
	if goosDarwin {
		pnpm = "/home/u/Library/Preferences/pnpm/config.yaml"
	}
	for _, tc := range []struct{ name, row, file, body, why string }{
		{"pnpm registries", "pnpm age gate", pnpm, "minimumReleaseAge: 2880\nregistries: {default: 'https://example.invalid/'}\n", ownRegistry},
		{"pnpm scope", "pnpm age gate", "/home/u/.npmrc", "@demo:registry=https://example.invalid/\n", ownRegistry},
		{"pnpm variable", "pnpm age gate", strings.TrimSuffix(pnpm, "config.yaml") + "auth.ini", "@demo:registry=${REG}\n", ownRegistry},
		{"bundler mirror", "bundler publish-age gate", "/home/u/.bundle/config", "---\nBUNDLE_COOLDOWN: \"2\"\nBUNDLE_MIRROR__ALL: \"https://example.invalid/\"\n", ownRegistry},
		{"poetry", "poetry publish-age gate", testPoetryDir() + "/config.toml", "[solver]\nmin-release-age = 2\nmin-release-age-exclude = [\"demo\"]\n", ownExemption},
		{"uv", "uv age gate", "/home/u/.config/uv/uv.toml", "exclude-newer = \"2 days\"\nexclude-newer-package = { demo = false }\n", ownExemption},
		{"uv links", "uv age gate", "/home/u/.config/uv/uv.toml", "exclude-newer = \"2 days\"\nfind-links = [\"https://example.invalid/zzv\"]\n", "/home/u/.config/uv/uv.toml has find-links or a flat index. " + uvFindLinksDoes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			if s.tools[strings.Fields(tc.row)[0]] == nil && tc.name != "bundler mirror" {
				t.Skip("this tool needs root here")
			}
			s.files["/home/u/.gemrc"] = ":cooldown: 2\n"
			s.files[tc.file] = tc.body
			r, _ := d631Run(t, s)
			if row := findRow(t, r, tc.row); row.Status != StatusWEAK || !strings.HasPrefix(row.Detail, tc.why) {
				t.Errorf("%+v", row)
			}
			if tc.row != "pnpm age gate" {
				return
			}
			// This pnpm installs nothing without a date, so nothing is exempt.
			r, _ = d631Run(t, d631With(s, map[string]string{pnpmMissingTimeEnv: "false"}))
			if row := findRow(t, r, tc.row); strings.Contains(row.Detail, ownRegistry) {
				t.Errorf("%+v", row)
			}
			// Which of two spellings counts is not known.
			r, _ = d631Run(t, d631With(s, map[string]string{pnpmMissingTimeEnv: "false", strings.ToUpper(pnpmMissingTimeEnv): "true"}))
			if row := findRow(t, r, tc.row); !strings.Contains(row.Detail, ownRegistry) {
				t.Errorf("%+v", row)
			}
		})
	}
	t.Run("npm", func(t *testing.T) {
		for key, want := range map[string]string{"registry": StatusWEAK, "@demo:registry": StatusWEAK, "other": StatusOK} {
			s := projectSession(t)
			const list = "config list --json --logs-dir=/dev/null/x --logs-max=0"
			var cfg map[string]any
			if err := json.Unmarshal([]byte(s.tools["npm"][list]), &cfg); err != nil {
				t.Fatal(err)
			}
			cfg[key] = "https://example.invalid/"
			b, _ := json.Marshal(cfg)
			s.tools["npm"][list] = string(b)
			r, _ := d631Run(t, s)
			if row := findRow(t, r, "npm age gate"); row.Status != want || (want == StatusWEAK) != strings.HasPrefix(row.Detail, ownRegistry) || strings.Contains(row.Detail, "example.invalid") {
				t.Errorf("%s: %+v", key, row)
			}
		}
	})
}
