//go:build linux || darwin || windows

package verify

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// invMustList: each name verify's code acts on, by its lists (the redirect
// row's redirectEnvVars) or by a rule of its own (tmpdirMoved's TMPDIR, TMP
// and TEMP, proxyEnvName's proxies, pnpmRemoteCacheName, the VIRTUALENV_,
// <PKG>_PREBUILD and GEM_REQUIREMENT_ names, PIP_FIND_LINKS), with the
// tools and versions whose inventory lists it under that exact entry name
// ("tool v1,v2; tool v3"). Written out, not derived, so that an entry
// removed from a tool's inventory at a version fails the test (ZFU2h-3,
// round 63.1): a name may be named for a tool only if that tool's inventory
// says it reads it there.
var invMustList = map[string]string{
	"PIP_CONFIG_FILE":                        "pip 24.3.1,25.3,26.3.1; poetry 2.5.3",
	"UV_CONFIG_FILE":                         "uv 0.13.15",
	"BUNFIG_TOML":                            "bun 1.4.5",
	"BUNDLE_USER_CONFIG":                     "bundler 4.1.2",
	"BUNDLE_APP_CONFIG":                      "bundler 4.1.2",
	"POETRY_CONFIG_DIR":                      "poetry 2.5.3",
	"GOENV":                                  "go 1.25.14",
	"NODE_OPTIONS":                           "npm 10.9.9,11.21.3; pnpm 10.34.10,11.29.1,12.29.0; yarn 1.22.22,4.19.0; corepack 0.36.0",
	"PYTHONPATH":                             "npm 10.9.9,11.21.3; pnpm 10.34.10,11.29.1,12.29.0; pip 24.3.1,25.3,26.3.1; uv 0.13.15; poetry 2.5.3",
	"PYTHONUSERBASE":                         "pip 24.3.1,25.3,26.3.1; poetry 2.5.3",
	"PYTHONHOME":                             "pip 24.3.1,25.3,26.3.1; uv 0.13.15; poetry 2.5.3",
	"RUBYOPT":                                "bundler 4.1.2; ruby 3.2.3,3.4.13",
	"RUBYLIB":                                "bundler 4.1.2; ruby 3.2.3,3.4.13",
	"PHP_INI_SCAN_DIR":                       "composer 2.11.4",
	"PHPRC":                                  "composer 2.11.4",
	"RUSTUP_TOOLCHAIN":                       "pnpm 12.29.0; cargo 1.100.1; rustup 1.29.3",
	"RUSTUP_HOME":                            "pnpm 12.29.0; cargo 1.100.1; rustup 1.29.3",
	"BUN_OPTIONS":                            "bun 1.4.5",
	"CARGO_HOME":                             "pnpm 12.29.0; cargo 1.100.1; cargo-cooldown 0.4.2; rustup 1.29.3",
	"RUSTC_WRAPPER":                          "cargo 1.100.1",
	"COMPOSER_HOME":                          "composer 2.11.4",
	"COMPOSER_ALLOW_SUPERUSER":               "composer 2.11.4",
	"GOCACHEPROG":                            "go 1.25.14",
	"GOAUTH":                                 "go 1.25.14",
	"BUNDLER_SETUP":                          "bundler 4.1.2; rubygems 3.4.20,3.6.9",
	"PHP_BINARY":                             "composer 2.11.4",
	"RUBYGEMS_GEMDEPS":                       "rubygems 3.4.20,3.6.9",
	"GEMRC":                                  "bundler 4.1.2; rubygems 3.4.20,3.6.9",
	"COMPOSER_ORIGINAL_INIS":                 "composer 2.11.4",
	"PYTHONPYCACHEPREFIX":                    "pip 24.3.1,25.3,26.3.1; poetry 2.5.3",
	"PYTHONPLATLIBDIR":                       "pip 24.3.1,25.3,26.3.1; poetry 2.5.3",
	"PYTHON_KEYRING_BACKEND":                 "pip 24.3.1,25.3,26.3.1; poetry 2.5.3",
	"VIRTUALENV_OVERRIDE_APP_DATA":           "poetry 2.5.3",
	"VIRTUALENV_CONFIG_FILE":                 "poetry 2.5.3",
	"RUSTC":                                  "cargo 1.100.1",
	"RUSTC_WORKSPACE_WRAPPER":                "cargo 1.100.1",
	"RUSTUP_OVERRIDE_UNIX_FALLBACK_SETTINGS": "rustup 1.29.3",
	"DEBIAN_RUBY_STANDALONE":                 "rubygems 3.4.20",
	"NODE_EXTRA_CA_CERTS":                    "pnpm 10.34.10,11.29.1,12.29.0; corepack 0.36.0; bun 1.4.5",
	"NODE_TLS_REJECT_UNAUTHORIZED":           "npm 10.9.9,11.21.3; pnpm 10.34.10,11.29.1; yarn 4.19.0; corepack 0.36.0; bun 1.4.5",
	"SSL_CERT_FILE":                          "pnpm 12.29.0; bun 1.4.5; pip 24.3.1,25.3,26.3.1; uv 0.13.15; poetry 2.5.3; go 1.25.14; cargo 1.100.1; rustup 1.29.3; bundler 4.1.2; ruby 3.2.3,3.4.13; composer 2.11.4",
	"SSL_CERT_DIR":                           "pnpm 12.29.0; bun 1.4.5; pip 24.3.1,25.3,26.3.1; uv 0.13.15; poetry 2.5.3; go 1.25.14; cargo 1.100.1; bundler 4.1.2; ruby 3.2.3,3.4.13; composer 2.11.4",
	"REQUESTS_CA_BUNDLE":                     "pip 24.3.1,25.3,26.3.1; poetry 2.5.3",
	"CURL_CA_BUNDLE":                         "pip 24.3.1,25.3,26.3.1; poetry 2.5.3",
	"NODE_USE_SYSTEM_CA":                     "bun 1.4.5",
	"OPENSSL_CONF":                           "cargo 1.100.1",
	"_PIP_STANDALONE_CERT":                   "pip 24.3.1",
	"NODE_COMPILE_CACHE":                     "npm 10.9.9,11.21.3; pnpm 10.34.10,11.29.1; corepack 0.36.0; bun 1.4.5; yarn 1.22.22,4.19.0",
	"V8_COMPILE_CACHE_CACHE_DIR":             "corepack 0.36.0",
	"PYTHONWARNINGS":                         "pip 24.3.1,25.3,26.3.1; poetry 2.5.3",
	"GEM_HOME":                               "bundler 4.1.2; rubygems 3.4.20,3.6.9",
	"GEM_PATH":                               "bundler 4.1.2; rubygems 3.4.20,3.6.9",
	"DEBIAN_DISABLE_RUBYGEMS_INTEGRATION":    "rubygems 3.4.20",
	"NODE_USE_ENV_PROXY":                     "corepack 0.36.0",
	"PYTHONEXECUTABLE":                       "pip 24.3.1,25.3,26.3.1; uv 0.13.15; poetry 2.5.3",
	"__PYVENV_LAUNCHER__":                    "pip 24.3.1,25.3,26.3.1; uv 0.13.15; poetry 2.5.3",
	"TMPDIR":                                 "npm 10.9.9,11.21.3; pnpm 12.29.0; yarn 1.22.22,4.19.0; corepack 0.36.0; bun 1.4.5; pip 24.3.1,25.3,26.3.1; uv 0.13.15; poetry 2.5.3; go 1.25.14; composer 2.11.4",
	"TMP":                                    "npm 10.9.9,11.21.3; yarn 1.22.22; bun 1.4.5",
	"TEMP":                                   "npm 10.9.9,11.21.3; yarn 1.22.22; bun 1.4.5",
	"https_proxy":                            "npm 10.9.9,11.21.3; pnpm 10.34.10,11.29.1,12.29.0; yarn 1.22.22,4.19.0; bun 1.4.5; uv 0.13.15; go 1.25.14; cargo 1.100.1; rubygems 3.4.20,3.6.9; composer 2.11.4",
	"HTTPS_PROXY":                            "npm 10.9.9,11.21.3; pnpm 10.34.10,11.29.1,12.29.0; yarn 1.22.22; corepack 0.36.0; bun 1.4.5; uv 0.13.15; go 1.25.14; cargo 1.100.1; rustup 1.29.3; rubygems 3.4.20,3.6.9; composer 2.11.4",
	"http_proxy":                             "npm 10.9.9,11.21.3; pnpm 10.34.10,11.29.1,12.29.0; yarn 1.22.22,4.19.0; bun 1.4.5; uv 0.13.15; go 1.25.14; cargo 1.100.1; rustup 1.29.3; rubygems 3.4.20,3.6.9; composer 2.11.4",
	"HTTP_PROXY":                             "npm 10.9.9,11.21.3; pnpm 10.34.10,11.29.1,12.29.0; yarn 1.22.22; corepack 0.36.0; bun 1.4.5; uv 0.13.15; go 1.25.14; cargo 1.100.1; rubygems 3.4.20,3.6.9; composer 2.11.4",
	"all_proxy":                              "bun 1.4.5; uv 0.13.15",
	"ALL_PROXY":                              "bun 1.4.5; uv 0.13.15",
	"proxy":                                  "npm 10.9.9,11.21.3; pnpm 10.34.10,11.29.1,12.29.0; yarn 4.19.0",
	"VIRTUALENV_<OPTION>":                    "poetry 2.5.3",
	"<PKG>_PREBUILD":                         "pnpm 11.29.1",
	"GEM_REQUIREMENT_<NAME>":                 "rubygems 3.4.20,3.6.9",
	"PIP_FIND_LINKS":                         "pip 24.3.1,25.3,26.3.1",
	"PNPM_SIDE_EFFECTS_CACHE_REMOTE_TRUSTED_KEYS":          "pnpm 11.29.1,12.29.0",
	"PNPM_REMOTE_SIDE_EFFECTS_CACHE_TRUSTED_KEYS":          "pnpm 11.29.1,12.29.0",
	"PNPM_SIDE_EFFECTS_CACHE_REMOTE_BUILDER_ID":            "pnpm 11.29.1,12.29.0",
	"PNPM_SIDE_EFFECTS_CACHE_REMOTE_IMAGE_DIGEST":          "pnpm 11.29.1,12.29.0",
	"PNPM_SIDE_EFFECTS_CACHE_REMOTE_ARCHITECTURE_BASELINE": "pnpm 11.29.1,12.29.0",
	"PNPM_SIDE_EFFECTS_CACHE_REMOTE_BUILD_ENV":             "pnpm 11.29.1,12.29.0",
	"PNPM_REMOTE_SIDE_EFFECTS_CACHE_BUILDER_ID":            "pnpm 11.29.1,12.29.0",
	"PNPM_REMOTE_SIDE_EFFECTS_CACHE_IMAGE_DIGEST":          "pnpm 11.29.1,12.29.0",
	"PNPM_REMOTE_SIDE_EFFECTS_CACHE_ARCHITECTURE_BASELINE": "pnpm 11.29.1,12.29.0",
	"PNPM_REMOTE_SIDE_EFFECTS_CACHE_BUILD_ENV":             "pnpm 11.29.1,12.29.0",
	"PNPM_SIDE_EFFECTS_CACHE_REMOTE_PUBLISH":               "pnpm 11.29.1,12.29.0",
	"PNPM_SIDE_EFFECTS_CACHE_REMOTE_KEY_ID":                "pnpm 11.29.1,12.29.0",
	"PNPM_SIDE_EFFECTS_CACHE_REMOTE_PRIVATE_KEY":           "pnpm 11.29.1,12.29.0",
	"PNPM_REMOTE_SIDE_EFFECTS_CACHE_PUBLISH":               "pnpm 11.29.1,12.29.0",
	"PNPM_REMOTE_SIDE_EFFECTS_CACHE_KEY_ID":                "pnpm 11.29.1,12.29.0",
	"PNPM_REMOTE_SIDE_EFFECTS_CACHE_PRIVATE_KEY":           "pnpm 11.29.1,12.29.0",
	"PNPM_REMOTE_CACHE_URL":                                "pnpm 12.29.0",
	"PNPM_REMOTE_CACHE_TEAM":                               "pnpm 12.29.0",
	"PNPM_REMOTE_CACHE_ORG":                                "pnpm 12.29.0",
	"PNPM_REMOTE_CACHE_TRUSTED_KEYS":                       "pnpm 12.29.0",
	"PNPM_REMOTE_CACHE_PRIVATE_KEY":                        "pnpm 12.29.0",
	"PNPM_REMOTE_CACHE_KEY_ID":                             "pnpm 12.29.0",
	"PNPM_REMOTE_CACHE_BUILDER_ID":                         "pnpm 12.29.0",
	"PNPM_REMOTE_CACHE_PUBLISH":                            "pnpm 12.29.0",
	"PNPM_REMOTE_CACHE_IMAGE_DIGEST":                       "pnpm 12.29.0",
	"PNPM_REMOTE_CACHE_ARCHITECTURE_BASELINE":              "pnpm 12.29.0",
	"PNPM_REMOTE_CACHE_BUILD_ENV":                          "pnpm 12.29.0",
}

// ZFU2h-3: the listing check by tool and by version. Every entry of
// invMustList is in its tool's inventory, under that name, for each version
// given; every redirect-list name and code-switch spelling has a line; and
// each rule of verify's that names variables has at least one. CONTROL: on
// 4645c54 the test does not exist; the mutants L1-L5 (an entry deleted)
// each fail it (round 63.1 notes).
func TestD631_InventoryListsWhatTheCodeActsOn(t *testing.T) {
	invs := map[string]toolInventory{}
	for _, inv := range envInventory {
		invs[inv.tool] = inv
	}
	for name, spec := range invMustList {
		for _, part := range strings.Split(spec, "; ") {
			tool, vers, _ := strings.Cut(part, " ")
			inv, ok := invs[tool]
			if !ok {
				t.Errorf("%s: no inventory for %s", name, tool)
				continue
			}
			for _, v := range strings.Split(vers, ",") {
				if !strings.Contains(inv.versions, v) {
					t.Errorf("%s: %s has no version %s", name, tool, v)
				}
				if !slices.ContainsFunc(inv.entries, func(e invEntry) bool {
					return e.name == name && (e.ver == "" || strings.Contains(e.ver, v))
				}) {
					t.Errorf("%s is in no entry of %s %s's inventory", name, tool, v)
				}
			}
		}
	}
	for _, n := range redirectEnvVars {
		if invMustList[n] == "" {
			t.Errorf("%s is on the redirect row's list and not in invMustList", n)
		}
	}
	for _, rule := range []func(string) bool{
		func(n string) bool { return n == "TMPDIR" || n == "TMP" || n == "TEMP" },
		proxyEnvName, pnpmRemoteCacheName,
		func(n string) bool { return strings.HasPrefix(n, "VIRTUALENV_") },
		func(n string) bool { return strings.HasSuffix(n, "_PREBUILD") },
		func(n string) bool { return strings.HasPrefix(n, "GEM_REQUIREMENT_") },
	} {
		if !slices.ContainsFunc(slices.Collect(maps.Keys(invMustList)), func(n string) bool {
			return rule(strings.NewReplacer("<OPTION>", "QQ", "<PKG>", "QQ", "<NAME>", "QQ").Replace(n))
		}) {
			t.Errorf("a rule of verify's names variables and invMustList has none of them")
		}
	}
	for _, n := range []string{"https_proxy", "HTTPS_PROXY", "NODE_COMPILE_CACHE", "PIP_FIND_LINKS"} {
		if invMustList[n] == "" {
			t.Errorf("%s: not in invMustList", n)
		}
	}
}
