//go:build linux || darwin || windows

package verify

import (
	"encoding/json"
	"errors"
	"io/fs"
	filepath "path"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/probe"
)

// Measured with global installs on 11.29.1 and 12.29.0. Even config get
// --global can return the local wait. Warn separately about global
// overrides, without awarding an OK or changing the local result.
func (c *runCtx) pnpmGlobalAge(config []byte, dynamic bool, query func(string) (string, bool)) (reason, evidence string) {
	const unknown = "could not confirm the waiting period for global pnpm installs"
	const override = "global pnpm installs can use different waiting period settings"
	if config == nil && dynamic {
		return unknown, EvidencePresent
	}
	keys := []string{"minimumReleaseAge", "minimumReleaseAgeStrict", "minimumReleaseAgeExclude", "minimumReleaseAgeIgnoreMissingTime"}
	dir, _ := pnpmHomeDir(c.env, c.opts.Home)
	text := pnpmKey(string(config))
	if pnpmFrom12(c) {
		// Version 12 can open the versioned workspace too, but it uses the
		// outer workspace and the globalPackagesConfig section for the wait.
		if strings.Contains(text, "globalpackagesconfig") {
			// The query has neither the session's variables nor its
			// PNPM_CONFIG_HOME. Its fallback can describe another file.
			child, _ := pnpmConfigDir(map[string]string{"XDG_CONFIG_HOME": probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"])}, c.opts.Home)
			session, _ := pnpmConfigDir(c.env, c.opts.Home)
			if dynamic || child != session {
				return unknown, EvidencePresent
			}
			for _, key := range keys {
				k := pnpmKey(key)
				if c.pnpmSessionCovers(k) {
					continue
				}
				v, ok := query("globalPackagesConfig." + key)
				if !ok {
					return unknown, EvidencePresent
				}
				if v != "" && !c.pnpmAgeOK(k, v) {
					return override, EvidenceParsed
				}
			}
		}
	} else {
		name, conflict := c.pnpmSessionKey("pnpm_config_global_dir")
		if conflict {
			return unknown, EvidencePresent
		}
		root := c.env[name]
		if root == "" && strings.Contains(text, "globaldir") {
			if dynamic {
				return unknown, EvidencePresent
			}
			raw, ok := query("global-dir")
			if !ok || (raw != "" && json.Unmarshal([]byte(raw), &root) != nil) {
				return unknown, EvidencePresent
			}
		}
		if root == "" {
			root = filepath.Join(dir, "global")
		}
		if probe.CleanAbsEnv(root) != root || !within(root, c.opts.Home) {
			return unknown, EvidencePresent
		}
		dir = filepath.Join(root, "v11")
	}
	if probe.CleanAbsEnv(dir) != dir || !within(dir, c.opts.Home) {
		return unknown, EvidencePresent
	}
	data, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, filepath.Join(dir, "pnpm-workspace.yaml"), maxConfigBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return "", ""
	}
	if err != nil {
		return unknown, EvidencePresent
	}
	names, uncertain := scanYAMLOrRCKeys(data, append(keys, "minimum-release-age", "minimum-release-age-strict", "minimum-release-age-exclude", "minimum-release-age-ignore-missing-time"))
	if uncertain {
		body := pnpmKey(string(data))
		if strings.Contains(body, "minimumreleaseage") && (strings.Contains(body, "minimumreleaseageignoremissingtime") ||
			!c.pnpmSessionCovers("minimumreleaseage") || !c.pnpmSessionCovers("minimumreleaseagestrict") || !c.pnpmSessionCovers("minimumreleaseageexclude")) {
			return unknown, EvidencePresent
		}
	}
	for _, name := range names {
		k := pnpmKey(name)
		if !c.pnpmSessionCovers(k) && !pnpmFileSatisfies(data, false, k, func(v string) bool { return c.pnpmAgeOK(k, v) }) {
			return override, EvidencePresent
		}
	}
	return "", ""
}
