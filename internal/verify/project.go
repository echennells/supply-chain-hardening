//go:build linux || darwin

package verify

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
)

// A neutral-directory probe establishes a default. Keep each additional
// reason once, even if an earlier assessment already limits the grade.
// A warning cannot displace a definite gap or change its class.
// StatusOK adds context about an inactive setting without changing a grade.
func (c *runCtx) limitGate(name, status, why string) {
	why = sanitizeText(why)
	for i := range c.report.Rows {
		row := &c.report.Rows[i]
		if row.Protection != name || row.Status == StatusNA {
			continue
		}
		meta := &c.report.meta[i]
		hadGap := row.Status == StatusGAP
		if status == StatusGAP && !hadGap {
			row.Status = StatusGAP
			meta.class = ClassConfig
		} else if row.Status == StatusOK && status != StatusOK {
			row.Status = StatusWEAK
		}
		if why == "" || why == row.Detail || slices.Contains(meta.limits, why) {
			continue
		}
		meta.limits = append(meta.limits, why)
		switch {
		case row.Detail == "":
			row.Detail = why
		case hadGap || status == StatusOK:
			row.Detail += "; " + why
		default:
			row.Detail = why + "; " + row.Detail
		}
	}
}

func (c *runCtx) projectRegistry(tool string, keys []string, unknown bool) {
	for _, k := range keys {
		switch k {
		case "registry", "@<scope>:registry", "registries", "namedRegistries", "registriesByScope", "npmRegistryServer", "npmScopes":
			c.limitGate(tool+" age gate", StatusWEAK, "project selects a registry or scoped settings; release metadata cannot be confirmed")
			return
		}
	}
	if unknown {
		c.limitGate(tool+" age gate", StatusWEAK, "project registry and age policy could not be confirmed")
	}
}

type yarnManifest struct {
	dir              string
	PackageManager   json.RawMessage   `json:"packageManager"`
	DevEngines       json.RawMessage   `json:"devEngines"`
	Scripts          map[string]string `json:"scripts"`
	DependenciesMeta map[string]struct {
		Built bool `json:"built"`
	} `json:"dependenciesMeta"`
	Workspaces json.RawMessage `json:"workspaces"`
}

// Yarn stops at yarn.lock. Corepack searches independently for the closest
// packageManager. Without one, it considers devEngines in the last manifest
// it read. HOME may itself be a project. Never read the contents of a lock.
func (c *runCtx) yarnManifests(shim, disabled bool) (projects []yarnManifest, pin string, uncertain bool) {
	dir := probe.CleanAbsEnv(c.opts.WorkDir)
	if c.skipWorkdir || c.isRoot || dir == "" {
		return
	}
	workspace, selecting := true, !disabled
	var fallback json.RawMessage
	for depth := 0; depth < 64; depth++ {
		data, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, filepath.Join(dir, "package.json"), maxConfigBytes)
		var m *yarnManifest
		switch {
		case isNotExist(err):
		case err != nil || json.Unmarshal(data, &m) != nil || m == nil:
			uncertain = true
			if workspace {
				// Preserve its position. A readable intermediate manifest
				// must not become either the root or the active package.
				projects = append(projects, yarnManifest{dir: dir})
			}
			if selecting {
				// A more distant pin cannot resolve an unreadable nearer one.
				pin, selecting = "", false
			}
		default:
			if workspace {
				m.dir = dir
				projects = append(projects, *m)
			}
			if selecting {
				pin, fallback = "", m.DevEngines
				if len(m.PackageManager) > 0 && json.Unmarshal(m.PackageManager, &pin) != nil {
					selecting, uncertain = false, true
				} else if pin != "" {
					selecting = false
				}
			}
		}
		if workspace {
			h, err := c.opts.Resolver.OpenFile(filepath.Join(dir, "yarn.lock"), c.opts.Policy)
			if err == nil {
				h.Close()
				workspace = false
			} else if !isNotExist(err) {
				workspace, uncertain = false, true
			}
		}
		if dir == "/" || !workspace && !(shim && selecting) {
			if shim && selecting && len(fallback) > 0 {
				var dev struct {
					PackageManager *struct{ Name, Version string } `json:"packageManager"`
				}
				if json.Unmarshal(fallback, &dev) != nil {
					uncertain = true
				} else if v := dev.PackageManager; v != nil {
					pin = v.Name + "@" + v.Version
				}
			}
			return
		}
		dir = filepath.Dir(dir)
	}
	if selecting {
		pin = ""
	}
	return projects, pin, true
}

// A directory between the active package and its root might just be a
// container. Only claim membership for explicit entries. Other workspace
// declarations already leave the script check unconfirmed.
func (root yarnManifest) declares(dir string) bool {
	var names []string
	if json.Unmarshal(root.Workspaces, &names) != nil {
		var obj struct {
			Packages []string `json:"packages"`
		}
		if json.Unmarshal(root.Workspaces, &obj) != nil {
			return false
		}
		names = obj.Packages
	}
	declared := false
	for _, name := range names {
		if strings.HasPrefix(name, "!") {
			return false
		}
		if filepath.Join(root.dir, name) == dir {
			declared = true
		}
	}
	return declared
}

func (c *runCtx) yarnProject(ver string) []string {
	const age = "yarn age gate"
	const scripts = "yarn lifecycle scripts blocked"
	shim := c.yarnCorepack
	files, pin, uncertain := c.yarnManifests(shim, shim && c.env["COREPACK_ENABLE_PROJECT_SPEC"] == "0")
	var reasons []string
	if val, yarn := strings.CutPrefix(pin, "yarn@"); yarn {
		v, _, _ := strings.Cut(val, "+")
		if v != ver {
			msg := "project declares a different Yarn version; the queried version may not apply"
			grade := StatusWEAK
			if pv, err := policy.ParseVersion(v); c.yarnShimActive && err == nil && len(pv) == 3 && pv.Less(policy.MustVersion("4.10.0")) {
				msg = "Corepack selects Yarn without native age support"
				grade = StatusGAP
			}
			c.limitGate(age, grade, msg)
			c.limitGate(scripts, StatusWEAK, "project declares a different Yarn version")
			reasons = append(reasons, "packageManager")
		}
	}
	for i, m := range files {
		if i > 0 && i < len(files)-1 && !files[len(files)-1].declares(m.dir) {
			c.limitGate(scripts, StatusWEAK, "workspace membership could not be confirmed")
			reasons = append(reasons, "unconfirmed workspace")
			continue
		}
		for _, event := range []string{"preinstall", "install", "postinstall"} {
			if strings.TrimSpace(m.Scripts[event]) != "" {
				c.limitGate(scripts, StatusGAP, "project lifecycle scripts are outside Yarn's default dependency restriction")
				reasons = append(reasons, "workspace lifecycle script")
				break
			}
		}
		for _, dep := range m.DependenciesMeta {
			if dep.Built {
				c.limitGate(scripts, StatusGAP, "project explicitly permits dependency builds")
				reasons = append(reasons, "dependenciesMeta.built")
				break
			}
		}
		if len(m.Workspaces) > 0 {
			c.limitGate(scripts, StatusWEAK, "other workspace manifests were not inspected")
			reasons = append(reasons, "workspaces")
		}
	}
	if uncertain {
		for _, name := range []string{age, scripts} {
			c.limitGate(name, StatusWEAK, "project manifest could not be checked")
		}
		reasons = append(reasons, "unreadable or invalid package.json")
	}
	return reasons
}
