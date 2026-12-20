//go:build linux || darwin

package verify

import (
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
)

// A neutral-directory probe establishes a default, not what a particular
// project will use. Narrow a positive answer without masking an existing GAP.
func (c *runCtx) limitGate(name, status, why string) {
	for i := range c.report.Rows {
		row := &c.report.Rows[i]
		if row.Protection != name || (row.Status != StatusOK && !(row.Status == StatusWEAK && status == StatusGAP)) {
			continue
		}
		row.Status = status
		row.Detail = sanitizeText(why + "; " + row.Detail)
		if status == StatusGAP {
			c.report.meta[i].class = ClassConfig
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
	dir            string
	PackageManager string `json:"packageManager"`
	DevEngines     struct {
		PackageManager *struct{ Name, Version string } `json:"packageManager"`
	} `json:"devEngines"`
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
	for depth := 0; depth < 64; depth++ {
		data, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, filepath.Join(dir, "package.json"), maxConfigBytes)
		var m *yarnManifest
		switch {
		case isNotExist(err):
		case err != nil || json.Unmarshal(data, &m) != nil || m == nil:
			uncertain = true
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
				pin = m.PackageManager
				if pin != "" {
					selecting = false
				} else if dev := m.DevEngines.PackageManager; shim && dev != nil {
					pin = dev.Name + "@" + dev.Version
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
	tool, ok := c.shellFile(c.checkedTools["yarn"], 0)
	shim := ok && corepackShim(tool.Path)
	files, pin, uncertain := c.yarnManifests(shim, shim && c.env["COREPACK_ENABLE_PROJECT_SPEC"] == "0")
	var reasons []string
	if val, yarn := strings.CutPrefix(pin, "yarn@"); yarn {
		v, _, _ := strings.Cut(val, "+")
		if v != ver {
			msg := "project declares a different Yarn version; the queried version may not apply"
			grade := StatusWEAK
			if pv, err := policy.ParseVersion(v); shim && err == nil && len(pv) == 3 && pv.Less(policy.MustVersion("4.10.0")) {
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
