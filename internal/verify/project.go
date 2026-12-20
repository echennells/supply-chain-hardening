//go:build linux || darwin

package verify

import (
	"encoding/json"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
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
	Scripts          map[string]string `json:"scripts"`
	DependenciesMeta map[string]struct {
		Built bool `json:"built"`
	} `json:"dependenciesMeta"`
	Workspaces json.RawMessage `json:"workspaces"`
}

// Corepack can select a version above Yarn's project boundary. Only a
// recognized shim with project selection enabled establishes an active pin.
// A standalone executable or unknown wrapper may ignore a declaration.
func (c *runCtx) yarnPin(ver string, files []walkHit) string {
	tool, ok := c.shellFile(c.checkedTools["yarn"], 0)
	shim := ok && corepackShim(tool.Path)
	if shim {
		if c.env["COREPACK_ENABLE_PROJECT_SPEC"] == "0" {
			return ""
		}
		var skipped []string
		files, skipped = c.walkUpFiles("package.json")
		if len(skipped) > 0 {
			return "Corepack project selection could not be checked"
		}
	}
	for _, f := range files {
		var m *struct {
			PackageManager string `json:"packageManager"`
		}
		if json.Unmarshal(f.data, &m) != nil || m == nil {
			return "project version selection could not be checked"
		}
		if m.PackageManager == "" {
			continue
		}
		val, yarn := strings.CutPrefix(m.PackageManager, "yarn@")
		v, _, _ := strings.Cut(val, "+")
		if !yarn || v == ver {
			return ""
		}
		msg := "project declares a different Yarn version; the queried version may not apply"
		if pin, err := policy.ParseVersion(v); shim && err == nil && pin.Less(policy.MustVersion("4.10.0")) {
			c.limitGate("yarn age gate", StatusGAP, "Corepack selects Yarn without native age support")
		}
		return msg
	}
	return ""
}

// Yarn reads workspace declarations up to its nearest yarn.lock. Keep
// version selection and .yarnrc.yml inheritance separate from that search.
func (c *runCtx) yarnProject(ver string) []string {
	const age = "yarn age gate"
	const scripts = "yarn lifecycle scripts blocked"
	files, skipped := c.walkUpTo("yarn.lock", "package.json")
	var reasons []string
	if why := c.yarnPin(ver, files); why != "" {
		c.limitGate(age, StatusWEAK, why)
		c.limitGate(scripts, StatusWEAK, why)
		reasons = append(reasons, "packageManager")
	}
	for _, f := range files {
		var m *yarnManifest
		if json.Unmarshal(f.data, &m) != nil || m == nil {
			skipped = append(skipped, f.path)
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
	if len(skipped) > 0 {
		for _, name := range []string{age, scripts} {
			c.limitGate(name, StatusWEAK, "project manifest could not be checked")
		}
		reasons = append(reasons, "unreadable or invalid package.json")
	}
	return reasons
}
