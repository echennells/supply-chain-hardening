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
	PackageManager   string            `json:"packageManager"`
	Scripts          map[string]string `json:"scripts"`
	DependenciesMeta map[string]struct {
		Built bool `json:"built"`
	} `json:"dependenciesMeta"`
	Workspaces json.RawMessage `json:"workspaces"`
}

// Read package.json as data only. The closest packageManager takes precedence.
// Never put a user-controlled version, dependency name or script into a row.
func (c *runCtx) yarnProject(ver string) []string {
	const age = "yarn age gate"
	const scripts = "yarn lifecycle scripts blocked"
	files, skipped := c.walkUpFiles("package.json")
	var reasons []string
	pinned := false
	for _, f := range files {
		var m *yarnManifest
		if json.Unmarshal(f.data, &m) != nil || m == nil {
			skipped = append(skipped, f.path)
			continue
		}
		if !pinned && m.PackageManager != "" {
			pinned = true
			if val, ok := strings.CutPrefix(m.PackageManager, "yarn@"); ok {
				v, _, _ := strings.Cut(val, "+")
				if v != ver {
					msg := "project selects a different Yarn version; the queried version may not apply"
					grade := StatusWEAK
					if pin, err := policy.ParseVersion(v); err == nil && pin.Less(policy.MustVersion("4.10.0")) {
						msg = "project pins Yarn without native age support"
						grade = StatusGAP
					}
					c.limitGate(age, grade, msg)
					c.limitGate(scripts, StatusWEAK, "project selects a different Yarn version")
					reasons = append(reasons, "packageManager")
				}
			}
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
