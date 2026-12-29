// Command settings stands in for sch in the offline tests on Windows, where
// sch does not run yet. "apply" writes the settings that sch would write for the
// one tool named in SCH_TOOL and SCH_VERSION, at the places Windows tools read.
// "verify" measures nothing: it repeats SCH_STATUS.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/gemrc"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
)

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	}
}

func main() {
	tool, version := os.Getenv("SCH_TOOL"), os.Getenv("SCH_VERSION")
	if os.Args[1] == "verify" {
		type row struct {
			Protection string `json:"protection"`
			Status     string `json:"status"`
		}
		var rows []row
		for _, p := range []string{"npm age gate", "pnpm age gate", "yarn age gate", "yarn hardening", "bun install age gate",
			"deno publish-age gate", "pip native age gate", "uv age gate", "poetry publish-age gate", "bundler publish-age gate"} {
			rows = append(rows, row{p, os.Getenv("SCH_STATUS")})
		}
		rows = append(rows, row{"bun runtime auto-install blocked", "GAP"}, row{"bunx fetch-and-execute blocked", "GAP"})
		fail(json.NewEncoder(os.Stdout).Encode(map[string]any{"rows": rows}))
		return
	}
	s := render.Defaults()
	s.Decisions.NpmIgnoreExtension, s.Decisions.ToolApprovals, s.Decisions.CargoWait = true, true, true
	s.PipOnlyBinary, s.UVNoBuild = false, false
	for _, a := range os.Args[2:] {
		if h, ok := strings.CutPrefix(a, "--release-age-hours="); ok {
			n, err := strconv.Atoi(h)
			fail(err)
			s.ReleaseAgeHours = n
		} else if a == "--block-source-builds" {
			s.PipOnlyBinary, s.UVNoBuild = true, true
		} else if a != "--home-only" {
			fail(fmt.Errorf("unknown option %s", a))
		}
	}
	f := render.Facts{Now: time.Now().UTC()}
	if version != "" {
		v := policy.MustVersion(version)
		switch tool {
		case "npm":
			f.NpmVersions = []policy.Version{v}
		case "pnpm":
			f.Pnpm = &v
		case "yarn":
			f.Yarn = &v
		case "bun":
			f.Bun = &v
		case "composer":
			f.Composer = &v
		}
		s.Decisions.UVRelative = tool == "uv" && !v.Less(policy.MustVersion("0.9.17"))
		s.Decisions.PipRelative = tool == "pip" && !strings.HasPrefix(version, "26.0")
	}
	files, err := render.Render(s, f)
	fail(err)
	home, roaming, local := os.Getenv("USERPROFILE"), os.Getenv("APPDATA"), os.Getenv("LOCALAPPDATA")
	places := map[string]string{
		render.NpmrcSettings: filepath.Join(home, ".npmrc"),
		render.PoetryConfig:  filepath.Join(roaming, "pypoetry", "config.toml"),
		render.CargoCooldown: filepath.Join(home, ".cargo", "cooldown.toml"),
		render.GradleInit:    filepath.Join(home, ".gradle", "init.d", "supply-chain-security.gradle"),
	}
	for kind, path := range map[selfcheck.Kind]string{
		selfcheck.PnpmYAML: filepath.Join(local, "pnpm", "config", "config.yaml"),
		selfcheck.PnpmRC:   filepath.Join(local, "pnpm", "config", "rc"),
		selfcheck.Yarn:     filepath.Join(home, ".yarnrc.yml"),
		selfcheck.Pip:      filepath.Join(roaming, "pip", "pip.ini"),
		selfcheck.UV:       filepath.Join(roaming, "uv", "uv.toml"),
		selfcheck.Bun:      filepath.Join(home, ".bunfig.toml"),
		selfcheck.Bundler:  filepath.Join(home, ".bundle", "config"),
		selfcheck.Cargo:    filepath.Join(home, ".cargo", "config.toml"),
		selfcheck.Maven:    filepath.Join(home, ".m2", "settings.xml"),
		selfcheck.NuGet:    filepath.Join(roaming, "NuGet", "NuGet.Config"),
		selfcheck.Composer: filepath.Join(roaming, "Composer", "config.json"),
	} {
		places[render.UserPrefix+string(kind)] = path
	}
	out := map[string][]byte{filepath.Join(home, ".gemrc"): gemrc.File(policy.BundlerCooldownDays(s.ReleaseAgeHours))}
	for _, r := range files {
		if p := places[r.Name]; p != "" {
			out[p] = r.Data
			delete(places, r.Name)
		}
	}
	if len(places) != 0 {
		fail(fmt.Errorf("not rendered: %v", places))
	}
	goenv, err := render.GoEnv(s)
	fail(err)
	out[filepath.Join(roaming, "go", "env")] = goenv
	for p, data := range out {
		if only := os.Getenv("SCH_ONLY"); only != "" && !strings.Contains(p, only) {
			continue
		}
		fail(os.MkdirAll(filepath.Dir(p), 0o755))
		fail(os.WriteFile(p, data, 0o644))
	}
}
