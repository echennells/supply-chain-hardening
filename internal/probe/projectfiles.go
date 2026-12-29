//go:build linux || darwin || windows

package probe

import (
	"context"
	"errors"
	filepath "path"
	"strings"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// ProjectFile is a file of a project that can hold settings for the tools.
type ProjectFile struct {
	Path  string   `json:"path"`
	Tools []string `json:"tools"`

	Name string `json:"-"` // for people: below the working directory, or Path
}

type projectFile struct {
	names []string // spellings of one file
	tools []string
	own   bool // the file of that name in HOME is the person's own
}

// settingsFiles are the files of a project in which the covered tools look for
// settings. The files that nearly every project has come last.
var settingsFiles = []projectFile{
	{[]string{".npmrc"}, []string{"npm", "pnpm", "Yarn", "Bun", "Deno"}, true},
	{[]string{"pnpm-workspace.yaml"}, []string{"pnpm"}, false},
	{[]string{".pnpmfile.cjs"}, []string{"pnpm"}, false},
	{[]string{".pnpmfile.mjs"}, []string{"pnpm"}, false},
	{[]string{".yarnrc.yml"}, []string{"Yarn"}, true},
	{[]string{".yarnrc"}, []string{"Yarn"}, true},
	{[]string{".corepack.env"}, []string{"Corepack"}, false},
	{[]string{"bunfig.toml"}, []string{"Bun"}, false},
	{[]string{".env"}, []string{"Bun"}, false},
	{[]string{".env.local"}, []string{"Bun"}, false},
	{[]string{".env.production"}, []string{"Bun"}, false},
	{[]string{".env.production.local"}, []string{"Bun"}, false},
	{[]string{"deno.json"}, []string{"Deno"}, false},
	{[]string{"deno.jsonc"}, []string{"Deno"}, false},
	{[]string{"uv.toml"}, []string{"uv"}, false},
	{[]string{"poetry.toml"}, []string{"Poetry"}, false},
	{[]string{".bundle/config"}, []string{"Bundler"}, true},
	{[]string{".cargo/config.toml"}, []string{"Cargo"}, true},
	{[]string{".cargo/config"}, []string{"Cargo"}, true},
	{[]string{"cooldown.toml"}, []string{"cargo-cooldown"}, false},
	{[]string{"rust-toolchain.toml"}, []string{"Cargo"}, false},
	{[]string{"rust-toolchain"}, []string{"Cargo"}, false},
	{[]string{"pom.xml"}, []string{"Maven"}, false},
	{[]string{".mvn/maven.config"}, []string{"Maven"}, false},
	{[]string{".mvn/jvm.config"}, []string{"Maven"}, false},
	{[]string{".mvn/extensions.xml"}, []string{"Maven"}, false},
	{[]string{"gradle.properties"}, []string{"Gradle"}, false},
	{[]string{"nuget.config", "NuGet.config", "NuGet.Config"}, []string{"NuGet"}, false},
	{[]string{"Directory.Build.props"}, []string{"NuGet"}, false},
	{[]string{"Directory.Build.targets"}, []string{"NuGet"}, false},
	{[]string{"Directory.Packages.props"}, []string{"NuGet"}, false},
	{[]string{"package.json"}, []string{"npm", "pnpm", "Yarn", "Bun", "Corepack"}, false},
	{[]string{"pyproject.toml"}, []string{"uv", "Poetry"}, false},
	{[]string{"composer.json"}, []string{"Composer"}, false},
}

// recipeFiles say what to install, and can say from where.
var recipeFiles = []projectFile{
	{[]string{"requirements.txt"}, []string{"pip", "uv"}, false},
	{[]string{"Gemfile"}, []string{"Bundler"}, false},
	{[]string{"gems.rb"}, []string{"Bundler"}, false},
	{[]string{"settings.gradle", "settings.gradle.kts"}, []string{"Gradle"}, false},
	{[]string{"build.gradle", "build.gradle.kts"}, []string{"Gradle"}, false},
}

// SettingsFiles names the settings files in the working directory and above
// it, the nearest first. It opens none of them, and a file that this account
// cannot look up is one its tools cannot read either. The result is nil if the
// working directory is not known or cannot be looked up, and if there is
// nothing in the 64 nearest of even more directories. The search ends with ctx:
// links in a project can make each lookup long.
func (c *ProjectPaths) SettingsFiles(ctx context.Context) []ProjectFile {
	return c.files(ctx, settingsFiles)
}

// RecipeFiles names the files that say what to install, in the same way.
func (c *ProjectPaths) RecipeFiles(ctx context.Context) []ProjectFile {
	return c.files(ctx, recipeFiles)
}

func (c *ProjectPaths) files(ctx context.Context, wanted []projectFile) []ProjectFile {
	if c == nil || c.r == nil || !strings.HasPrefix(c.SearchFrom, "/") {
		return nil
	}
	found := []ProjectFile{}
	wd := filepath.Clean(c.SearchFrom)
	if _, _, err := c.r.Look(wd); err != nil {
		return nil
	}
	for dir, depth := wd, 0; ; dir, depth = filepath.Dir(dir), depth+1 {
		if depth == 64 || ctx.Err() != nil { // each lookup starts at the root
			if len(found) == 0 {
				return nil
			}
			return found
		}
		for _, f := range wanted {
			if f.own && (dir == c.home || dir == c.PhysicalHome) {
				continue
			}
			for _, name := range f.names {
				if ctx.Err() != nil {
					break
				}
				path := filepath.Join(dir, name)
				// A link of Windows to another machine leads the tools to a file, but not sch.
				if info, _, err := c.r.Look(path); err != nil && !errors.Is(err, unix.ENOTSUP) || info.IsDir() {
					continue
				}
				if dir != wd {
					name = path
				}
				found = append(found, ProjectFile{Path: path, Tools: f.tools, Name: name})
				break // a second spelling can be the same file (macOS)
			}
		}
		if dir == "/" {
			return found
		}
	}
}
