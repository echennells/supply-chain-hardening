//go:build linux || darwin

package probe

import (
	"path/filepath"
	"strings"
)

// ProjectFile is a file of a project that can hold settings for the tools.
type ProjectFile struct {
	Path  string   `json:"path"`
	Tools []string `json:"tools"`

	Name string `json:"-"` // for people: below the working directory, or Path
}

// settingsFiles are the files of a project in which the covered tools look for
// settings. names are spellings of one file, own says that the file of that
// name in HOME is the person's own. The files that nearly every project has
// come last.
var settingsFiles = []struct {
	names []string
	tools []string
	own   bool
}{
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

// SettingsFiles names the settings files in the working directory and above
// it, the nearest first. It opens none of them, and a file that this account
// cannot look up is one its tools cannot read either. The result is nil if the
// working directory is not known or cannot be looked up, and if there is
// nothing in the 64 nearest of even more directories.
func (c *ProjectPaths) SettingsFiles() []ProjectFile {
	if c == nil || c.r == nil || !strings.HasPrefix(c.WorkDir, "/") {
		return nil
	}
	found := []ProjectFile{}
	wd := filepath.Clean(c.WorkDir)
	if _, _, err := c.r.Look(wd); err != nil {
		return nil
	}
	for dir, depth := wd, 0; ; dir, depth = filepath.Dir(dir), depth+1 {
		if depth == 64 { // each lookup starts at the root
			if len(found) == 0 {
				return nil
			}
			return found
		}
		for _, f := range settingsFiles {
			if f.own && (dir == c.home || dir == c.PhysicalHome) {
				continue
			}
			for _, name := range f.names {
				path := filepath.Join(dir, name)
				if info, _, err := c.r.Look(path); err != nil || info.IsDir() {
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
