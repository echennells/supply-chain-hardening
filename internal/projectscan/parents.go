//go:build linux || darwin || windows

package projectscan

import (
	"os"
	"path/filepath"
	"strings"
)

// The files with which a folder above changes what a package manager runs here.
var (
	parentManifests = []string{"package.json", "package.json5", "package.yaml"}
	parentSettings  = []string{"package.json", "package.json5", "package.yaml", "deno.json", "deno.jsonc", "pnpm-workspace.yaml", ".npmrc",
		".yarnrc.yml", ".yarnrc", ".cargo/config.toml", ".cargo/config", "rust-toolchain.toml", "rust-toolchain", "mise.toml", ".mise.toml",
		"mise.local.toml", ".mise.local.toml", ".config/mise.toml", ".config/mise/config.toml", ".tool-versions"}
)

// parents looks for a project around the scanned folder. Without a package.json here
// npm, Yarn and Bun run the scripts of the next folder above that has one,
// and this scan has not read them. The home folder and the top of the volume are
// left out, since a project that somebody hands over is never there.
func (s *scanner) parents(dir string) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return
	}
	here, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return
	}
	name, _ := os.UserHomeDir()
	home, homeErr := os.Stat(name)
	own := firstOf(here, parentManifests[:1]) != "" // the others are for pnpm only
	settings, up := "", ""
	for folder := filepath.Dir(here); folder != filepath.Dir(folder); folder = filepath.Dir(folder) {
		up += "../"
		if info, err := os.Stat(folder); err == nil && homeErr == nil && os.SameFile(info, home) {
			break
		}
		if name := firstOf(folder, parentManifests); name != "" && !own {
			s.unread(up+name, "Package managers run the scripts of this file from here, and it is above the scanned folder. Scan "+strings.TrimSuffix(up, "/")+" instead.")
			return
		}
		if name := firstOf(folder, parentSettings); name != "" && settings == "" {
			settings = up + name
		}
	}
	if settings != "" {
		s.add(Review, "parent-project", settings, 0, "A folder above the scanned one belongs to a project too. Its settings can apply here. Scan that folder.")
	}
}

// firstOf returns the first of the names that a folder holds.
func firstOf(folder string, names []string) string {
	for _, name := range names {
		if info, err := os.Lstat(filepath.Join(folder, name)); err == nil && !info.IsDir() {
			return name
		}
	}
	return ""
}
