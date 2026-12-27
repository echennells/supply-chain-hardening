package root

import (
	"path/filepath"
	"strings"
)

// Moved says which tools do not read the settings that sch writes below root's
// home, because a variable of root's shell names another folder: one line for
// each variable. Images set such variables. sch does not follow them for root,
// because anybody can write to a folder such as /tmp, so it says so. wrote
// tells whether sch wrote a file.
func Moved(env map[string]string, wrote func(path string) bool) []string {
	var out []string
	say := func(name, tools string) {
		out = append(out, name+" is set in root's shell, so "+tools+" will not read the settings that sch writes in root's home. They count only without that variable")
	}
	composer, cargo, xdg := env["COMPOSER_HOME"], env["CARGO_HOME"], env["XDG_CONFIG_HOME"]
	if composer != "" && !wrote(filepath.Join(composer, "config.json")) {
		say("COMPOSER_HOME", "Composer")
	}
	if cargo != "" && !wrote(filepath.Join(cargo, "cooldown.toml")) {
		say("CARGO_HOME", "Cargo")
	}
	if xdg == "" {
		return out
	}
	var tools []string
	home := env["HOME"]
	name := func(tool string, files ...string) {
		for _, f := range files {
			if wrote(filepath.Join(home, f)) {
				tools = append(tools, tool)
				return
			}
		}
	}
	if !wrote(filepath.Join(xdg, ".bunfig.toml")) {
		name("Bun", ".bunfig.toml") // with the variable it is not in the home folder itself
	}
	if config := filepath.Join(home, ".config"); filepath.Clean(xdg) != config {
		name("Go", ".config/go/env") // on macOS Go does not follow the variable
		name("pnpm", ".config/pnpm/config.yaml", "Library/Preferences/pnpm/config.yaml")
		name("Poetry", ".config/pypoetry/config.toml", "Library/Application Support/pypoetry/config.toml")
		if composer == "" && wrote(config+"/composer/config.json") {
			tools = append(tools, "Composer")
		}
		if !wrote(PipConfigDir + "/pip.conf") {
			tools = append(tools, "pip")
		}
		if !wrote("/etc/uv/uv.toml") {
			tools = append(tools, "uv")
		}
	}
	if len(tools) > 0 {
		say("XDG_CONFIG_HOME", strings.Join(tools, ", "))
	}
	return out
}
