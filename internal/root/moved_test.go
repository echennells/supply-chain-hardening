package root

import (
	"slices"
	"strings"
	"testing"
)

func TestMoved(t *testing.T) {
	full := []string{"/root/.composer/config.json", "/root/.cargo/cooldown.toml", PipConfigDir + "/pip.conf", "/etc/uv/uv.toml"}
	home := append([]string{"/root/.bunfig.toml", "/root/.config/go/env", "/root/.config/pnpm/config.yaml", "/root/.config/pypoetry/config.toml"}, full...)
	for _, tc := range []struct {
		name, value string
		wrote       []string
		want        string
	}{
		{"COMPOSER_HOME", "/tmp", full, "Composer"},
		{"COMPOSER_HOME", "/root/.composer/", full, ""},
		{"COMPOSER_HOME", "/root/.config/composer", full, "Composer"},
		{"CARGO_HOME", "/usr/local/cargo", full, "Cargo"},
		{"CARGO_HOME", "/root/.cargo", full, ""},
		{"XDG_CONFIG_HOME", "/config", home, "Bun, Go, pnpm, Poetry"},
		{"XDG_CONFIG_HOME", "/root/.config", home, "Bun"}, // applied before sch wrote both of Bun's files
		{"XDG_CONFIG_HOME", "/root/.config", append([]string{"/root/.config/.bunfig.toml"}, home...), ""},
		{"XDG_CONFIG_HOME", "/config", append([]string{"/root/.config/.bunfig.toml"}, home...), "Bun, Go, pnpm, Poetry"},
		{"XDG_CONFIG_HOME", "/config", home[:3], "Bun, Go, pnpm, pip, uv"},
		{"XDG_CONFIG_HOME", "/config", []string{"/root/.config/composer/config.json"}, "Composer, pip, uv"},
		{"XDG_CONFIG_HOME", "/config", full, ""}, // a person applied, and sch wrote nothing for these in root's home
		{"XDG_CONFIG_HOME", "/root/.config", full, ""},
	} {
		got := Moved(map[string]string{"HOME": "/root", tc.name: tc.value}, func(p string) bool { return slices.Contains(tc.wrote, p) })
		if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || !strings.HasPrefix(got[0], tc.name+" is set in root's shell, so "+tc.want+" will not read")) {
			t.Errorf("%s=%s: %q", tc.name, tc.value, got)
		}
		if strings.Contains(strings.Join(got, ""), tc.value) {
			t.Errorf("%s: the value is printed: %q", tc.name, got)
		}
	}
	if got := Moved(map[string]string{"HOME": "/root"}, func(string) bool { return false }); got != nil {
		t.Errorf("nothing set: %q", got)
	}
}
