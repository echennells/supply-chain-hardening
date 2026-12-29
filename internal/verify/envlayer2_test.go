//go:build linux || darwin || windows

package verify

// ZSH1-4: the propagation row compares each variable's value with the env
// layer's, not only its presence, on both platforms, and names (never
// prints) a variable whose value differs. DECISION FOR ERIC: v2's row
// compares presence only (action/verify.sh scv_env_presence). On macOS the
// row's last words say that a bash or sh started from a zsh does get the
// variables, and a program started without a shell does not. CONTROL: on
// d3dd6ec the row said OK "all 2 set" for a value other than the layer's,
// and "bash and sh sessions get none".

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func envLayerRunFiles(t *testing.T, files map[string]string, env map[string]string) Report {
	t.Helper()
	tr := testfs.New(t)
	tr.Dirs("/etc", "/etc/profile.d", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/work/ws", "/home", "/home/u")
	for p, c := range files {
		tr.File(p, c, 0, 0, 0o644)
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	return Run(Options{blockSource: true,
		Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000,
		Home: "/home/u", JVMHome: "/home/u", WorkDir: "/work/ws", Hostname: "h", Now: fixedNow, Env: env,
		RunToolFn: func(string, []string, ...string) (string, bool) { return "", false },
	})
}

func TestZSH1_4PropagationComparesValues(t *testing.T) {
	testfs.NotOnWindows(t, "sch prints no line for a shell of Unix on Windows")
	testfs.RequireRoot(t)
	const profile = "#!/bin/sh\n# Managed by ansible-supply-chain-security\nexport NPM_CONFIG_IGNORE_SCRIPTS=true\nexport GOTOOLCHAIN=local\n"
	const secretish = "value-never-printed"
	for _, tc := range []struct {
		name   string
		zsh    bool
		env    map[string]string
		status string
		want   []string
	}{
		{"profile.d, same values", false, map[string]string{"NPM_CONFIG_IGNORE_SCRIPTS": "true", "GOTOOLCHAIN": "local"},
			StatusOK, []string{"all 2 variable(s)"}},
		{"profile.d, one other value", false, map[string]string{"NPM_CONFIG_IGNORE_SCRIPTS": secretish, "GOTOOLCHAIN": "local"},
			StatusWEAK, []string{"all 2 variable(s)", "1 set to a value other than the env layer's (NPM_CONFIG_IGNORE_SCRIPTS)"}},
		{"profile.d, one empty", false, map[string]string{"NPM_CONFIG_IGNORE_SCRIPTS": "true", "GOTOOLCHAIN": ""},
			StatusWEAK, []string{"value other than the env layer's (GOTOOLCHAIN)"}},
		{"zshenv, same values", true, map[string]string{"SHELL": "/bin/zsh", "NPM_CONFIG_IGNORE_SCRIPTS": "true", "GOTOOLCHAIN": "local"},
			StatusOK, []string{"all 2 variable(s)", "a bash or sh not started from a zsh, and a GUI app or launchd job started without a shell, get none of the env layer"}},
		{"zshenv, one other value", true, map[string]string{"SHELL": "/bin/zsh", "NPM_CONFIG_IGNORE_SCRIPTS": "true", "GOTOOLCHAIN": secretish},
			StatusWEAK, []string{"value other than the env layer's (GOTOOLCHAIN)", "a startup file read after the env layer"}},
		{"zshenv, bash started from zsh", true, map[string]string{"SHELL": "/bin/bash", "NPM_CONFIG_IGNORE_SCRIPTS": "true", "GOTOOLCHAIN": "local"},
			StatusOK, []string{"all 2 variable(s)", "a bash or sh not started from a zsh", "this session's $SHELL is not zsh"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withZshenvLayer(t, tc.zsh)
			files := map[string]string{"/etc/profile.d/supply-chain-hardening.sh": profile}
			if tc.zsh {
				files = map[string]string{"/etc/zshenv": zshenvWithBlock}
			}
			tc.env["PATH"] = "/usr/bin"
			row := findRow(t, envLayerRunFiles(t, files, tc.env), "env layer propagation")
			if row.Status != tc.status {
				t.Fatalf("status %s, want %s: %q", row.Status, tc.status, row.Detail)
			}
			for _, w := range tc.want {
				if !strings.Contains(row.Detail, w) {
					t.Fatalf("detail lacks %q: %q", w, row.Detail)
				}
			}
			if strings.Contains(row.Detail, secretish) {
				t.Fatalf("a value in the row: %q", row.Detail)
			}
		})
	}
}
