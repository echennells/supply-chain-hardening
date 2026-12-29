//go:build linux || darwin || windows

package probe

import (
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func TestExportedRootFailClosed(t *testing.T) {
	testfs.RequireRoot(t)
	if env := UserEnv(); env != nil {
		t.Fatalf("UserEnv as root returned %d entries; want nil", len(env))
	}
	if out, ok := RunTool("/bin/echo", BuildVerifyEnv("", nil), "hi"); ok || out != "" {
		t.Fatalf("RunTool as root succeeded: ok=%v out=%q", ok, out)
	}
}

func TestBuildVerifyEnvKeepsUserNpmrcAndDisablesNetwork(t *testing.T) {
	env := BuildVerifyEnv("/home/u", []string{"/usr/bin"}, "XDG_CONFIG_HOME=/home/u/.config")
	joined := "\n" + strings.Join(env, "\n") + "\n"
	if strings.Contains(joined, "npm_config_userconfig=") {
		t.Fatalf("BuildVerifyEnv must not override npm_config_userconfig:\n%s", joined)
	}
	for _, want := range []string{
		"COREPACK_ENABLE_NETWORK=0",
		"COREPACK_ENV_FILE=0",
		"COMPOSER_DISABLE_NETWORK=1",
		"npm_config_logs_max=0",
		"HOME=/home/u",
		"XDG_CONFIG_HOME=/home/u/.config",
	} {
		if !strings.Contains(joined, "\n"+want+"\n") {
			t.Errorf("BuildVerifyEnv missing %q", want)
		}
	}
	if os.Geteuid() != 0 {
		if out, ok := RunTool("/bin/echo", env, "ok"); !ok || strings.TrimSpace(out) != "ok" {
			t.Fatalf("CONTROL RunTool as non-root: ok=%v out=%q", ok, out)
		}
	}
}
