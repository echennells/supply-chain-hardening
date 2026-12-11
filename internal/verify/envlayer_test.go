//go:build linux || darwin

package verify

// Decision 33: on macOS the env layer is sch's block in /etc/zshenv, and
// verify reports it: as root, the block is judged by its content; not as
// root, the variables of the block are looked for in this shell, and the row
// always says that only zsh reads /etc/zshenv (bash and sh get none of it),
// naming $SHELL when it is not zsh. zshenvLayer runs the macOS rows on Linux
// too; on Linux the rows are as before. CONTROL: on 0460de3 verify reported
// the macOS env layer as N/A by design, whatever /etc/zshenv held.

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const zshenvWithBlock = "# BEGIN SUPPLY CHAIN HARDENING (managed by sch)\n# the env layer\nexport NPM_CONFIG_IGNORE_SCRIPTS='true'\nexport GOTOOLCHAIN='local'\n# END SUPPLY CHAIN HARDENING (managed by sch)\nexport HOSTVAR=1\n"

func withZshenvLayer(t *testing.T, on bool) {
	t.Helper()
	old := zshenvLayer
	zshenvLayer = func() bool { return on }
	t.Cleanup(func() { zshenvLayer = old })
}

func envLayerRun(t *testing.T, zshenv string, euid int, env map[string]string) Report {
	t.Helper()
	tr := testfs.New(t)
	tr.Dirs("/etc", "/etc/profile.d", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/work/ws", "/home", "/home/u")
	if zshenv != "" {
		tr.File("/etc/zshenv", zshenv, 0, 0, 0o644)
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	return Run(Options{
		Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: euid,
		Home: "/home/u", JVMHome: "/home/u", WorkDir: "/work/ws", Hostname: "h", Now: fixedNow, Env: env,
		RunToolFn: func(string, []string, ...string) (string, bool) { return "", false },
	})
}

// Root mode: the block is judged; a /etc/zshenv with no block of sch's is no
// env layer (not asked for, with no record).
func TestZshenvLayerRowsAsRoot(t *testing.T) {
	testfs.RequireRoot(t)
	withZshenvLayer(t, true)
	row := findRow(t, envLayerRun(t, zshenvWithBlock, 0, map[string]string{}), "env layer zshenv block")
	if row.Status != StatusWEAK || !strings.Contains(row.Detail, "/etc/zshenv actively sets") {
		t.Fatalf("the block: %+v", row)
	}
	rep := envLayerRun(t, "export HOSTVAR=1\n", 0, map[string]string{})
	if row := findRow(t, rep, "env layer propagation"); row.Status != StatusNA || !strings.Contains(row.Detail, "not enabled") {
		t.Fatalf("a host zshenv with no block: %+v", row)
	}
	for _, other := range rep.Rows {
		if other.Protection == "env layer zshenv block" || other.Protection == "env layer profile script" {
			t.Fatalf("a host zshenv with no block is judged as sch's: %+v", other)
		}
	}
}

// Not as root: presence of the block's variables in this shell, and what the
// row says of bash and sh.
func TestZshenvLayerPropagation(t *testing.T) {
	testfs.RequireRoot(t)
	withZshenvLayer(t, true)
	only := "only zsh reads /etc/zshenv (every zsh, login or not): bash and sh sessions get none of the env layer"
	for _, tc := range []struct {
		name, zshenv string
		env          map[string]string
		status       string
		want         []string
	}{
		{"zsh, all set", zshenvWithBlock, map[string]string{"SHELL": "/bin/zsh", "NPM_CONFIG_IGNORE_SCRIPTS": "true", "GOTOOLCHAIN": "local"},
			StatusOK, []string{"all 2 variable(s) from sch's block in /etc/zshenv are set", only}},
		{"bash, none set", zshenvWithBlock, map[string]string{"SHELL": "/bin/bash"},
			StatusGAP, []string{"0 of 2", "this shell did not read /etc/zshenv", only, "this session's $SHELL is /bin/bash"}},
		{"zsh, one unset later", zshenvWithBlock, map[string]string{"SHELL": "/bin/zsh", "GOTOOLCHAIN": "local"},
			StatusWEAK, []string{"1 of 2", "missing: NPM_CONFIG_IGNORE_SCRIPTS", only}},
		{"no block", "export HOSTVAR=1\n", map[string]string{"SHELL": "/bin/zsh"},
			StatusWEAK, []string{"/etc/zshenv holds no block of sch's", only}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.env["PATH"] = "/usr/bin"
			row := findRow(t, envLayerRun(t, tc.zshenv, 1000, tc.env), "env layer propagation")
			if row.Status != tc.status {
				t.Fatalf("status %s, want %s: %+v", row.Status, tc.status, row)
			}
			for _, w := range tc.want {
				if !strings.Contains(row.Detail, w) {
					t.Fatalf("detail lacks %q: %q", w, row.Detail)
				}
			}
			if strings.Contains(row.Detail, "$SHELL") != strings.Contains(tc.env["SHELL"], "bash") {
				t.Fatalf("$SHELL named when it should not be, or not when it should: %q", row.Detail)
			}
		})
	}
}

// Linux: the rows are as before, and /etc/zshenv means nothing.
func TestEnvLayerRowsOnLinuxUnchanged(t *testing.T) {
	testfs.RequireRoot(t)
	withZshenvLayer(t, false)
	rep := envLayerRun(t, zshenvWithBlock, 1000, map[string]string{"PATH": "/usr/bin", "SHELL": "/bin/bash"})
	row := findRow(t, rep, "env layer propagation")
	if row.Status != StatusWEAK || !strings.Contains(row.Detail, "no /etc/profile.d/supply-chain-hardening.sh installed") || strings.Contains(row.Detail, "zsh") {
		t.Fatalf("linux: %+v", row)
	}
}
