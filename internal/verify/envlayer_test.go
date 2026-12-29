//go:build linux || darwin || windows

package verify

// Decision 33: on macOS the env layer is sch's block in /etc/zshenv, and
// verify reports it: as root, the block is judged by its content; not as
// root, the variables of the block and their values are looked for in this
// shell (ZSH1-4), and the row always says that only zsh reads /etc/zshenv
// (a bash or sh not started from a zsh, and a program started without a
// shell, get none of it), naming $SHELL when it is not zsh. zshenvLayer runs the macOS rows on Linux
// too; on Linux the rows are as before. CONTROL: on 0460de3 verify reported
// the macOS env layer as N/A by design, whatever /etc/zshenv held.

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const zshenvWithBlock = "# BEGIN SUPPLY CHAIN HARDENING (managed by sch)\n# the env layer\n[ -n \"${NPM_CONFIG_IGNORE_SCRIPTS+x}\" ] || export NPM_CONFIG_IGNORE_SCRIPTS='true'\n[ -n \"${GOTOOLCHAIN+x}\" ] || export GOTOOLCHAIN='local'\n# END SUPPLY CHAIN HARDENING (managed by sch)\nexport HOSTVAR=1\n"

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
	return Run(Options{blockSource: true,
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
	testfs.NotOnWindows(t, "sch prints no line for a shell of Unix on Windows")
	testfs.RequireRoot(t)
	withZshenvLayer(t, true)
	only := "only zsh reads /etc/zshenv (every zsh, login or not): a bash or sh not started from a zsh, and a GUI app or launchd job started without a shell, get none of the env layer"
	for _, tc := range []struct {
		name, zshenv string
		env          map[string]string
		status       string
		want         []string
	}{
		{"zsh, all set", zshenvWithBlock, map[string]string{"SHELL": "/bin/zsh", "NPM_CONFIG_IGNORE_SCRIPTS": "true", "GOTOOLCHAIN": "local"},
			StatusOK, []string{"all 2 variable(s) from sch's block in /etc/zshenv are set", only}},
		{"bash, none set", zshenvWithBlock, map[string]string{"SHELL": "/opt/zzv-shell/bash"},
			StatusGAP, []string{"0 of 2", "this shell did not read /etc/zshenv", only, "this session's $SHELL is not zsh"}},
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
			// Review EVV1-8: the row says $SHELL is not zsh, never its value.
			if strings.Contains(row.Detail, "zzv") {
				t.Fatalf("$SHELL's value printed: %q", row.Detail)
			}
		})
	}
}

// Linux: the rows are as before, and /etc/zshenv means nothing.
func TestEnvLayerRowsOnLinuxUnchanged(t *testing.T) {
	testfs.NotOnWindows(t, "sch prints no line for a shell of Unix on Windows")
	testfs.RequireRoot(t)
	withZshenvLayer(t, false)
	rep := envLayerRun(t, zshenvWithBlock, 1000, map[string]string{"PATH": "/usr/bin", "SHELL": "/bin/bash"})
	row := findRow(t, rep, "env layer propagation")
	if row.Status != StatusWEAK || !strings.Contains(row.Detail, "no /etc/profile.d/supply-chain-hardening.sh installed") || strings.Contains(row.Detail, "zsh") {
		t.Fatalf("linux: %+v", row)
	}
}

// ZSH1-2, ZSH1-4: why this account finds no block of sch's it can read, and
// whether applying again gives one. A file sch apply does not take names
// --env-layer=false (decision 36); a mode that keeps the account from reading
// it does not say to apply again, which keeps the mode. CONTROL: on d3dd6ec
// each was "is missing despite env_layer=true ...; re-run sch apply".
func TestZSH1_4WhyNoBlock(t *testing.T) {
	reg := safefs.Entry{Kind: safefs.Regular, Info: trust.Info{Mode: 0o100644}}
	userOwned := reg
	userOwned.Info.UID = 501
	acl := reg
	acl.ACL = true
	for _, tc := range []struct {
		name  string
		z     zshenvSeen
		want  string
		again bool
	}{
		{"0600, unreadable here", zshenvSeen{readErr: &safefs.Error{Path: "/etc/zshenv", Reason: "cannot be opened", Err: unix.EACCES}, mode: 0o600},
			"this account cannot read /etc/zshenv (mode 0600)", false},
		{"a link", zshenvSeen{ent: safefs.Entry{Kind: safefs.Symlink}}, "/etc/zshenv is a symbolic link", false},
		{"a special file", zshenvSeen{ent: safefs.Entry{Kind: safefs.Other}}, "/etc/zshenv is a special file", false},
		{"a .zwc", zshenvSeen{ent: reg, zwc: safefs.Regular}, "/etc/zshenv.zwc is beside", false},
		{"a .zwc that cannot be told", zshenvSeen{ent: reg, zwcErr: unix.EACCES}, "/etc/zshenv.zwc is beside", false},
		{"an ACL", zshenvSeen{ent: acl}, "has an ACL", false},
		{"CR", zshenvSeen{ent: reg, data: []byte("export A=1\r\n")}, "control character", false},
		{"a lookalike marker", zshenvSeen{ent: reg, data: []byte("# SUPPLY CHAIN HARDENING\n")}, "looks like a marker", false},
		{"too large", zshenvSeen{readErr: &safefs.Error{Path: "/etc/zshenv", Reason: "too large to be read"}}, "larger than sch takes (16 MiB)", false},
		{"missing", zshenvSeen{}, "there is no /etc/zshenv", true},
		{"no block", zshenvSeen{ent: reg, data: []byte("export A=1\n")}, "holds no block of sch's", true},
		{"not root's", zshenvSeen{ent: userOwned, data: []byte(zshenvWithBlock)}, "not a file only root may write (uid 501", true},
		{"a block not as sch writes it", zshenvSeen{ent: reg, data: []byte("# BEGIN SUPPLY CHAIN HARDENING (managed by sch)\nexport A='1'\n# END SUPPLY CHAIN HARDENING (managed by sch)\n")},
			"not as sch writes it", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			why, again := tc.z.why()
			if !strings.Contains(why, tc.want) || again != tc.again {
				t.Fatalf("%q (again %v); want %q (again %v)", why, again, tc.want, tc.again)
			}
			if !tc.again && !strings.Contains(why, "--env-layer=false") && !strings.Contains(why, "0644") && !strings.Contains(why, "larger") {
				t.Fatalf("no way out named: %q", why)
			}
			if strings.Contains(why, "export A") || strings.Contains(why, "NPM_CONFIG") {
				t.Fatalf("the file's text in the row: %q", why)
			}
		})
	}
}

// ZSH1-2: a /etc/zshenv sch apply left alone (a link, as nix-darwin makes)
// with the env layer asked for is a gap naming --env-layer=false, in the
// propagation row and, as root, the block row; neither says to apply again.
func TestZSH1_2VerifyShowsTheLayerAsAGap(t *testing.T) {
	testfs.NotOnWindows(t, "sch prints no line for a shell of Unix on Windows")
	testfs.RequireRoot(t)
	withZshenvLayer(t, true)
	for _, euid := range []int{0, 1000} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/etc/profile.d", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/work/ws", "/home", "/home/u", "/home/u/.config/supply-chain-hardening", "/nix")
		tr.File("/nix/zshenv", zshenvWithBlock, 0, 0, 0o644)
		tr.Link("/etc/zshenv", "../nix/zshenv", 0, 0)
		tr.File("/home/u/.config/supply-chain-hardening/record.json",
			`{"schema":"sch.record/v1","intent":{"applied_at":"2026-12-08T00:00:00Z","release_age_hours":48,"env_layer":true,"home_only":false},"files":{}}`, 0, 0, 0o644)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		if euid == 0 {
			tr.Dirs(root.RecordDir)
			tr.File(root.RecordDir+"/"+root.RecordName,
				`{"schema":"sch.root-record/v1","intent":{"applied_at":"2026-12-08T00:00:00Z","release_age_hours":48,"env_layer":true,"home_only":false},"files":{}}`, 0, 0, 0o644)
		}
		rep := Run(Options{blockSource: true,
			Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: euid,
			Home: "/home/u", JVMHome: "/home/u", WorkDir: "/work/ws", Hostname: "h", Now: fixedNow,
			Env:       map[string]string{"PATH": "/usr/bin", "SHELL": "/bin/zsh", "NPM_CONFIG_IGNORE_SCRIPTS": "true", "GOTOOLCHAIN": "local"},
			RunToolFn: func(string, []string, ...string) (string, bool) { return "", false },
		})
		r.Close()
		names := []string{"env layer propagation"}
		if euid == 0 {
			names = []string{"env layer zshenv block"}
		}
		for _, n := range names {
			row := findRow(t, rep, n)
			if row.Status != StatusGAP || !strings.Contains(row.Detail, "/etc/zshenv is a symbolic link") || !strings.Contains(row.Detail, "--env-layer=false") || strings.Contains(row.Detail, "re-run sch apply") || strings.Contains(row.Detail, "; run sch apply") {
				t.Fatalf("euid %d %s: %+v", euid, n, row)
			}
		}
	}
}
