//go:build linux || darwin

package root

// ZSH1-2 (decision 36): a default macOS apply leaves out the env layer when
// root does not take the host's /etc/zshenv as it is. These run the macOS plan
// on both platforms (zshenvLayer), as zshenv_test.go does.

import (
	"context"
	"strings"
	"syscall"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// ZSH1-2 (decision 36): a host /etc/zshenv root does not take as it is. With
// the default env layer (env_layer_default) it is left alone: kept, saying
// why and naming --env-layer=false, and every other file is written, the
// record's intent keeping env_layer. With --env-layer (no default) it is
// refused, naming --env-layer=false, and nothing is written. CONTROL: on
// d3dd6ec every one refused the whole default apply (the review's p2-p4).
func TestZSH1_2HostZshenvNotTaken(t *testing.T) {
	big := strings.Repeat("# a host comment that makes the file larger than root reads\n", (maxConfigFile/60)+2)
	for _, tc := range []struct {
		name  string
		plant func(*testfs.Tree)
		want  string
	}{
		{"a link (nix-darwin)", func(tr *testfs.Tree) {
			tr.File("/etc/static-zshenv", "export A=1\n", 0, 0, 0o644)
			tr.Link(ZshenvPath, "static-zshenv", 0, 0)
		}, "exists and is a symbolic link"},
		{"a dangling link", func(tr *testfs.Tree) { tr.Link(ZshenvPath, "nowhere", 0, 0) }, "exists and is a symbolic link"},
		{"a FIFO", func(tr *testfs.Tree) { tr.FIFO(ZshenvPath, 0, 0, 0o644) }, "exists and is a special file"},
		{"a directory", func(tr *testfs.Tree) { tr.Dir(ZshenvPath, 0, 0, 0o755) }, "exists and is a directory"},
		{"a .zwc beside it", func(tr *testfs.Tree) { tr.File("/etc/zshenv.zwc", "ZWC", 0, 0, 0o644) }, "/etc/zshenv.zwc is there"},
		{"a .zwc link beside it", func(tr *testfs.Tree) {
			tr.File(ZshenvPath, "export A=1\n", 0, 0, 0o644)
			tr.Link("/etc/zshenv.zwc", "nowhere", 0, 0)
		}, "/etc/zshenv.zwc is there"},
		{"CR", func(tr *testfs.Tree) { tr.File(ZshenvPath, "export A=1\r\n", 0, 0, 0o644) }, "control character"},
		{"NUL", func(tr *testfs.Tree) { tr.File(ZshenvPath, "export A=1\x00\n", 0, 0, 0o644) }, "control character"},
		{"latin-1", func(tr *testfs.Tree) { tr.File(ZshenvPath, "# caf\xe9\n", 0, 0, 0o644) }, "not UTF-8"},
		{"the marker's words in a comment", func(tr *testfs.Tree) {
			tr.File(ZshenvPath, "# SUPPLY CHAIN HARDENING was here\n", 0, 0, 0o644)
		}, "looks like a marker"},
		{"a marker with a trailing space", func(tr *testfs.Tree) {
			tr.File(ZshenvPath, "# BEGIN SUPPLY CHAIN HARDENING (managed by sch) \n# END SUPPLY CHAIN HARDENING (managed by sch) \n", 0, 0, 0o644)
		}, "looks like a marker"},
		{"v2's marker", func(tr *testfs.Tree) {
			tr.File(ZshenvPath, "# BEGIN SUPPLY CHAIN HARDENING (managed by ansible)\n", 0, 0, 0o644)
		}, "looks like a marker"},
		{"half a block", func(tr *testfs.Tree) {
			tr.File(ZshenvPath, "# BEGIN SUPPLY CHAIN HARDENING (managed by sch)\n", 0, 0, 0o644)
		}, "one marker"},
		{"larger than root reads", func(tr *testfs.Tree) { tr.File(ZshenvPath, big, 0, 0, 0o644) }, "too large to be read"},
		{"its owner may not read it, others may", func(tr *testfs.Tree) { tr.File(ZshenvPath, "export A=1\n", 501, 20, 0o044) }, "its owner (uid 501) may not read it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// --env-layer: refused, naming the way out; nothing written.
			tr, ex := zshenvHost(t)
			tc.plant(tr)
			before := tr.Snapshot()
			rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}, Facts{Now: fixedTestNow})
			z := zshenvResult(t, rs)
			if z.Outcome != report.Refused || !strings.Contains(z.Detail, tc.want) || !strings.Contains(z.Detail, ZshenvNotTaken) ||
				!strings.HasSuffix(z.Detail, "; "+EnvLayerWayOut) {
				t.Fatalf("--env-layer: %s %q", z.Outcome, z.Detail)
			}
			sameButRecordDir(t, tr, before)

			// The default: kept, saying why, and the rest applied.
			tr, ex = zshenvHost(t)
			tc.plant(tr)
			zst, _ := tr.Stat(ZshenvPath)
			zbefore := ""
			if zst != nil && zst.Mode&syscall.S_IFMT == syscall.S_IFREG {
				zbefore, _ = tr.Read(ZshenvPath)
			}
			rs = ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, EnvLayerDefault: true}, Facts{Now: fixedTestNow})
			if report.AnyRefused(rs) {
				t.Fatalf("default: refused: %q", outcomes(rs))
			}
			z = zshenvResult(t, rs)
			if z.Outcome != report.Kept || !strings.Contains(z.Detail, tc.want) || !strings.Contains(z.Detail, ZshenvNotTaken) ||
				!strings.Contains(z.Detail, "--env-layer=false") || !strings.Contains(z.Detail, "so the env layer was not written (decision 36)") {
				t.Fatalf("default: %s %q", z.Outcome, z.Detail)
			}
			if zbefore != "" {
				if after, _ := tr.Read(ZshenvPath); after != zbefore {
					t.Fatal("default: /etc/zshenv changed")
				}
			}
			if ast, _ := tr.Stat(ZshenvPath); (zst == nil) != (ast == nil) || zst != nil && (zst.Ino != ast.Ino || zst.Mode != ast.Mode || zst.Uid != ast.Uid) {
				t.Fatal("default: /etc/zshenv was replaced")
			}
			if !tr.Exists("/etc/npmrc") || !tr.Exists(PipConfigDir+"/pip.conf") || !tr.Exists("/etc/uv/uv.toml") {
				t.Fatalf("default: the rest was not applied: %q", outcomes(rs))
			}
			rec := readRecord(t, tr)
			if _, ok := rec.Files[ZshenvPath]; ok || rec.Intent == nil || !rec.Intent.EnvLayer {
				t.Fatalf("default: record: zshenv entry %v, intent %+v", ok, rec.Intent)
			}
		})
	}
}

// ZSH1-2: every refusal of the env layer in /etc/zshenv names
// --env-layer=false, an error of writing it included, and env_layer_default
// is taken only for the default macOS env layer.
func TestZSH1_2EnvLayerDefaultOption(t *testing.T) {
	zshenvLayer = true
	defer func() { zshenvLayer = false }()
	tru := true
	for in, ok := range map[string]bool{
		`{"release_age_hours":48,"env_layer":true,"env_layer_default":true}`:                                                                         true,
		`{"release_age_hours":48,"env_layer":false,"env_layer_default":true}`:                                                                        false,
		`{"release_age_hours":48,"env_layer":true,"env_layer_default":true,"agent_host":true}`:                                                       false,
		`{"release_age_hours":48,"env_layer":true,"env_layer_default":true,"python_safe_path":true}`:                                                 false,
		`{"release_age_hours":48,"env_layer":true,"env_layer_default":true,"uv_exclude_newer_env":true}`:                                             false,
		`{"release_age_hours":48,"env_layer":true,"env_layer_default":true,"agent_host":true,"python_safe_path":false,"uv_exclude_newer_env":false}`: true,
	} {
		if _, err := ParseOptions(strings.NewReader(in)); (err == nil) != ok {
			t.Errorf("%s: %v, want ok=%v", in, err, ok)
		}
	}
	zshenvLayer = false
	if err := (Options{ReleaseAgeHours: 48, EnvLayer: true, EnvLayerDefault: true}).Validate(); err == nil {
		t.Error("env_layer_default taken where the env layer is the profile.d script (Linux)")
	}
	if err := (Options{ReleaseAgeHours: 48, EnvLayer: true, PythonSafePath: &tru}).Validate(); err != nil {
		t.Errorf("CONTROL: %v", err)
	}
}
