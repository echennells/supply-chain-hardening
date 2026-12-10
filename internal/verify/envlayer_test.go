//go:build linux || darwin

package verify

// 2D polish, the macOS env layer (DECISION FOR ERIC): sch writes none on
// macOS (root.EnvLayerSupported), and verify says why, as N/A by design,
// even when an /etc/profile.d/supply-chain-hardening.sh is there (no macOS
// shell reads it). On Linux the rows are as before. Root mode (euid 0).

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestEnvLayerRowByPlatform(t *testing.T) {
	testfs.RequireRoot(t)
	for _, withFile := range []bool{false, true} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/etc/profile.d", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/work/ws")
		if withFile {
			tr.File("/etc/profile.d/supply-chain-hardening.sh", "export NPM_CONFIG_IGNORE_SCRIPTS=true\n", 0, 0, 0o644)
		}
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		rep := Run(Options{
			Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 0,
			WorkDir: "/work/ws", Hostname: "h", Now: fixedNow,
			Env:       map[string]string{"NPM_CONFIG_IGNORE_SCRIPTS": "true"},
			RunToolFn: func(string, []string, ...string) (string, bool) { return "", false },
		})
		r.Close()
		if root.EnvLayerSupported {
			// Linux, root mode: the script is judged by its content when it is
			// there, and the layer is not asked for when it is not.
			name := map[bool]string{true: "env layer profile script", false: "env layer propagation"}[withFile]
			if row := findRow(t, rep, name); strings.Contains(row.Detail, "macOS") || (withFile && !strings.Contains(row.Detail, "actively sets")) {
				t.Fatalf("linux, file=%v: %+v", withFile, row)
			}
			continue
		}
		row := findRow(t, rep, "env layer propagation")
		if row.Status != StatusNA || row.Evidence != EvidenceByDesign || !strings.HasPrefix(row.Detail, policy.EnvLayerOffMacOS) ||
			withFile != strings.Contains(row.Detail, "is there, and no shell reads it") {
			t.Fatalf("macOS, file=%v: %+v", withFile, row)
		}
		for _, other := range rep.Rows {
			if other.Protection == "env layer profile script" {
				t.Fatalf("macOS, file=%v: the script is judged: %+v", withFile, other)
			}
		}
	}
}
