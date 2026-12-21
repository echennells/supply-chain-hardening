//go:build linux || darwin

package verify

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func defaultFile(t *testing.T, name string) []byte {
	t.Helper()
	files, err := render.Render(render.Defaults(), render.Facts{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Name == name {
			return f.Data
		}
	}
	t.Fatalf("missing rendered file %q", name)
	return nil
}

func TestXMLFileEvidence(t *testing.T) {
	for _, tc := range []struct {
		kind  selfcheck.Kind
		check func([]byte) bool
	}{
		{selfcheck.Maven, mavenHasFailChecksumPolicy},
		{selfcheck.NuGet, nugetConfigHardened},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			if !tc.check(defaultFile(t, render.UserPrefix+string(tc.kind))) {
				t.Fatal("failed to detect policy in the rendered user file")
			}
			inactive, err := selfcheck.Written(tc.kind, []byte("<!-- Managed by supply-chain-harden -->\n<empty/>\n"))
			if err != nil {
				t.Fatal(err)
			}
			for _, body := range [][]byte{
				nil, []byte(" \t\n"), inactive,
				[]byte("<!-- Managed by supply-chain-harden -->\n"),
				[]byte(`<!-- <checksumPolicy>fail</checksumPolicy><add key="signatureValidationMode" value="require"/><trustedSigners><clear /></trustedSigners> -->`),
			} {
				if tc.check(body) {
					t.Error("a replaceable file without settings counted as protection")
				}
			}
		})
	}
}

type pipFileCase struct{ name, body, want string }

func pipFileCases(t *testing.T) []pipFileCase {
	t.Helper()
	const base = "[global]\nonly-binary = :all:\n"
	inactive, err := selfcheck.Written(selfcheck.Pip, []byte("# Managed by supply-chain-harden\n[other]\nonly-binary = :all:\n"))
	if err != nil {
		t.Fatal(err)
	}
	return []pipFileCase{
		{"rendered", string(defaultFile(t, render.EtcPipConf)), StatusWEAK},
		{"plain", base, StatusWEAK},
		{"install", "[install]\nonly-binary = :all:\n", StatusWEAK},
		{"empty", "", StatusGAP},
		{"whitespace", " \t\n", StatusGAP},
		{"signed unrelated", string(inactive), StatusGAP},
		{"marker only", "# Managed by supply-chain-harden\n", StatusGAP},
		{"comment", "[global]\n# only-binary = :all:\n", StatusGAP},
		{"install override", base + "[install]\nonly-binary = :none:\n", StatusGAP},
		{"alias override", base + "[install]\nonly_binary: :none:\n", StatusGAP},
		{"source exception", base + "no-binary = PrivateMarker\n", StatusGAP},
		{"wrong section case", "[GLOBAL]\nonly-binary = :all:\n", StatusGAP},
		{"continuation", base + "  :none:\n", StatusGAP},
		{"duplicate", base + "only-binary=:all:\n", StatusGAP},
		{"malformed", base + "bad line\n", StatusGAP},
		{"other command", base + "[download]\nonly-binary=:none:\n", StatusWEAK},
		{"unicode indentation", "[global]\ntrusted-host=example.test\n\u00a0only_binary=:all:\n", StatusGAP},
		{"ambiguous prefix", "[global]\n----only-binary=:all:\n", StatusGAP},
		{"ambiguous override", base + "[install]\n----only-binary=:none:\n", StatusGAP},
		{"invalid encoding", base + "#\xff\n", StatusGAP},
		{"control before separator", base + "[install]\nno-binary\x1f=example\n", StatusGAP},
		{"normalized", "[install]\nONLY_BINARY=:all:\n", StatusWEAK},
	}
}

func TestPipAmbiguousSelector(t *testing.T) {
	for _, text := range []string{"python\x1c=other", "----python=other", "trusted-host=example.test\n\u00a0python=other", "#\xff"} {
		if !pipMaySelectPython("[global]\n" + text + "\n") {
			t.Fatal("did not withhold probe on ambiguous input")
		}
	}
}

func TestPipFileEvidence(t *testing.T) {
	for _, tc := range pipFileCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			if got := pipFileBlocksSources([]byte(tc.body)); got != (tc.want == StatusWEAK) {
				t.Errorf("got %v for %s", got, tc.name)
			}
		})
	}
}

func TestRootPipFileEvidence(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range pipFileCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dirs("/etc", "/etc/uv")
			tr.Dirs(root.PipConfigDir)
			tr.File("/etc/uv/uv.toml", "no-build=true\n", 0, 0, 0644)
			tr.File("/etc/npmrc", "ignore-scripts=true\n", 0, 0, 0644)
			tr.File(root.PipConfigDir+"/pip.conf", tc.body, 0, 0, 0644)
			r, err := trust.Open(tr.Root)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			rep := Run(Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 0, Now: fixedNow})
			row := findRow(t, rep, "pip system config")
			if row.Status != tc.want || row.Evidence != EvidencePresent || strings.Contains(row.Detail, "signature") || strings.Contains(row.Detail, "PrivateMarker") {
				t.Errorf("got %+v, want %s from file settings", row, tc.want)
			}
			for _, mode := range []string{"any", "config"} {
				if (rep.ExitCode(false, mode) == 1) != (tc.want == StatusGAP) {
					t.Errorf("incorrect %s exit", mode)
				}
			}
		})
	}
}

func TestGradleFileEvidence(t *testing.T) {
	const file = "/home/u/.gradle/init.d/supply-chain-security.gradle"
	body := string(defaultFile(t, render.GradleInit))
	for _, tc := range []struct{ name, script, want string }{
		{"rendered", body, StatusWEAK},
		{"empty", "", StatusGAP},
		{"placeholder", "// Managed by supply-chain-harden\n", StatusGAP},
		{"commented", "/*\n" + body + "\n*/", StatusGAP},
		{"changed", "return\n" + body, StatusGAP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"gradle": {}}, files: map[string]string{file: tc.script}})
			row := findRow(t, r, "gradle HTTPS-only repos")
			if row.Status != tc.want || row.Evidence != EvidencePresent || (r.ExitCode(false, "config") == 1) != (tc.want == StatusGAP) {
				t.Errorf("got %+v, want %s", row, tc.want)
			}
		})
	}
}
