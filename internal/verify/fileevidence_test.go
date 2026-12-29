//go:build linux || darwin || windows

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
			rep := Run(Options{blockSource: true, Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 0, Now: fixedNow})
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
			if row.Status != tc.want || row.Evidence != EvidencePresent || (r.ExitCode(false, "config") == 1) != (tc.want == StatusGAP) ||
				!strings.Contains(row.Detail, "only https and no dynamic or SNAPSHOT versions") {
				t.Errorf("got %+v, want %s", row, tc.want)
			}
		})
	}
}

// The Maven row is about wrong checksums. It does not ask for a mirror.
func TestMavenRowWithoutMirror(t *testing.T) {
	for _, of := range []string{"", "*", "central", "external:http:*"} {
		mirrors := ""
		if of != "" {
			mirrors = "<mirrors><mirror><id>m</id><url>https://repo.example.invalid/</url><mirrorOf>" + of + "</mirrorOf></mirror></mirrors>"
		}
		for policy, want := range map[string]string{"fail": StatusWEAK, "warn": StatusGAP} {
			file := "<settings>" + mirrors + "<profiles><profile><repositories><repository><id>central</id>" +
				"<releases><checksumPolicy>" + policy + "</checksumPolicy></releases></repository></repositories></profile></profiles></settings>\n"
			r, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"mvn": {}}, files: map[string]string{"/home/u/.m2/settings.xml": file}})
			if row := findRow(t, r, "maven settings honored"); row.Status != want || row.Evidence != EvidencePresent {
				t.Errorf("mirrorOf %q, %s: %+v", of, policy, row)
			}
		}
	}
}

func TestRenderedUserPolicies(t *testing.T) {
	const maven = "maven settings honored"
	const gradle = "gradle HTTPS-only repos"
	const nuget = "nuget config read by dotnet"
	const age = "uv age gate"
	const index = "uv dependency-confusion gate"
	const build = "uv sdist builds blocked"
	s := d631Setup{
		tools: map[string]map[string]string{
			"mvn": {}, "gradle": {}, "dotnet": {}, "uv": {"--version": "uv 0.13.15\n"},
		},
		files: map[string]string{
			"/home/u/.m2/settings.xml":                            string(defaultFile(t, render.UserPrefix+string(selfcheck.Maven))),
			"/home/u/.nuget/NuGet/NuGet.Config":                   string(defaultFile(t, render.UserPrefix+string(selfcheck.NuGet))),
			"/home/u/.gradle/init.d/supply-chain-security.gradle": string(defaultFile(t, render.GradleInit)),
			"/home/u/.config/uv/uv.toml":                          string(defaultFile(t, render.UserPrefix+string(selfcheck.UV))),
		},
	}
	for _, tc := range []struct{ key, value, gap string }{
		{"", "", ""},
		{"DOTNET_NUGET_SIGNATURE_VERIFICATION", "false", nuget},
		{"UV_EXCLUDE_NEWER", "0 hours", age},
		{"UV_INDEX_STRATEGY", "unsafe-best-match", index},
	} {
		t.Run("generated "+tc.key, func(t *testing.T) {
			s.env = map[string]string{"UV_NO_SYSTEM_CONFIG": "1"}
			if tc.key != "" {
				s.env[tc.key] = tc.value
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			for _, name := range []string{maven, gradle, nuget, age, build, index} {
				want := StatusWEAK
				if name == tc.gap {
					want = StatusGAP
				}
				if row := findRow(t, r, name); row.Status != want || row.Evidence != EvidencePresent {
					t.Errorf("want %s with file evidence, got %+v", want, row)
				}
			}
			if row := findRow(t, r, maven); !strings.Contains(row.Detail, "Only Maven 3.8.1 and later refuses http repositories") {
				t.Errorf("the row for Maven does not say which Maven refuses http: %+v", row)
			}
			if tc.gap == "" {
				row := findRow(t, r, age)
				if !strings.Contains(row.Detail, fixturePath("/home/u/.config/uv/uv.toml")) || !strings.Contains(row.Detail, "sets fresh cutoff 2026-12-06T00:00:00Z") {
					t.Errorf("did not recognize the rendered 48-hour policy: %+v", row)
				}
				if row := findRow(t, r, index); !strings.Contains(row.Detail, "sets index-strategy to first-index") {
					t.Errorf("missing first-index protection: %+v", row)
				}
			}
			if (r.ExitCode(false, "config") == 1) != (tc.gap != "") {
				t.Errorf("unexpected configuration exit: %+v", r.Result)
			}
		})
	}
}
