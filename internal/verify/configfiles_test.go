//go:build linux || darwin

package verify

import (
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// userRun is verify as uid 1000 with HOME /home/u over a fake root, the tools
// answering through stub.
func userRun(t *testing.T, tr *testfs.Tree, env map[string]string, stub func(bin string, env []string, args ...string) (string, bool)) Report {
	t.Helper()
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	if env == nil {
		env = map[string]string{"PATH": "/usr/bin"}
	}
	rep := Run(Options{blockSource: true, Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow, Env: env, RunToolFn: stub})
	assertCountInvariant(t, rep)
	return rep
}

// gapClass is the class of the GAP row for protection, as --fail-on=config sees it.
func gapClass(t *testing.T, rep Report, protection string) string {
	t.Helper()
	for i, row := range rep.Rows {
		if row.Protection == protection {
			if row.Status != StatusGAP {
				t.Fatalf("%s = %+v; want GAP", protection, row)
			}
			return rep.meta[i].class
		}
	}
	t.Fatalf("missing row %q", protection)
	return ""
}

// Cargo reads config.toml, not cooldown.toml
// (MEASURED, cargo 1.100.1), and nothing routes cargo through cargo-cooldown
// before Phase 3, so a cooldown.toml with the right window is a gap no re-run
// closes, not WEAK. CONTROL: a missing or short one stays a config gap.
func TestCargoCooldownNothingReadsItIsAGap(t *testing.T) {
	testfs.RequireRoot(t)
	none := func(string, []string, ...string) (string, bool) { return "", false }
	for _, c := range []struct {
		name, file, class, detail string
	}{
		{"read by nothing", "[cooldown]\n[registry]\nglobal-min-publish-age = \"48 hours\"\n", ClassToolchain, "nothing in force reads it"},
		{"CONTROL short window", "[registry]\nglobal-min-publish-age = \"12 hours\"\n", ClassConfig, "run sch apply"},
		{"CONTROL missing", "", ClassConfig, "cooldown.toml missing"},
	} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/home/u/.cargo")
		tr.File("/usr/bin/cargo", "#!/bin/sh\n", 0, 0, 0o755)
		if c.file != "" {
			tr.File("/home/u/.cargo/cooldown.toml", c.file, 0, 0, 0o644)
		}
		rep := userRun(t, tr, nil, none)
		if c.class == ClassToolchain && !strings.Contains(condenseDetail(findRow(t, rep, "cargo publish-age gate").Detail), c.detail) {
			t.Error("short cargo description omits the missing reader")
		}
		if got := gapClass(t, rep, "cargo publish-age gate"); got != c.class {
			t.Errorf("%s: class %q; want %q", c.name, got, c.class)
		}
		if row := findRow(t, rep, "cargo publish-age gate"); !strings.Contains(row.Detail, c.detail) || strings.Contains(row.Detail, "enforced once") {
			t.Errorf("%s: detail %q", c.name, row.Detail)
		}
	}
}

// `bun run` auto-install and bunx fetch-and-execute are gaps that need
// a wrapper, reported whether or not wrappers were asked for; the wrapper rows
// themselves stay as they were. CONTROL: no bun and no bunx, N/A.
func TestBunRunTimeHolesAreGaps(t *testing.T) {
	testfs.RequireRoot(t)
	stub := func(bin string, _ []string, args ...string) (string, bool) {
		if strings.HasSuffix(bin, "/bun") && strings.Join(args, " ") == "--version" {
			return "1.4.4\n", true
		}
		return "", false
	}
	for _, c := range []struct {
		name  string
		tools []string
		bunx  string // what the bunx row's detail must hold; "" = N/A
	}{
		{"bun and bunx", []string{"bun", "bunx"}, "bunx at /usr/bin/bunx"},
		{"bun only", []string{"bun"}, "bunx is not on PATH, but bun at"},
		{"bunx only", []string{"bunx"}, "bunx at /usr/bin/bunx"},
		{"CONTROL neither", nil, ""},
	} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/home/u")
		for _, tool := range c.tools {
			tr.File("/usr/bin/"+tool, "#!/bin/sh\n", 0, 0, 0o755)
		}
		rep := userRun(t, tr, nil, stub)
		for _, tool := range []string{"bun", "bunx"} {
			if slices.Contains(rep.Result.ToolsSeen, tool) != slices.Contains(c.tools, tool) {
				t.Errorf("%s: tools_seen = %v, installed %v", c.name, rep.Result.ToolsSeen, c.tools)
			}
		}
		hasBun := len(c.tools) > 0 && c.tools[0] == "bun"
		rt := findRow(t, rep, "bun runtime auto-install blocked")
		switch {
		case hasBun && gapClass(t, rep, "bun runtime auto-install blocked") != ClassToolchain:
			t.Errorf("%s: runtime row is not a toolchain gap", c.name)
		case hasBun && !strings.Contains(rt.Detail, "Phase 3"):
			t.Errorf("%s: runtime detail %q", c.name, rt.Detail)
		case !hasBun && rt.Status != StatusNA:
			t.Errorf("%s: runtime row %+v; want N/A", c.name, rt)
		}
		bx := findRow(t, rep, "bunx fetch-and-execute blocked")
		if c.bunx == "" {
			if bx.Status != StatusNA {
				t.Errorf("%s: bunx row %+v; want N/A", c.name, bx)
			}
		} else if gapClass(t, rep, "bunx fetch-and-execute blocked") != ClassToolchain || !strings.Contains(bx.Detail, c.bunx) {
			t.Errorf("%s: bunx row %+v", c.name, bx)
		}
		for _, row := range []Row{rt, bx} {
			if row.Status == StatusGAP && (!strings.Contains(row.Detail, "cannot confirm") || strings.Contains(row.Detail, "is not wrapped")) {
				t.Errorf("%s: unexpected claim about an unverified wrapper: %q", c.name, row.Detail)
			}
		}
		// The wrapper row is untouched: N/A BYDESIGN, wrappers not asked for.
		if w := findRow(t, rep, "bun PATH wrapper"); w.Status != StatusNA || w.Evidence != EvidenceByDesign {
			t.Errorf("%s: wrapper row changed: %+v", c.name, w)
		}
	}
}

// Decision 39: a weak value the go/env file sets is a gap whose row names
// the file and says a re-run keeps it. CONTROL: the same weak value with no
// go/env file says re-run sch apply. The verifier asks GOTOOLCHAIN only with
// `go env GOTOOLCHAIN` and pins GOTOOLCHAIN=local for `go env -json`, so a
// go/env naming another go downloads nothing (MEASURED, go 1.25.14).
func TestGoWeakValueFromGoEnvFile(t *testing.T) {
	testfs.RequireRoot(t)
	for _, c := range []struct {
		name, file, want string
	}{
		{"file sets it", "GOSUMDB=off\nGONOSUMDB=\nGOPRIVATE=\nGOTOOLCHAIN=go1.99.0\n", "sets GOSUMDB there; sch apply keeps"},
		{"CONTROL no file", "", "re-run sch apply"},
	} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/home/u/.config/go")
		tr.File("/usr/bin/go", "#!/bin/sh\n", 0, 0, 0o755)
		if c.file != "" {
			tr.File("/home/u/.config/go/env", c.file, 0, 0, 0o644)
		}
		var calls []string
		rep := userRun(t, tr, nil, func(bin string, env []string, args ...string) (string, bool) {
			j := strings.Join(args, " ")
			if !strings.HasSuffix(bin, "/go") {
				return "", false
			}
			calls = append(calls, j)
			if !slices.Contains(env, "TEST_TELEMETRY_DIR=/dev/null") {
				t.Errorf("go env can initialize telemetry: %s", j)
			}
			switch {
			case j == "env GOTOOLCHAIN":
				for _, e := range env {
					if strings.HasPrefix(e, "GOTOOLCHAIN=") {
						t.Errorf("go env GOTOOLCHAIN ran with %s", e)
					}
				}
				return "go1.99.0\n", true
			case strings.HasPrefix(j, "env -json"):
				if strings.Contains(j, "GOTOOLCHAIN") || env[len(env)-1] != "GOTOOLCHAIN=local" {
					t.Errorf("go env -json would switch toolchains: %q %v", j, env)
				}
				return `{"GOSUMDB":"off","GONOSUMDB":"","GOPRIVATE":"","GOENV":"/home/u/.config/go/env","GOFLAGS":"","GOWORK":"","GO111MODULE":""}`, true
			}
			return "", false
		})
		if len(calls) != 2 {
			t.Errorf("%s: go ran %v", c.name, calls)
		}
		var table strings.Builder
		FormatTable(&table, rep, FormatOptions{})
		if !strings.Contains(table.String(), "configuration gap(s)") || strings.Contains(table.String(), "fixable by re-running") {
			t.Errorf("%s: summary must distinguish configuration from toolchain gaps without promising a repair", c.name)
		}
		row := findRow(t, rep, "go checksum verification")
		if strings.Contains(row.Detail, "GONOSUMDB") || strings.Contains(row.Detail, "GOPRIVATE") {
			t.Errorf("listed a default as conflicting: %+v", row)
		}
		if row.Status != StatusGAP || !strings.Contains(row.Detail, c.want) {
			t.Errorf("%s: %+v; want %q", c.name, row, c.want)
		}
		tc := findRow(t, rep, "go toolchain switching")
		if tc.Status != StatusGAP || (c.file != "" && !strings.Contains(tc.Detail, "sets GOTOOLCHAIN there")) {
			t.Errorf("%s: toolchain row %+v", c.name, tc)
		}
	}
}

// Go preserves a carriage return in a file value. Only the linefeed
// terminating the answer to go env is part of the output format.
func TestGoToolchainExact(t *testing.T) {
	for _, tc := range []struct{ answer, want string }{
		{"local\n", StatusOK}, {"local\r\n", StatusGAP}, {" local\n", StatusGAP},
		{"local \n", StatusGAP}, {"local\nextra\n", StatusGAP},
	} {
		goTool := map[string]string{"env GOTOOLCHAIN": tc.answer, d60GoEnvArgs: d60GoEnvOut}
		rep, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"go": goTool}})
		if r := findRow(t, rep, "go toolchain switching"); r.Status != tc.want {
			t.Errorf("%q: got %+v, want %s", tc.answer, r, tc.want)
		}
	}
}

func TestBunRuntimeProjectCopy(t *testing.T) {
	const runtimeRow = "bun runtime auto-install blocked"
	const bunxRow = "bunx fetch-and-execute blocked"
	for _, tc := range []struct {
		project, installed string
		rows               []string
	}{
		{"bun", "", []string{runtimeRow, bunxRow}},
		{"bunx", "", []string{bunxRow}},
		{"bunx", "bun", []string{bunxRow}},
		{"bun", "bunx", []string{runtimeRow}},
	} {
		s := d631Setup{
			env:   map[string]string{"PATH": "/work/ws/bin:/usr/bin"},
			files: map[string]string{"/work/ws/.git/config": "", "/work/ws/bin/" + tc.project: "#!/bin/sh\n"},
			tools: map[string]map[string]string{},
		}
		if tc.installed != "" {
			s.tools[tc.installed] = map[string]string{"--version": "1.4.5\n"}
		}
		rep, _ := d631Run(t, s)
		if tc.project == "bunx" && !slices.Contains(rep.Result.ToolsSeen, "bunx") {
			t.Error("the skipped bunx copy is missing from tools_seen")
		}
		for _, p := range tc.rows {
			if r := findRow(t, rep, p); r.Status != StatusGAP || r.Evidence != EvidencePresent || !strings.Contains(r.Detail, "project directory") {
				t.Errorf("project %s, installed %q: %+v", tc.project, tc.installed, r)
			}
		}
	}
}

// Go reports the same effective exemption for both keys in these cases.
// Only the final nonempty assignment requires changing GONOSUMDB too.
func TestGoChecksumInherited(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct {
		name, settings, want string
	}{
		{"absent", "", "GOPRIVATE"},
		{"empty", "GONOSUMDB=\n", "GOPRIVATE"},
		{"cleared", "GONOSUMDB=corp.example.test\nGONOSUMDB=\n", "GOPRIVATE"},
		{"explicit", "GONOSUMDB=\nGONOSUMDB=corp.example.test\n", "GONOSUMDB, GOPRIVATE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dirs("/etc", "/usr/bin", "/home/u/.config/go")
			tr.File("/usr/bin/go", "#!/bin/sh\n", 0, 0, 0o755)
			tr.File("/home/u/.config/go/env", "GOPRIVATE=corp.example.test\n"+tc.settings, 0, 0, 0o600)
			rep := userRun(t, tr, nil, func(bin string, env []string, args ...string) (string, bool) {
				switch strings.Join(args, " ") {
				case "env GOTOOLCHAIN":
					return "local\n", true
				case d60GoEnvArgs:
					return `{"GOSUMDB":"sum.golang.org","GONOSUMDB":"corp.example.test","GOPRIVATE":"corp.example.test","GOENV":"/home/u/.config/go/env","GOFLAGS":"","GOWORK":"","GO111MODULE":""}`, true
				}
				return "", false
			})
			row := findRow(t, rep, "go checksum verification")
			if row.Status != StatusGAP || !strings.Contains(row.Detail, "sets "+tc.want+" there") ||
				strings.Contains(row.Detail, "corp.example.test") || (tc.want == "GOPRIVATE" && strings.Contains(row.Detail, "GONOSUMDB")) {
				t.Errorf("wrong file guidance: %+v", row)
			}
			var table strings.Builder
			FormatTable(&table, rep, FormatOptions{})
			if !strings.Contains(table.String(), tc.want) {
				t.Errorf("table omitted %q: %s", tc.want, condenseDetail(row.Detail))
			}
		})
	}
}

func TestGoChecksumReadLimit(t *testing.T) {
	testfs.RequireRoot(t)
	for _, size := range []int{maxConfigBytes, maxConfigBytes + 1} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/home/u/.config/go")
		tr.File("/usr/bin/go", "#!/bin/sh\n", 0, 0, 0o755)
		const start = "GOPRIVATE=corp.example.test\nGONOSUMDB=\nGOTOOLCHAIN=auto\n#"
		tr.File("/home/u/.config/go/env", start+strings.Repeat("x", size-len(start)), 0, 0, 0o600)
		rep := userRun(t, tr, nil, func(bin string, env []string, args ...string) (string, bool) {
			switch strings.Join(args, " ") {
			case "env GOTOOLCHAIN":
				return "auto\n", true
			case d60GoEnvArgs:
				return `{"GOSUMDB":"sum.golang.org","GONOSUMDB":"corp.example.test","GOPRIVATE":"corp.example.test","GOENV":"/home/u/.config/go/env","GOFLAGS":"","GOWORK":"","GO111MODULE":""}`, true
			}
			return "", false
		})
		for _, name := range []string{"go checksum verification", "go toolchain switching"} {
			row := findRow(t, rep, name)
			if row.Status != StatusGAP || strings.Contains(row.Detail, "re-run sch apply") ||
				strings.Contains(row.Detail, "GONOSUMDB") || strings.Contains(row.Detail, "corp.example.test") {
				t.Errorf("%d bytes: %+v", size, row)
			}
			if size == maxConfigBytes && !strings.Contains(row.Detail, "sets ") ||
				size > maxConfigBytes && !strings.Contains(row.Detail, "could not confirm") {
				t.Errorf("%d bytes: unexpected source guidance: %+v", size, row)
			}
		}
	}
}

// The toolchain answer and the caller's settings remain usable when the
// separate JSON command fails or produces incomplete output.
func TestGoIndependentResults(t *testing.T) {
	for _, tc := range []struct {
		name, answer, raw, key, value string
		wantTC, tcClass, sumClass     string
	}{
		{"local", "local\n", "", "", "", StatusOK, "", ClassToolchain},
		{"truncated", "auto\n", `{"GOENV":"/tmp/somewhere",`, "", "", StatusGAP, ClassConfig, ClassToolchain},
		{"both failed", "", "", "", "", StatusGAP, ClassToolchain, ClassToolchain},
		{"caller toolchain", "local\n", "", "GOTOOLCHAIN", "auto", StatusGAP, ClassConfig, ClassToolchain},
		{"caller checksum", "local\n", "", "GOSUMDB", "off", StatusWEAK, "", ClassConfig},
		{"truncated with override", "local\n", `{"GOENV":`, "GOTOOLCHAIN", "auto", StatusGAP, ClassConfig, ClassToolchain},
		{"trailing space", "local\n", d60GoEnvOut, "GOTOOLCHAIN", "local ", StatusGAP, ClassConfig, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tool, env := map[string]string{}, map[string]string{}
			if tc.answer != "" {
				tool["env GOTOOLCHAIN"] = tc.answer
			}
			if tc.raw != "" {
				tool[d60GoEnvArgs] = tc.raw
			}
			if tc.key != "" {
				env[tc.key] = tc.value
			}
			rep, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"go": tool}, env: env})
			check := func(name, status, class string) {
				t.Helper()
				r := findRow(t, rep, name)
				i := slices.Index(rep.Rows, r)
				evidence := EvidenceParsed
				if class == ClassToolchain || class == ClassConfig && tc.key != "" {
					evidence = EvidencePresent
				}
				if r.Evidence != evidence {
					t.Errorf("%s: want %s evidence, got %+v", name, evidence, r)
				}
				if r.Status != status || rep.meta[i].class != class {
					t.Errorf("want %s/%s, got %+v class %q", status, class, r, rep.meta[i].class)
				}
			}
			check("go toolchain switching", tc.wantTC, tc.tcClass)
			if tc.sumClass == "" {
				check("go checksum verification", StatusWEAK, "")
			} else {
				check("go checksum verification", StatusGAP, tc.sumClass)
			}
			wantExit := 0
			if tc.tcClass == ClassConfig || tc.sumClass == ClassConfig {
				wantExit = 1
			}
			if got := rep.ExitCode(false, "config"); got != wantExit {
				t.Errorf("--fail-on=config exit %d, want %d", got, wantExit)
			}
			if tc.key != "" && !strings.Contains(zfu3Row(rep, "env config-redirect vars").Detail, tc.key) {
				t.Errorf("missing session warning for %s", tc.key)
			}
			if tc.answer == "auto\n" && !strings.Contains(findRow(t, rep, "go toolchain switching").Detail, "could not confirm") {
				t.Error("missing source uncertainty")
			}
		})
	}
}
