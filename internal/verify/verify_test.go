//go:build linux || darwin

package verify

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

var fixedNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func findRow(t *testing.T, r Report, protection string) Row {
	t.Helper()
	for _, row := range r.Rows {
		if row.Protection == protection {
			return row
		}
	}
	t.Fatalf("missing row %q in %+v", protection, r.Rows)
	return Row{}
}

func assertCountInvariant(t *testing.T, r Report) {
	t.Helper()
	sum := r.Result.Gaps + r.Result.Weaks + r.Result.OK + r.Result.NADesign + r.Result.NAAbsent
	if sum != len(r.Rows) {
		t.Fatalf("count invariant broken: %d+%d+%d+%d+%d = %d != len(rows) %d",
			r.Result.Gaps, r.Result.Weaks, r.Result.OK, r.Result.NADesign, r.Result.NAAbsent, sum, len(r.Rows))
	}
}

func TestJSONContractAndTableFormatting(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/etc/profile.d", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/home", "/home/u", "/home/u/.config")
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	rep := Run(Options{
		Resolver: r,
		Allow:    root.DefaultAllowlist(),
		Policy:   trust.Root(),
		EUID:     1000,
		Home:     "/home/u",
		JVMHome:  "/home/u",
		Hostname: "my\x1b[31mhost\nfake",
		Now:      fixedNow,
		Env:      map[string]string{"PATH": "/usr/bin"},
		RunToolFn: func(string, []string, ...string) (string, bool) {
			return "", false
		},
	})
	assertCountInvariant(t, rep)
	if strings.ContainsAny(rep.Scope, "\x1b\n\r") {
		t.Fatalf("scope leaked control/ANSI bytes: %q", rep.Scope)
	}
	if rep.Surface != "role" || rep.Generated != "2026-12-08T12:00:00Z" {
		t.Fatalf("unexpected header: surface=%q generated=%q", rep.Surface, rep.Generated)
	}

	var jb bytes.Buffer
	if err := FormatJSON(&jb, rep); err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(jb.Bytes(), &raw); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, jb.String())
	}
	for _, k := range []string{"surface", "scope", "generated", "declared_intent_recorded", "min_age_hours", "result", "rows"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("JSON missing top-level key %q", k)
		}
	}
	rows := raw["rows"].([]any)
	for i, item := range rows {
		m := item.(map[string]any)
		if len(m) != 4 {
			t.Fatalf("row %d has %d keys (%v); want exact 4", i, len(m), m)
		}
		for _, k := range []string{"status", "evidence", "protection", "detail"} {
			if _, ok := m[k]; !ok {
				t.Errorf("row %d missing key %q", i, k)
			}
		}
	}

	var tb bytes.Buffer
	FormatTable(&tb, rep, FormatOptions{Verbose: false})
	if !strings.Contains(tb.String(), "STATUS EVIDENCE") || !strings.Contains(tb.String(), "--verbose") || !strings.Contains(tb.String(), "RESULT:") {
		t.Fatalf("table missing header/footer:\n%s", tb.String())
	}
	if got := condenseDetail("First sentence here. Second sentence omitted."); got != "First sentence here" {
		t.Fatalf("condenseDetail = %q", got)
	}
	long := strings.Repeat("a", 80)
	if got := condenseDetail(long); len(got) != 66 || !strings.HasSuffix(got, "...") {
		t.Fatalf("condenseDetail long = %q (len=%d)", got, len(got))
	}
}

func TestRootModeIsZeroExecAndZeroEnv(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dirs("/etc", "/etc/profile.d", "/etc/uv", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/work/ws")
	tr.File("/etc/npmrc", "ignore-scripts=true\n", 0, 0, 0o644)
	tr.File("/etc/pip.conf", "[global]\nonly-binary = :all:\n", 0, 0, 0o644)
	tr.File("/etc/uv/uv.toml", "no-build = true\n", 0, 0, 0o644)
	tr.File("/etc/profile.d/supply-chain-hardening.sh", "export NPM_CONFIG_IGNORE_SCRIPTS=true\n", 0, 0, 0o644)
	// Hostile non-root checkout .npmrc must NEVER cause any tool exec or gap in root mode.
	tr.File("/work/ws/.npmrc", "ignore-scripts=false\nlogs-dir=/etc/evil\n", testfs.UID, testfs.UserGID, 0o644)
	// Non-root binary planted in /usr/local/bin must be flagged WEAK without opening.
	tr.File("/usr/local/bin/npm", "#!/bin/sh\necho pwned\n", testfs.UID, testfs.UserGID, 0o755)
	// World-readable /etc/npmrc with secret must warn by key label ONLY (zero secret leak).
	const secret = "ROOT_SUPER_SECRET_TOKEN_XYZ"
	tr.File("/etc/npmrc", "ignore-scripts=true\n//corp.example/:_authToken="+secret+"\n", 0, 0, 0o644)

	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	called := false
	rep := Run(Options{
		Resolver: r,
		Allow:    root.DefaultAllowlist(),
		Policy:   trust.Root(),
		EUID:     0,
		WorkDir:  "/work/ws",
		Hostname: "ignored-as-root",
		Now:      fixedNow,
		Env:      map[string]string{"POETRY_HOME": "/evil", "NPM_CONFIG_USERCONFIG": "/evil"},
		RunToolFn: func(string, []string, ...string) (string, bool) {
			called = true
			return "SHOULD_NOT_RUN", true
		},
	})
	assertCountInvariant(t, rep)
	if called {
		t.Fatal("root mode invoked RunToolFn")
	}
	if rep.Scope != "on this host" {
		t.Fatalf("root scope = %q; want 'on this host'", rep.Scope)
	}
	if row := findRow(t, rep, "root zero-exec mode"); row.Status != StatusWEAK {
		t.Fatalf("root zero-exec mode = %+v", row)
	}
	if row := findRow(t, rep, "root tool directory ownership"); row.Status != StatusWEAK || !strings.Contains(row.Detail, "/usr/local/bin/npm") {
		t.Fatalf("expected non-root npm flagged: %+v", row)
	}
	credRow := findRow(t, rep, "system npmrc credentials")
	if credRow.Status != StatusWEAK || !strings.Contains(credRow.Detail, "_authToken") {
		t.Fatalf("expected credential key warning: %+v", credRow)
	}
	var jb bytes.Buffer
	_ = FormatJSON(&jb, rep)
	if strings.Contains(jb.String(), secret) || strings.Contains(jb.String(), "corp.example") {
		t.Fatalf("secret or hostname leaked in output:\n%s", jb.String())
	}
}

func TestUserProbesBeforeNullStaleCutoffRedirectAndDrift(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/etc/profile.d", "/usr", "/usr/bin", "/usr/local/go/bin", "/home/u/.config/supply-chain-hardening", "/home/u/.config/uv", "/home/u/.bundle", "/home/u/proj")
	// Fake trusted executables.
	for _, p := range []string{"/usr/bin/npm", "/usr/bin/uv", "/usr/bin/python3", "/usr/local/go/bin/go", "/usr/bin/composer", "/usr/bin/bundle"} {
		tr.File(p, "#!/bin/sh\n", 0, 0, 0o755)
	}
	// User record with home_only=false, but /etc/npmrc and root record are MISSING -> rebuild drift GAP!
	tr.File("/home/u/.config/supply-chain-hardening/record.json",
		`{"schema":"sch.record/v1","intent":{"applied_at":"2026-12-08T00:00:00Z","release_age_hours":48,"env_layer":true,"home_only":false},"files":{}}`,
		0, 0, 0o644)
	// Stale uv cutoff (120h old vs 48h + 24h grace).
	tr.File("/home/u/.config/uv/uv.toml", "no-build = true\nexclude-newer = \"2026-12-03T12:00:00Z\"\nindex-strategy = \"first-index\"\n", 0, 0, 0o644)
	tr.File("/home/u/.bundle/config", "---\nBUNDLE_FROZEN: \"true\"\n", 0, 0, 0o644)
	// User ~/.npmrc with our marker + wildcard exclude.
	tr.File("/home/u/.npmrc", npmrc.BeginPrefix+" x\nignore-scripts=true\n"+npmrc.End+"\nmin-release-age-exclude[]=@priv-secret/*\n", 0, 0, 0o600)
	// Hostile repo-local .npmrc.
	tr.File("/home/u/proj/.npmrc", "ignore-scripts=false\nbefore=2099-01-01\n", 0, 0, 0o644)

	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	const envSecret = "ENV_REDIRECT_SECRET_VALUE_777"
	var sawNpmLogsDir bool
	rep := Run(Options{
		Resolver: r,
		Allow:    root.DefaultAllowlist(),
		Policy:   trust.Root(),
		EUID:     1000,
		Home:     "/home/u",
		JVMHome:  "/home/u",
		WorkDir:  "/home/u/proj",
		Hostname: "agent-vm",
		Now:      fixedNow,
		Env: map[string]string{
			"PATH":                      "/usr/bin", // deliberately omits /usr/local/go/bin
			"NPM_CONFIG_IGNORE_SCRIPTS": "true",     // safe value must NOT be flagged
			"PIP_CONFIG_FILE":           envSecret,  // must flag NAME ONLY, never value!
			"COMPOSER_SKIP_SCRIPTS":     "1",
		},
		RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
			joined := strings.Join(args, " ")
			switch {
			case strings.HasSuffix(bin, "/npm") && joined == "--version":
				return "11.12.0\n", true
			case strings.HasSuffix(bin, "/npm") && strings.HasPrefix(joined, "config list --json"):
				for _, a := range args {
					if strings.HasPrefix(a, "--logs-dir=") {
						sawNpmLogsDir = true
					}
				}
				// Explicit `before: null` must be caught as GAP!
				return `{"ignore-scripts":true,"min-release-age":2,"before":null}`, true
			case strings.HasSuffix(bin, "/uv") && joined == "--version":
				return "uv 0.11.16\n", true
			case strings.HasSuffix(bin, "/python3") && joined == "-m pip --version":
				return "pip 24.0 from /usr/lib/python3/dist-packages/pip\n", true
			case strings.HasSuffix(bin, "/python3") && joined == "-m pip config list":
				return "global.only-binary=':all:'\n", true
			case strings.HasSuffix(bin, "/go") && strings.HasPrefix(joined, "env -json"):
				return `{"GOTOOLCHAIN":"local","GOSUMDB":"sum.golang.org","GONOSUMDB":"","GOPRIVATE":"","GOENV":"/home/u/.config/go/env","GOFLAGS":""}`, true
			case strings.HasSuffix(bin, "/composer") && strings.Contains(joined, "--version"):
				return "Composer version 2.11.3 2026-12-01\n", true
			case strings.HasSuffix(bin, "/composer") && strings.Contains(joined, "config --global --list"):
				return "[allow-plugins] {}\n[audit.block-insecure] true\n[audit.block-abandoned] true\n[policy.cooldown] 172800\n", true
			case strings.HasSuffix(bin, "/bundle") && joined == "--version":
				return "Bundler version 2.4.20\n", true
			}
			return "", false
		},
	})
	assertCountInvariant(t, rep)
	if !sawNpmLogsDir {
		t.Fatal("npm config list did not pass --logs-dir")
	}
	if row := findRow(t, rep, "system layer rebuild drift"); row.Status != StatusGAP {
		t.Fatalf("rebuild drift = %+v; want GAP", row)
	}
	if row := findRow(t, rep, "npm age gate"); row.Status != StatusGAP || !strings.Contains(row.Detail, "before") {
		t.Fatalf("npm before=null not caught: %+v", row)
	}
	if row := findRow(t, rep, "npm repo config override"); row.Status != StatusWEAK || !strings.Contains(row.Detail, "ignore-scripts") {
		t.Fatalf("npm repo override = %+v", row)
	}
	if row := findRow(t, rep, "uv age gate"); row.Status != StatusWEAK || !strings.Contains(row.Detail, "stale") {
		t.Fatalf("stale uv cutoff not flagged: %+v", row)
	}
	if row := findRow(t, rep, "go on this shell's PATH"); row.Status != StatusWEAK {
		t.Fatalf("go PATH reachability = %+v", row)
	}
	if row := findRow(t, rep, "composer publish-age gate"); row.Status != StatusOK {
		t.Fatalf("composer cooldown = %+v", row)
	}
	if row := findRow(t, rep, "composer lifecycle scripts blocked"); row.Status != StatusOK {
		t.Fatalf("composer scripts = %+v", row)
	}
	redir := findRow(t, rep, "env config-redirect vars")
	if redir.Status != StatusWEAK || !strings.Contains(redir.Detail, "PIP_CONFIG_FILE") || strings.Contains(redir.Detail, "NPM_CONFIG_IGNORE_SCRIPTS") {
		t.Fatalf("redirect row = %+v", redir)
	}
	if rep.DeclaredIntentRecorded == nil || *rep.DeclaredIntentRecorded != "2026-12-08" {
		t.Fatalf("declared_intent_recorded = %v", rep.DeclaredIntentRecorded)
	}
	if rep.MinAgeHours == nil || *rep.MinAgeHours != 48 {
		t.Fatalf("min_age_hours = %v", rep.MinAgeHours)
	}
	// Secret value & private npm org must NEVER leak anywhere in JSON or table.
	var jb bytes.Buffer
	_ = FormatJSON(&jb, rep)
	if strings.Contains(jb.String(), envSecret) || strings.Contains(jb.String(), "priv-secret") {
		t.Fatalf("secret leaked in JSON:\n%s", jb.String())
	}
	// tools_seen excludes host rows ("system", "env", "root") and contains graded tools.
	for _, excluded := range []string{"system", "env", "root"} {
		if slices.Contains(rep.Result.ToolsSeen, excluded) {
			t.Errorf("tools_seen unexpectedly contains %q: %v", excluded, rep.Result.ToolsSeen)
		}
	}
	for _, want := range []string{"npm", "uv", "pip", "go", "composer", "bundler"} {
		if !slices.Contains(rep.Result.ToolsSeen, want) {
			t.Errorf("tools_seen missing %q: %v", want, rep.Result.ToolsSeen)
		}
	}
}

func TestExitCodesStrictAndFailOn(t *testing.T) {
	rep := Report{
		Rows: []Row{
			{Status: StatusOK, Evidence: EvidenceParsed, Protection: "npm lifecycle scripts blocked", Detail: "ok"},
			{Status: StatusGAP, Evidence: EvidenceFunctional, Protection: "npm age gate", Detail: "old npm"},
			{Status: StatusWEAK, Evidence: EvidencePresent, Protection: "uv age gate", Detail: "file only"},
		},
		meta: []rowMeta{
			{},
			{class: ClassToolchain},
			{},
		},
	}
	rep.Result = ComputeResult(rep.Rows, rep.meta)
	if rep.ExitCode(false, "any") != 1 {
		t.Fatal("fail-on=any with toolchain gap should exit 1")
	}
	if rep.ExitCode(false, "config") != 0 {
		t.Fatal("fail-on=config with only toolchain gap should exit 0")
	}
	if rep.ExitCode(true, "config") != 1 {
		t.Fatal("strict + fail-on=config with WEAK should exit 1")
	}
	if rep.ExitCode(true, "never") != 0 {
		t.Fatal("fail-on=never must always exit 0")
	}
}

func TestNpmrc0600CredentialDoesNotWarn(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/etc/profile.d", "/usr/bin", "/usr/local/bin", "/home/u")
	tr.File("/etc/npmrc", "ignore-scripts=true\n//corp.example/:_authToken=SECRET\n", 0, 0, 0o600)
	tr.File("/home/u/.npmrc", "//corp.example/:_authToken=SECRET\n", 0, 0, 0o600)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rep := Run(Options{
		Resolver:  r,
		Allow:     root.DefaultAllowlist(),
		Policy:    trust.Root(),
		EUID:      1000,
		Home:      "/home/u",
		JVMHome:   "/home/u",
		Now:       fixedNow,
		Env:       map[string]string{"PATH": "/usr/bin"},
		RunToolFn: func(string, []string, ...string) (string, bool) { return "", false },
	})
	for _, row := range rep.Rows {
		if strings.Contains(row.Protection, "credentials") {
			t.Fatalf("0600 npmrc unexpectedly warned: %+v", row)
		}
	}
}

func TestScanNodeModulesCatchesNonRootFile(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dirs("/usr/local/bin", "/usr/bin", "/usr/local/lib/node_modules/npq", "/home/u")
	tr.File("/usr/local/lib/node_modules/npq/index.js", "module.exports = 1;\n", testfs.UID, testfs.UserGID, 0o644)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rep := Run(Options{
		Resolver:  r,
		Allow:     root.DefaultAllowlist(),
		Policy:    trust.Root(),
		EUID:      1000,
		Home:      "/home/u",
		JVMHome:   "/home/u",
		Now:       fixedNow,
		Env:       map[string]string{"PATH": "/usr/bin"},
		RunToolFn: func(string, []string, ...string) (string, bool) { return "", false },
	})
	row := findRow(t, rep, "root tool directory ownership")
	if row.Status != StatusWEAK || !strings.Contains(row.Detail, "/usr/local/lib/node_modules/npq/index.js") {
		t.Fatalf("expected non-root node_modules file caught: %+v", row)
	}
}
