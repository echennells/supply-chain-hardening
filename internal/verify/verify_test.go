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

func testPoetryDir() string {
	if goosDarwin {
		return "/home/u/Library/Application Support/pypoetry"
	}
	return "/home/u/.config/pypoetry"
}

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
	testfs.RequireRoot(t)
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
		Hostname: "my\x1b[31mhost\x1b]0;eviltitle\x07\u009b32m\u202e\nfake",
		Now:      fixedNow,
		Env:      map[string]string{"PATH": "/usr/bin"},
		RunToolFn: func(string, []string, ...string) (string, bool) {
			return "", false
		},
	})
	assertCountInvariant(t, rep)
	if strings.ContainsAny(rep.Scope, "\x1b\n\r\u009b\u202e") || strings.Contains(rep.Scope, "[31m") || strings.Contains(rep.Scope, "eviltitle") || strings.Contains(rep.Scope, "32m") {
		t.Fatalf("scope leaked control/ANSI/OSC/C1/bidi sequence: %q", rep.Scope)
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
	tr.Dirs(root.PipConfigDir)
	tr.File(root.PipConfigDir+"/pip.conf", "[global]\nonly-binary = :all:\n", 0, 0, 0o644)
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
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dirs("/etc", "/etc/profile.d", "/usr", "/usr/bin", "/usr/local/go/bin", "/home/u/.config/supply-chain-hardening", "/home/u/.config/uv", "/home/u/.composer", "/home/u/.bundle", "/home/u/proj")
	tr.File("/home/u/.composer/config.json", `{"config":{"allow-plugins":{}}}`, 0, 0, 0o644)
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
			"COMPOSER_SKIP_SCRIPTS":     "pre-install-cmd,post-install-cmd,pre-update-cmd,post-update-cmd,pre-status-cmd,post-status-cmd,pre-autoload-dump,post-autoload-dump,post-root-package-install,post-create-project-cmd,pre-archive-cmd,post-archive-cmd,pre-package-install,post-package-install,pre-package-update,post-package-update,pre-package-uninstall,post-package-uninstall,init,command,pre-file-download,post-file-download,pre-command-run,pre-pool-create,pre-operations-exec",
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
				// Explicit `before: null` must be caught via plain `npm config list`.
				return `{"ignore-scripts":true,"min-release-age":2,"before":null}`, true
			case strings.HasSuffix(bin, "/npm") && strings.HasPrefix(joined, "config list --logs-dir="):
				return "ignore-scripts = true\nmin-release-age = 2\nbefore = null\n", true
			case strings.HasSuffix(bin, "/uv") && joined == "--version":
				return "uv 0.11.16\n", true
			case strings.HasSuffix(bin, "/python3") && joined == "-m pip --version":
				return "pip 24.0 from /usr/lib/python3/dist-packages/pip\n", true
			case strings.HasSuffix(bin, "/python3") && joined == "-m pip config list --log /dev/null":
				return "global.only-binary=':all:'\n", true
			case strings.HasSuffix(bin, "/go") && joined == "env GOTOOLCHAIN":
				return "local", true
			case strings.HasSuffix(bin, "/go") && strings.HasPrefix(joined, "env -json"):
				return `{"GOTOOLCHAIN":"local","GOSUMDB":"sum.golang.org","GONOSUMDB":"","GOPRIVATE":"","GOENV":"/home/u/.config/go/env","GOFLAGS":""}`, true
			case strings.HasSuffix(bin, "/composer") && strings.Contains(joined, "--version"):
				return "Composer version 2.11.3 2026-12-01\n", true
			case strings.HasSuffix(bin, "/composer") && strings.Contains(joined, "config --list --file"):
				// Matches real composer 2.11.3: empty allow-plugins {} emits NO line.
				return "[audit.abandoned] fail\n[audit.block-insecure] true\n[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n[policy.cooldown.block] true\n[secure-http] true\n", true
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
	// tools_seen excludes host rows ("system", "env", "root") and non-canonical
	// binary names from PATH reachability ("python3", "bundle"), and contains graded tools.
	for _, excluded := range []string{"system", "env", "root", "python3", "bundle"} {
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
	testfs.RequireRoot(t)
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

func TestNpmBeforeUnsetVsExplicitAndPlainFailure(t *testing.T) {
	testfs.RequireRoot(t)
	cases := []struct {
		name       string
		jsonOut    string
		plainOut   string
		plainOK    bool
		env        map[string]string
		wantStatus string
	}{
		{
			name:       "unset default before:null in json is OK",
			jsonOut:    `{"ignore-scripts":true,"min-release-age":2,"before":null,"min-release-age-exclude":[]}`,
			plainOut:   "ignore-scripts = true\nmin-release-age = 2\n",
			plainOK:    true,
			wantStatus: StatusOK,
		},
		{
			name:       "explicit before=null in plain list is GAP",
			jsonOut:    `{"ignore-scripts":true,"min-release-age":2,"before":null}`,
			plainOut:   "ignore-scripts = true\nmin-release-age = 2\nbefore = null\n",
			plainOK:    true,
			wantStatus: StatusGAP,
		},
		{
			name:       "explicit before date in json is GAP",
			jsonOut:    `{"ignore-scripts":true,"min-release-age":2,"before":"2099-01-01T00:00:00.000Z"}`,
			plainOut:   "ignore-scripts = true\nmin-release-age = 2\nbefore = \"2099-01-01T00:00:00.000Z\"\n",
			plainOK:    true,
			wantStatus: StatusGAP,
		},
		{
			name:       "plain list failure with json before:null fails loud as WEAK",
			jsonOut:    `{"ignore-scripts":true,"min-release-age":2,"before":null}`,
			plainOK:    false,
			wantStatus: StatusWEAK,
		},
		{
			name:       "empty NPM_CONFIG_BEFORE env is GAP",
			jsonOut:    `{"ignore-scripts":true,"min-release-age":2,"before":null}`,
			plainOut:   "ignore-scripts = true\nmin-release-age = 2\n",
			plainOK:    true,
			env:        map[string]string{"PATH": "/usr/bin", "NPM_CONFIG_BEFORE": ""},
			wantStatus: StatusGAP,
		},
		{
			name:       "json wildcard min-release-age-exclude is WEAK",
			jsonOut:    `{"ignore-scripts":true,"min-release-age":2,"before":null,"min-release-age-exclude":["*"]}`,
			plainOut:   "ignore-scripts = true\nmin-release-age = 2\n",
			plainOK:    true,
			wantStatus: StatusWEAK,
		},
		{
			name:       "json scoped wildcard min-release-age-exclude is WEAK",
			jsonOut:    `{"ignore-scripts":true,"min-release-age":2,"before":null,"min-release-age-exclude":["@priv-org/*"]}`,
			plainOut:   "ignore-scripts = true\nmin-release-age = 2\n",
			plainOK:    true,
			wantStatus: StatusWEAK,
		},
		{
			name:       "mixed-case Npm_Config_Before env is GAP",
			jsonOut:    `{"ignore-scripts":true,"min-release-age":2,"before":null}`,
			plainOut:   "ignore-scripts = true\nmin-release-age = 2\n",
			plainOK:    true,
			env:        map[string]string{"PATH": "/usr/bin", "Npm_Config_Before": "null"},
			wantStatus: StatusGAP,
		},
		{
			name:       "mixed-case NPM_CONFIG_min_release_age=0 env is GAP",
			jsonOut:    `{"ignore-scripts":true,"min-release-age":2,"before":null}`,
			plainOut:   "ignore-scripts = true\nmin-release-age = 2\n",
			plainOK:    true,
			env:        map[string]string{"PATH": "/usr/bin", "NPM_CONFIG_min_release_age": "0"},
			wantStatus: StatusGAP,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dirs("/etc", "/usr/bin", "/home/u")
			tr.File("/usr/bin/npm", "#!/bin/sh\n", 0, 0, 0o755)
			r, err := trust.Open(tr.Root)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			env := tc.env
			if env == nil {
				env = map[string]string{"PATH": "/usr/bin"}
			}
			rep := Run(Options{
				Resolver: r,
				Allow:    root.DefaultAllowlist(),
				Policy:   trust.Root(),
				EUID:     1000,
				Home:     "/home/u",
				Now:      fixedNow,
				Env:      env,
				RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
					j := strings.Join(args, " ")
					switch {
					case j == "--version":
						return "11.21.3\n", true
					case strings.HasPrefix(j, "config list --json"):
						return tc.jsonOut, true
					case strings.HasPrefix(j, "config list --logs-dir="):
						return tc.plainOut, tc.plainOK
					}
					return "", false
				},
			})
			assertCountInvariant(t, rep)
			row := findRow(t, rep, "npm age gate")
			if row.Status != tc.wantStatus {
				t.Fatalf("got %+v; want status %s", row, tc.wantStatus)
			}
		})
	}
}

func TestComposerPipYarnBunBundlerUVAndCorruptUserRecord(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dirs("/etc", "/usr/bin", "/home/u/.config/supply-chain-hardening", "/home/u/.config/uv", "/home/u/.composer", "/home/u/.bundle")
	tr.File("/home/u/.composer/config.json", `{"config":{}}`, 0, 0, 0o644)
	for _, p := range []string{"/usr/bin/composer", "/usr/bin/python3", "/usr/bin/yarn", "/usr/bin/bun", "/usr/bin/bundle", "/usr/bin/uv"} {
		tr.File(p, "#!/bin/sh\n", 0, 0, 0o755)
	}
	// Corrupt user record must emit WEAK PRESENT rather than silently vanish.
	tr.File("/home/u/.config/supply-chain-hardening/record.json", "{not-json", 0, 0, 0o644)
	// Bun: stricter minimumReleaseAge (259200 >= 172800), but ignoreScripts only in a comment!
	tr.File("/home/u/.bunfig.toml", "[install]\n# ignoreScripts = true\nminimumReleaseAge = 259200\n", 0, 0, 0o644)
	// Bundler: BUNDLE_FROZEN is false even though another line contains "true".
	tr.File("/home/u/.bundle/config", "---\nBUNDLE_FROZEN: \"false\"\nOTHER_FLAG: \"true\"\nBUNDLE_COOLDOWN: \"1\"\n", 0, 0, 0o644)
	// UV: short relative span (12h < 48h) -> GAP, not unparsed WEAK.
	tr.File("/home/u/.config/uv/uv.toml", "no-build = true\nexclude-newer = \"12 hours\"\n", 0, 0, 0o644)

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
		Now:      fixedNow,
		Env: map[string]string{
			"PATH":                  "/usr/bin",
			"COMPOSER_SKIP_SCRIPTS": "pre-install-cmd,SECRET_CUSTOM_EVENT",
		},
		RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
			j := strings.Join(args, " ")
			switch {
			case strings.HasSuffix(bin, "/composer") && strings.Contains(j, "--version"):
				return "Composer version 2.11.3 2026-12-01\n", true
			case strings.HasSuffix(bin, "/composer") && strings.Contains(j, "config --list --file"):
				return "[allow-plugins.acme/priv-plugin] true\n[audit.block-insecure] true\n[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n[policy.cooldown.block] true\n[policy.cooldown.ignore.acme/priv-pkg] 1\n", true
			case strings.HasSuffix(bin, "/python3") && j == "-m pip --version":
				return "pip 26.1.2 from /usr/lib/python3/dist-packages/pip\n", true
			case strings.HasSuffix(bin, "/python3") && j == "-m pip config list --log /dev/null":
				return "global.only-binary=':all:'\nglobal.uploaded-prior-to='P08D'\n", true
			case strings.HasSuffix(bin, "/yarn") && j == "--version":
				return "4.10.3\n", true
			case strings.HasSuffix(bin, "/yarn") && j == "config get enableScripts":
				return "false\n", true
			case strings.HasSuffix(bin, "/yarn") && j == "config get npmMinimalAgeGate":
				// Yarn 4.10.3 parses "2d" as 2 minutes, NOT 2 days!
				return "2d\n", true
			case strings.HasSuffix(bin, "/yarn") && j == "config get npmPreapprovedPackages --json":
				return "[]\n", true
			case strings.HasSuffix(bin, "/bun") && j == "--version":
				return "1.3.0\n", true
			case strings.HasSuffix(bin, "/bundle") && j == "--version":
				return "Bundler version 4.0.13\n", true
			case strings.HasSuffix(bin, "/uv") && j == "--version":
				return "uv 0.11.16\n", true
			}
			return "", false
		},
	})
	assertCountInvariant(t, rep)

	if row := findRow(t, rep, "hardening user record"); row.Status != StatusWEAK {
		t.Fatalf("corrupt user record = %+v; want WEAK", row)
	}
	if row := findRow(t, rep, "composer plugin execution blocked"); row.Status != StatusGAP {
		t.Fatalf("allowed plugin = %+v; want GAP", row)
	}
	if row := findRow(t, rep, "composer publish-age gate"); row.Status != StatusWEAK {
		t.Fatalf("scoped cooldown ignore = %+v; want WEAK", row)
	}
	if row := findRow(t, rep, "composer lifecycle scripts blocked"); row.Status != StatusGAP {
		t.Fatalf("partial COMPOSER_SKIP_SCRIPTS = %+v; want WEAK", row)
	}
	if row := findRow(t, rep, "pip native age gate"); row.Status != StatusOK {
		t.Fatalf("pip 26.1 P08D = %+v; want OK", row)
	}
	if row := findRow(t, rep, "yarn age gate"); row.Status != StatusGAP {
		t.Fatalf("yarn 4.10.3 2d = %+v; want GAP", row)
	}
	if row := findRow(t, rep, "bun install scripts blocked"); row.Status != StatusGAP {
		t.Fatalf("commented bun ignoreScripts = %+v; want GAP", row)
	}
	if row := findRow(t, rep, "bun install age gate"); row.Status != StatusWEAK {
		t.Fatalf("bun minimumReleaseAge 259200 = %+v; want WEAK PRESENT", row)
	}
	if row := findRow(t, rep, "bundler lockfile pinning"); row.Status != StatusGAP {
		t.Fatalf("bundler frozen=false = %+v; want GAP", row)
	}
	if row := findRow(t, rep, "bundler publish-age gate"); row.Status != StatusGAP {
		t.Fatalf("bundler cooldown=1d (<2d) = %+v; want GAP", row)
	}
	if row := findRow(t, rep, "uv age gate"); row.Status != StatusGAP {
		t.Fatalf("uv short relative 12h = %+v; want GAP", row)
	}

	// Ensure private plugin/package names and raw env value never leak.
	var jb bytes.Buffer
	_ = FormatJSON(&jb, rep)
	for _, leak := range []string{"priv-plugin", "priv-pkg", "SECRET_CUSTOM_EVENT"} {
		if strings.Contains(jb.String(), leak) {
			t.Fatalf("leaked %q in JSON:\n%s", leak, jb.String())
		}
	}
}

func TestComposerPolicyFalseAndEnvCooldownAndPip260Duration(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dirs("/etc", "/usr/bin", "/home/u/.composer")
	tr.File("/home/u/.composer/config.json", `{"config":{}}`, 0, 0, 0o644)
	for _, p := range []string{"/usr/bin/composer", "/usr/bin/python3", "/usr/bin/yarn"} {
		tr.File(p, "#!/bin/sh\n", 0, 0, 0o755)
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// Case 1: policy=false disables both composer audit and cooldown; pip 26.0 rejects P2D; yarn 4.11.0 accepts "2d".
	rep := Run(Options{
		Resolver: r,
		Allow:    root.DefaultAllowlist(),
		Policy:   trust.Root(),
		EUID:     1000,
		Home:     "/home/u",
		Now:      fixedNow,
		Env:      map[string]string{"PATH": "/usr/bin"},
		RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
			j := strings.Join(args, " ")
			switch {
			case strings.HasSuffix(bin, "/composer") && strings.Contains(j, "--version"):
				return "Composer version 2.11.3\n", true
			case strings.HasSuffix(bin, "/composer") && strings.Contains(j, "config --list --file"):
				return "[policy] false\n[audit.block-insecure] true\n[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n", true
			case strings.HasSuffix(bin, "/python3") && j == "-m pip --version":
				return "pip 26.0.1 from /usr/lib/python3/dist-packages/pip\n", true
			case strings.HasSuffix(bin, "/python3") && j == "-m pip config list --log /dev/null":
				return "global.only-binary=':all:'\nglobal.uploaded-prior-to='P2D'\n", true
			case strings.HasSuffix(bin, "/yarn") && j == "--version":
				return "4.11.0\n", true
			case strings.HasSuffix(bin, "/yarn") && j == "config get enableScripts":
				return "false\n", true
			case strings.HasSuffix(bin, "/yarn") && j == "config get npmMinimalAgeGate":
				return "2d\n", true
			case strings.HasSuffix(bin, "/yarn") && j == "config get npmPreapprovedPackages --json":
				return "[]\n", true
			}
			return "", false
		},
	})
	if row := findRow(t, rep, "composer audit blocking"); row.Status != StatusGAP {
		t.Fatalf("composer policy=false audit = %+v; want GAP", row)
	}
	if row := findRow(t, rep, "composer publish-age gate"); row.Status != StatusGAP {
		t.Fatalf("composer policy=false cooldown = %+v; want GAP", row)
	}
	if row := findRow(t, rep, "pip native age gate"); row.Status != StatusGAP {
		t.Fatalf("pip 26.0 P2D = %+v; want GAP", row)
	}
	if row := findRow(t, rep, "yarn age gate"); row.Status != StatusOK {
		t.Fatalf("yarn 4.11.0 2d = %+v; want OK", row)
	}

	// Case 2: COMPOSER_POLICY=1 + COMPOSER_POLICY_COOLDOWN_PERIOD outranks config file.
	rep2 := Run(Options{
		Resolver: r,
		Allow:    root.DefaultAllowlist(),
		Policy:   trust.Root(),
		EUID:     1000,
		Home:     "/home/u",
		Now:      fixedNow,
		Env: map[string]string{
			"PATH":                            "/usr/bin",
			"COMPOSER_POLICY":                 "1",
			"COMPOSER_POLICY_COOLDOWN_PERIOD": "172800",
			"COMPOSER_POLICY_COOLDOWN_BLOCK":  "1",
		},
		RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
			j := strings.Join(args, " ")
			switch {
			case strings.HasSuffix(bin, "/composer") && strings.Contains(j, "--version"):
				return "Composer version 2.11.3\n", true
			case strings.HasSuffix(bin, "/composer") && strings.Contains(j, "config --list --file"):
				return "[policy] false\n[audit.block-insecure] true\n[audit.block-abandoned] true\n[policy.cooldown.block] false\n", true
			}
			return "", false
		},
	})
	if row := findRow(t, rep2, "composer audit blocking"); row.Status != StatusOK {
		t.Fatalf("COMPOSER_POLICY=1 audit = %+v; want OK", row)
	}
	if row := findRow(t, rep2, "composer publish-age gate"); row.Status != StatusOK {
		t.Fatalf("COMPOSER_POLICY_COOLDOWN_PERIOD = %+v; want OK", row)
	}
}

func TestSanitizeTextAndPureParsers(t *testing.T) {
	// Pure non-root test covering P2B1-7, P2B1-8, P2B1-11, P2B1-15 (and killing M12).
	got := sanitizeText("a\x1b[31mB\x1b]8;;https://evil\x07C\x1bPignored\x1b\\D\u009b32mE\u2028F\u202eG")
	if got != "aBCDE F G" {
		t.Fatalf("sanitizeText = %q; want %q", got, "aBCDE F G")
	}
	if !isEnvKeyName("pnpm_config_minimum_release_age") || !isEnvKeyName("pnpm_config_minimum_release_age_exclude") {
		t.Fatal("isEnvKeyName rejected lowercase pnpm_config_* key")
	}
	if vars := parseExportedEnv("export A=1\nexport pnpm_config_minimum_release_age=2880\nexport Q='[]'\nexport B=$HOME\n"); !slices.Equal(vars,
		[]envVar{{"A", "1", true}, {"B", "", false}, {"Q", "[]", true}, {"pnpm_config_minimum_release_age", "2880", true}}) {
		t.Fatalf("parseExportedEnv = %v", vars)
	}
	for _, line := range []string{"[policy.cooldown.ignore] [*]", "[policy.cooldown.ignore] [*/*]", "[policy.cooldown.ignore] [acme/a, *]"} {
		if cnt, wild := parseComposerCooldownIgnores(line); !wild || cnt == 0 {
			t.Fatalf("parseComposerCooldownIgnores(%q) = (%d, %v); want wildcard=true", line, cnt, wild)
		}
	}
	for _, tc := range []struct {
		in   string
		want int
	}{
		{"172800", 172800},
		{"48 hours", 172800},
		{"2 days", 172800},
		{"1 week", 604800},
		{"2w", 1209600},
		{"30 minutes", 1800},
		{"60 second", 60},
	} {
		if sec, ok := parseComposerPeriodSeconds(tc.in); !ok || sec != tc.want {
			t.Fatalf("parseComposerPeriodSeconds(%q) = (%d, %v); want %d", tc.in, sec, ok, tc.want)
		}
	}
	badDay := "9\x1b[31mINJ\nFAKE"
	var tb bytes.Buffer
	FormatTable(&tb, Report{Surface: "role", Scope: "on h", DeclaredIntentRecorded: &badDay}, FormatOptions{})
	if strings.Contains(tb.String(), "\x1b") || strings.Contains(tb.String(), "[31m") || strings.Contains(tb.String(), "9INJ\nFAKE") {
		t.Fatalf("FormatTable leaked raw DeclaredIntentRecorded:\n%q", tb.String())
	}
}

func TestRound1RegressionFixes(t *testing.T) {
	testfs.RequireRoot(t)

	// P2B1-1: non-root /usr/local/lib/node_modules and 0777 /usr/local/bin must fail closed WEAK, not OK.
	t.Run("untrusted root tool dirs fail closed", func(t *testing.T) {
		tr := testfs.New(t)
		tr.Dirs("/usr", "/usr/bin", "/usr/local", "/usr/local/lib", "/home/u")
		tr.Dir("/usr/local/bin", 0, 0, 0o777)
		tr.Dir("/usr/local/lib/node_modules", testfs.UID, testfs.UserGID, 0o755)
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
			Now:       fixedNow,
			Env:       map[string]string{"PATH": "/usr/bin"},
			RunToolFn: func(string, []string, ...string) (string, bool) { return "", false },
		})
		row := findRow(t, rep, "root tool directory ownership")
		if row.Status != StatusWEAK || !strings.Contains(row.Detail, "/usr/local/bin") || !strings.Contains(row.Detail, "/usr/local/lib/node_modules") {
			t.Fatalf("expected untrusted dirs flagged WEAK: %+v", row)
		}
	})

	// P2B1-13 & P2B1-14: commented /etc/npmrc fails closed GAP and root mode leaves tools_seen empty.
	t.Run("root commented npmrc is GAP and tools_seen empty", func(t *testing.T) {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin")
		tr.File("/etc/npmrc", "# ignore-scripts=true\nignore-scripts=false\n", 0, 0, 0o644)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		rep := Run(Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 0, Now: fixedNow})
		if row := findRow(t, rep, "npm system config"); row.Status != StatusGAP {
			t.Fatalf("commented /etc/npmrc = %+v; want GAP", row)
		}
		if len(rep.Result.ToolsSeen) != 0 {
			t.Fatalf("root zero-exec mode should have empty tools_seen, got %v", rep.Result.ToolsSeen)
		}
	})

	// P2B1-2, P2B1-3, P2B1-4, P2B1-6, P2B1-8, P2B1-15: pnpm version tier, pip disk fallback, NuGet, Go/Composer/npm env overrides, missing composer config.json, bracketed [*], unparsed pip duration.
	t.Run("pnpm tier pip fallback nuget env overrides composer no-file", func(t *testing.T) {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/usr/local/bin", "/home/u/.config/pip", "/home/u/.config/supply-chain-hardening", "/home/u/.nuget/NuGet", "/home/u/.m2", "/home/u/.cargo")
		for _, p := range []string{"/usr/bin/pnpm", "/usr/bin/python3", "/usr/bin/go", "/usr/bin/composer", "/usr/bin/npm", "/usr/bin/dotnet", "/usr/bin/mvn", "/usr/bin/cargo"} {
			tr.File(p, "#!/bin/sh\n", 0, 0, 0o755)
		}
		tr.File("/home/u/.config/supply-chain-hardening/record.json",
			`{"schema":"sch.record/v1","intent":{"applied_at":"2026-12-08T00:00:00Z","release_age_hours":48,"pnpm_block_exotic_subdeps":true,"home_only":true},"files":{}}`,
			0, 0, 0o644)
		tr.File("/home/u/.config/pip/pip.conf", "[global]\nuploaded-prior-to = P2D\n", 0, 0, 0o644)
		tr.File("/home/u/.nuget/NuGet/NuGet.Config", `<configuration><packageSources><clear /></packageSources><config><add key="signatureValidationMode" value="require" /></config><trustedSigners></trustedSigners></configuration>`, 0, 0, 0o644)
		tr.File("/home/u/.m2/settings.xml", `<settings><checksumPolicy>warn</checksumPolicy></settings>`, 0, 0, 0o644)
		tr.File("/home/u/.cargo/cooldown.toml", "global-min-publish-age = \"12 hours\"\n", 0, 0, 0o644)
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
			Now:      fixedNow,
			Env: map[string]string{
				"PATH":                          "/usr/bin",
				"Npm_Config_ignore_scripts":     "false",
				"GOSUMDB":                       "off",
				"GOTOOLCHAIN":                   "auto",
				"COMPOSER_NO_SECURITY_BLOCKING": "1",
			},
			RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
				j := strings.Join(args, " ")
				switch {
				case strings.HasSuffix(bin, "/pnpm") && j == "--version":
					return "10.15.1\n", true
				case strings.HasSuffix(bin, "/pnpm") && strings.HasPrefix(j, "config get ignore-scripts"):
					return "true\n", true
				case strings.HasSuffix(bin, "/pnpm") && strings.Contains(j, "release"):
					return "2880\n", true
				case strings.HasSuffix(bin, "/pnpm") && strings.Contains(j, "exotic"):
					return "true\n", true
				case strings.HasSuffix(bin, "/python3") && j == "-m pip --version":
					return "pip 26.1.2 from /usr/lib/python3/dist-packages/pip\n", true
				case strings.HasSuffix(bin, "/python3") && j == "-m pip config list --log /dev/null":
					// Only wheel.only-binary (wrong section) and no uploaded-prior-to!
					return "wheel.only-binary=':all:'\n", true
				case strings.HasSuffix(bin, "/go") && j == "env GOTOOLCHAIN":
					return "local", true
				case strings.HasSuffix(bin, "/go") && strings.HasPrefix(j, "env -json"):
					return `{"GOTOOLCHAIN":"local","GOSUMDB":"sum.golang.org","GONOSUMDB":"","GOPRIVATE":""}`, true
				case strings.HasSuffix(bin, "/composer") && strings.Contains(j, "--version"):
					return "Composer version 2.11.3\n", true
				case strings.HasSuffix(bin, "/composer") && strings.Contains(j, "config --list --file"):
					return "[audit.block-insecure] true\n[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n[policy.cooldown.block] true\n[policy.cooldown.ignore] [*]\n", true
				case strings.HasSuffix(bin, "/npm") && j == "--version":
					return "11.21.3\n", true
				case strings.HasSuffix(bin, "/npm") && strings.HasPrefix(j, "config list --json"):
					return `{"ignore-scripts":true,"min-release-age":2,"before":null}`, true
				case strings.HasSuffix(bin, "/npm") && strings.HasPrefix(j, "config list --logs-dir="):
					return "ignore-scripts = true\nmin-release-age = 2\n", true
				}
				return "", false
			},
		})
		for _, want := range []struct{ prot, st string }{
			{"pnpm age gate", StatusGAP},
			{"pnpm exotic-dep blocking", StatusGAP},
			{"pip source-build blocking", StatusGAP},
			{"pip native age gate", StatusGAP},
			{"nuget config read by dotnet", StatusWEAK},
			{"maven settings honored", StatusGAP},
			{"cargo publish-age gate", StatusGAP},
			{"npm lifecycle scripts blocked", StatusGAP},
			{"go checksum verification", StatusGAP},
			{"go toolchain switching", StatusGAP},
			{"composer config in effect", StatusGAP},
			{"composer audit blocking", StatusGAP},
			{"composer publish-age gate", StatusGAP},
		} {
			if row := findRow(t, rep, want.prot); row.Status != want.st {
				t.Errorf("%s = %+v; want %s", want.prot, row, want.st)
			}
		}
	})

	// P2B1-5: repo-override scanners fail closed on BOM, lone CR, JSON-escaped key, bare before, flow YAML, yarn-path, untrusted /tmp checkout.
	t.Run("repo overrides fail closed", func(t *testing.T) {
		tr := testfs.New(t)
		tr.Dirs("/usr/bin", "/home/u/p1", "/home/u/p2")
		tr.Dir("/tmp", 0, 0, 0o1777)
		tr.Dir("/tmp/hostile", testfs.UID, testfs.UserGID, 0o755)
		tr.File("/tmp/hostile/.npmrc", "ignore-scripts=false\n", testfs.UID, testfs.UserGID, 0o644)
		for _, p := range []string{"/usr/bin/npm", "/usr/bin/yarn", "/usr/bin/pnpm", "/usr/bin/composer"} {
			tr.File(p, "#!/bin/sh\n", 0, 0, 0o755)
		}
		tr.File("/home/u/p1/.npmrc", "\xef\xbb\xbf; c\r\"ignore\\u002dscripts\"=false\nbefore\n", 0, 0, 0o644)
		tr.File("/home/u/p1/.yarnrc.yml", "--- {enableScripts: true}\n", 0, 0, 0o644)
		tr.File("/home/u/p1/pnpm-workspace.yaml", "--- {minimumReleaseAge: 0}\n", 0, 0, 0o644)
		tr.File("/home/u/p1/composer.json", `{"config":{"al\u006cow-plugins":true}}`, 0, 0, 0o644)
		tr.File("/home/u/p2/.yarnrc", "yarn-path \"./evil.js\"\n", 0, 0, 0o644)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		stub := func(bin string, _ []string, args ...string) (string, bool) {
			j := strings.Join(args, " ")
			if j == "--version" || strings.Contains(j, "--version") {
				if strings.HasSuffix(bin, "/composer") {
					return "Composer version 2.11.3\n", true
				}
				return "11.21.3\n", true
			}
			if strings.HasSuffix(bin, "/composer") && strings.Contains(j, "config --list --file") {
				return "[secure-http] true\n", true
			}
			return "", false
		}
		rep1 := Run(Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", WorkDir: "/home/u/p1", Now: fixedNow, Env: map[string]string{"PATH": "/usr/bin"}, RunToolFn: stub})
		for _, prot := range []string{"npm repo config override", "yarn repo config override", "pnpm repo config override", "composer repo config override"} {
			if row := findRow(t, rep1, prot); row.Status != StatusWEAK {
				t.Errorf("p1 %s = %+v; want WEAK", prot, row)
			}
		}
		rep2 := Run(Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", WorkDir: "/home/u/p2", Now: fixedNow, Env: map[string]string{"PATH": "/usr/bin"}, RunToolFn: stub})
		if row := findRow(t, rep2, "yarn repo config override"); row.Status != StatusWEAK {
			t.Errorf("p2 yarn-path = %+v; want WEAK", row)
		}
		repTmp := Run(Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", WorkDir: "/tmp/hostile", Now: fixedNow, Env: map[string]string{"PATH": "/usr/bin"}, RunToolFn: stub})
		if row := findRow(t, repTmp, "npm repo config override"); row.Status != StatusWEAK {
			t.Errorf("/tmp/hostile npm override = %+v; want WEAK", row)
		}
	})

	// P2B1-15: unparsed pip P* value is never echoed verbatim; P2B1-16: single hook stays root mode.
	t.Run("pip unparsed P-duration not echoed and single hook stays root", func(t *testing.T) {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/home/u")
		tr.File("/usr/bin/python3", "#!/bin/sh\n", 0, 0, 0o755)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		rep := Run(Options{
			Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow,
			Env: map[string]string{"PATH": "/usr/bin"},
			RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
				j := strings.Join(args, " ")
				if j == "-m pip --version" {
					return "pip 26.1.2 from /x/pip\n", true
				}
				return "global.only-binary=':all:'\nglobal.uploaded-prior-to='P_SECRET_MALFORMED_XYZ'\n", true
			},
		})
		row := findRow(t, rep, "pip native age gate")
		if row.Status != StatusGAP || strings.Contains(row.Detail, "P_SECRET_MALFORMED_XYZ") {
			t.Fatalf("pip unparsed duration = %+v", row)
		}
		// Real euid==0 with only Env (missing RunToolFn) must remain in root zero-exec mode.
		repRoot := Run(Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Env: map[string]string{"PATH": "/usr/bin"}})
		if rr := findRow(t, repRoot, "root zero-exec mode"); rr.Status != StatusWEAK {
			t.Fatalf("expected root zero-exec mode with single hook: %+v", rr)
		}
	})
}

func TestRound2RegressionFixes(t *testing.T) {
	// P2B2-1: parsePosFloat rejects Infinity, Inf, +Inf, NaN, underscores, signs, scientific.
	for _, bad := range []string{"Infinity", "Inf", "+Inf", "-Inf", "NaN", "1_000", "+2", "-1", "1e2", "0x10", "", "."} {
		if _, err := parsePosFloat(bad); err == nil {
			t.Errorf("parsePosFloat(%q) succeeded; want error", bad)
		}
	}
	for _, good := range []string{"0", "2", "48", "2.5"} {
		if _, err := parsePosFloat(good); err != nil {
			t.Errorf("parsePosFloat(%q) failed: %v", good, err)
		}
	}

	// P2B2-5: scanYAMLOrRCKeys positive allowlist rejects all documented tricky YAML forms.
	yk := []string{"enableScripts", "npmMinimalAgeGate", "yarn-path", "minimumReleaseAge", "minimum-release-age"}
	for _, tricky := range []string{
		"!!str enableScripts: true\n",
		"? enableScripts\n: true\n",
		"\"enable\\U00000053cripts\": true\n",
		"x: &k enableScripts\n*k : true\n",
		"# comment\u0085enableScripts: true\n",
		"# comment\u2028enableScripts: true\n",
		"# comment\u2029enableScripts: true\n",
		"---\tenableScripts: true\n",
		"\"enable\\\nScripts\": true\n",
		"\"yarn\\-path\" \"./evil.js\"\n",
		"# yarn lockfile v1\nfoo: bar\n",
		"minimum-release-age: 0\n",
	} {
		keys, unc := scanYAMLOrRCKeys([]byte(tricky), yk)
		if len(keys) == 0 && !unc {
			t.Errorf("scanYAMLOrRCKeys failed open on %q", tricky)
		}
	}
	if keys, unc := scanYAMLOrRCKeys([]byte("nodeLinker: node-modules\npackages:\n  - 'apps/*'\n"), yk); len(keys) != 0 || unc {
		t.Fatalf("harmless YAML flagged: keys=%v unc=%v", keys, unc)
	}

	// P2B2-2: Composer object-map wildcard ignores (list + JSON).
	if _, wild := parseComposerCooldownIgnores("[policy.cooldown.ignore.*.reason] bypass\n"); !wild {
		t.Fatal("ignore.*.reason not flagged wildcard")
	}
	if _, wild := parseComposerCooldownIgnores("[policy.cooldown.ignore.*/*.reason] bypass\n"); !wild {
		t.Fatal("ignore.*/*.reason not flagged wildcard")
	}
	for _, raw := range []string{
		`{"config":{"policy":{"cooldown":{"ignore":{"*":{}}}}}}`,
		`{"config":{"policy":{"cooldown":{"ignore":{"*/*":{}}}}}}`,
		`{"config":{"policy":{"cooldown":{"ignore":{"*":null}}}}}`,
		`{"config":{"policy":{"cooldown":{"ignore":{"*":{"reason":"x"}}}}}}`,
	} {
		if _, wild := parseComposerJSONCooldownIgnores(composerTestCooldown([]byte(raw))); !wild {
			t.Errorf("parseComposerJSONCooldownIgnores missed wildcard in %s", raw)
		}
	}

	// P2B2-7: Overflow-safe pip P<n>D parsing (no signed int64 wrap).
	for _, big := range []string{"P768614336404564651D", "P1000000000000000000D", "P99999999999999999999999D"} {
		if !cutoffCoversWindow(big, fixedNow, 48, false, true) {
			t.Errorf("cutoffCoversWindow(%q) = false; want true", big)
		}
	}

	// P2B2-11: 8-bit C1 DCS/SOS/PM/APC payload stripped.
	if got := sanitizeText("ok\u0090secret\u009cend"); got != "okend" {
		t.Fatalf("C1 DCS sanitizeText = %q; want okend", got)
	}

	testfs.RequireRoot(t)

	// P2B2-1, P2B2-2, P2B2-3, P2B2-6, P2B2-7, P2B2-8: end-to-end user-mode assertions.
	t.Run("env overrides composer maps no-write and pip overflow", func(t *testing.T) {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/home/u/.composer", "/home/u/.nuget/NuGet", testPoetryDir(), "/home/u/.bundle", "/home/u/.cargo")
		for _, p := range []string{"/usr/bin/npm", "/usr/bin/pnpm", "/usr/bin/composer", "/usr/bin/python3", "/usr/bin/poetry", "/usr/bin/bundle", "/usr/bin/dotnet", "/usr/bin/cargo"} {
			tr.File(p, "#!/bin/sh\n", 0, 0, 0o755)
		}
		// Composer global config.json with empty-object wildcard `{"*": {}}` (flattens to no --list line!).
		tr.File("/home/u/.composer/config.json", `{"config":{"policy":{"cooldown":{"period":172800,"block":true,"ignore":{"*":{}}}}}}`, 0, 0, 0o644)
		tr.File("/home/u/.nuget/NuGet/NuGet.Config", `<configuration><packageSources><clear /></packageSources><config><add key="signatureValidationMode" value="require" /></config><trustedSigners></trustedSigners></configuration>`, 0, 0, 0o644)
		tr.File(testPoetryDir()+"/config.toml", "[solver]\nmin-release-age = 2\n", 0, 0, 0o644)
		tr.File("/home/u/.bundle/config", "---\nBUNDLE_FROZEN: \"true\"\nBUNDLE_COOLDOWN: \"2\"\n", 0, 0, 0o644)
		// Cargo key under wrong [other] section must fail closed GAP (P2B2-9).
		tr.File("/home/u/.cargo/cooldown.toml", "[other]\nglobal-min-publish-age = \"48 hours\"\n", 0, 0, 0o644)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		rep := Run(Options{
			Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow,
			Env: map[string]string{
				"PATH":                                    "/usr/bin",
				"Npm_Config_Min_Release_Age":              "Infinity",
				"Npm_Config_Min_Release_Age_Exclude":      "SECRET_EXCL_*",
				"pnpm_config_minimum_release_age_exclude": "*",
				"npm_config_block_exotic_subdeps":         "false",
				"COMPOSER_NO_BLOCKING":                    "1",
				"COMPOSER_AUDIT_ABANDONED":                "ignore",
				"DOTNET_NUGET_SIGNATURE_VERIFICATION":     "false",
				"POETRY_SOLVER_MIN_RELEASE_AGE":           "0",
				"BUNDLE_FROZEN":                           "false",
				"BUNDLE_COOLDOWN":                         "0",
				"PIP_UPLOADED_PRIOR_TO":                   "P768614336404564651D",
			},
			RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
				j := strings.Join(args, " ")
				switch {
				case strings.HasSuffix(bin, "/npm") && j == "--version":
					return "12.2.3\n", true
				case strings.HasSuffix(bin, "/npm") && strings.HasPrefix(j, "config list --json"):
					return `{"ignore-scripts":true,"min-release-age":2,"before":null}`, true
				case strings.HasSuffix(bin, "/npm") && strings.HasPrefix(j, "config list --logs-dir="):
					return "ignore-scripts = true\nmin-release-age = 2\n", true
				case strings.HasSuffix(bin, "/pnpm") && j == "--version":
					return "11.0.0\n", true
				case strings.HasSuffix(bin, "/pnpm") && strings.Contains(j, "ignore-scripts"):
					return "true\n", true
				case strings.HasSuffix(bin, "/pnpm") && strings.Contains(j, "release"):
					return "2880\n", true
				case strings.HasSuffix(bin, "/pnpm") && strings.Contains(j, "exotic"):
					return "true\n", true
				case strings.HasSuffix(bin, "/composer") && strings.Contains(j, "--version"):
					return "Composer version 2.11.3\n", true
				case strings.HasSuffix(bin, "/composer") && strings.Contains(j, "config --list --file"):
					return "[audit.block-insecure] true\n[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n[policy.cooldown.block] true\n", true
				case strings.HasSuffix(bin, "/python3") && j == "-m pip --version":
					return "pip 26.1.2 from /x/pip\n", true
				case strings.HasSuffix(bin, "/python3") && j == "-m pip config list --log /dev/null":
					return "global.only-binary=':all:'\n", true
				case strings.HasSuffix(bin, "/poetry") && strings.Contains(j, "--version"):
					return "Poetry (version 2.4.0)\n", true
				case strings.HasSuffix(bin, "/bundle") && j == "--version":
					return "Bundler version 4.0.13\n", true
				}
				return "", false
			},
		})
		for _, want := range []struct{ prot, st string }{
			{"npm age gate", StatusGAP},
			{"pnpm age gate", StatusGAP},
			{"pnpm exotic-dep blocking", StatusGAP},
			{"composer audit blocking", StatusGAP},
			{"composer publish-age gate", StatusGAP},
			{"nuget config read by dotnet", StatusGAP},
			{"poetry publish-age gate", StatusGAP},
			{"bundler lockfile pinning", StatusGAP},
			{"bundler publish-age gate", StatusGAP},
			{"cargo publish-age gate", StatusGAP},
			{"pip native age gate", StatusOK},
		} {
			// Decision 63.1: DOTNET_NUGET_SIGNATURE_VERIFICATION is not
			// vouched for, so pip's OK row is WEAK naming it.
			if row := findRow(t, rep, want.prot); pre631(row).Status != want.st {
				t.Errorf("%s = %+v; want %s", want.prot, row, want.st)
			}
		}
		var jb bytes.Buffer
		_ = FormatJSON(&jb, rep)
		if strings.Contains(jb.String(), "SECRET_EXCL") {
			t.Fatalf("secret leaked in JSON:\n%s", jb.String())
		}

		// Same composer {"*": {}} WITHOUT COMPOSER_NO_BLOCKING must STILL be GAP (P2B2-2).
		repStar := Run(Options{
			Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow,
			Env: map[string]string{"PATH": "/usr/bin"},
			RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
				j := strings.Join(args, " ")
				if strings.HasSuffix(bin, "/composer") && strings.Contains(j, "--version") {
					return "Composer version 2.11.3\n", true
				}
				if strings.HasSuffix(bin, "/composer") && strings.Contains(j, "config --list --file") {
					return "[audit.block-insecure] true\n[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n[policy.cooldown.block] true\n", true
				}
				return "", false
			},
		})
		if row := findRow(t, repStar, "composer publish-age gate"); row.Status != StatusGAP {
			t.Fatalf("composer empty-object wildcard = %+v; want GAP", row)
		}

		// P2B2-2: short period (60s) + scoped ignore ["acme/a"] must be GAP, not WEAK.
		tr.File("/home/u/.composer/config.json", `{"config":{"policy":{"cooldown":{"period":60,"block":true,"ignore":["acme/a"]}}}}`, 0, 0, 0o644)
		repShort := Run(Options{
			Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow,
			Env: map[string]string{"PATH": "/usr/bin"},
			RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
				j := strings.Join(args, " ")
				if strings.HasSuffix(bin, "/composer") && strings.Contains(j, "--version") {
					return "Composer version 2.11.3\n", true
				}
				if strings.HasSuffix(bin, "/composer") && strings.Contains(j, "config --list --file") {
					return "[policy.cooldown.period] 60\n[policy.cooldown.block] true\n[policy.cooldown.ignore] [acme/a]\n", true
				}
				return "", false
			},
		})
		if row := findRow(t, repShort, "composer publish-age gate"); row.Status != StatusGAP {
			t.Fatalf("short period + scoped ignore = %+v; want GAP", row)
		}
	})

	// P2B2-6: missing global composer config.json must NOT invoke `config --list --file`.
	t.Run("composer missing global config skips --list --file", func(t *testing.T) {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/home/u")
		tr.File("/usr/bin/composer", "#!/bin/sh\n", 0, 0, 0o755)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		calledList := false
		rep := Run(Options{
			Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow,
			Env: map[string]string{"PATH": "/usr/bin"},
			RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
				j := strings.Join(args, " ")
				if strings.Contains(j, "--version") {
					return "Composer version 2.11.3\n", true
				}
				if slices.Contains(args, "config") {
					calledList = true
					return "", true
				}
				return "", false
			},
		})
		if calledList {
			t.Fatal("composer config --list --file ran despite missing global config.json")
		}
		if row := findRow(t, rep, "composer config in effect"); row.Status != StatusGAP {
			t.Fatalf("composer config in effect = %+v; want GAP", row)
		}
	})

	// M26 & M27: scanRootTree truncation + depth cap, and non-ENOENT 0666 user record.json.
	t.Run("scanRootTree truncation and untrusted user record", func(t *testing.T) {
		tr := testfs.New(t)
		tr.Dirs("/usr/local/lib/node_modules/a/b/c/d/e", "/home/u/.config/supply-chain-hardening")
		for _, n := range []string{"f1", "f2", "f3", "f4", "f5"} {
			tr.File("/usr/local/lib/node_modules/"+n, "x", 0, 0, 0o644)
		}
		// World-writable user record.json triggers non-ENOENT trust error (M27).
		tr.File("/home/u/.config/supply-chain-hardening/record.json", `{"schema":"sch.record/v1","files":{}}`, 0, 0, 0o666)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		c := &runCtx{opts: Options{Resolver: r, Allow: root.DefaultAllowlist()}}
		if _, trunc := c.scanRootTree("/usr/local/lib/node_modules", 3); !trunc {
			t.Fatal("expected scanRootTree truncation when entries exceed limit")
		}
		if _, trunc := c.scanRootTree("/usr/local/lib/node_modules", 100); !trunc {
			t.Fatal("expected scanRootTree truncation when directory exceeds depth 4")
		}
		rep := Run(Options{
			Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow,
			Env:       map[string]string{"PATH": "/usr/bin"},
			RunToolFn: func(string, []string, ...string) (string, bool) { return "", false },
		})
		if row := findRow(t, rep, "hardening user record"); row.Status != StatusWEAK || !strings.Contains(row.Detail, "could not be read") {
			t.Fatalf("world-writable user record = %+v; want WEAK", row)
		}
	})
}

func TestRound3RegressionFixes(t *testing.T) {
	// P2B3-1: indented top-level mappings and .yarnrc lines must fail closed (never OK PRESENT).
	yk := []string{"enableScripts", "yarnPath", "yarn-path", "minimumReleaseAge"}
	for _, indented := range []string{
		"  enableScripts: true\n",
		"  yarnPath: ./evil.cjs\n",
		"---\n  enableScripts: true\n",
		"nodeLinker: node-modules\n---\n  enableScripts: true\n",
		"packages:\n---\n  enableScripts: true\n",
		"packages:\n...\n  enableScripts: true\n",
		"foo: bar\n  enableScripts: true\n",
		"packages: [&k foo]\n",
		"packages: [*k]\n",
		"foo: !<tag:yaml.org,2002:str> bar\n",
		"  \"enableScripts\": true\n",
		"\xef\xbb\xbf  enableScripts: true\r\n",
		"  minimumReleaseAge: 0\n",
		"  yarn-path \"./evil.js\"\n",
		"\tyarn-path \"./evil.js\"\n",
		"foo \"bar\"\n  yarn-path \"./evil.js\"\n",
		"packages:\n\t- apps/*\n",
	} {
		keys, unc := scanYAMLOrRCKeys([]byte(indented), yk)
		if len(keys) == 0 && !unc {
			t.Errorf("P2B3-1 scanYAMLOrRCKeys failed open on %q", indented)
		}
	}
	// Harmless nested YAML controls must stay clean.
	for _, clean := range []string{
		"packages:\n  - 'apps/*'\n",
		"packages: # inline comment\n  - 'apps/*'\n",
		"npmScopes:\n  acme:\n    npmAlwaysAuth: true\n",
	} {
		if keys, unc := scanYAMLOrRCKeys([]byte(clean), yk); len(keys) != 0 || unc {
			t.Errorf("harmless nested YAML flagged (%q): keys=%v unc=%v", clean, keys, unc)
		}
	}

	// P2B3-3: multi-star universal Composer cooldown wildcards vs scoped patterns.
	for _, allPat := range []string{"*", "*/*", "**", "**/*", "*/**", "**/**"} {
		if !isComposerAllWildcard(allPat) {
			t.Errorf("isComposerAllWildcard(%q) = false; want true", allPat)
		}
		if _, w := parseComposerJSONCooldownIgnores(composerTestCooldown([]byte(`{"config":{"policy":{"cooldown":{"ignore":{"` + allPat + `":{}}}}}}`))); !w {
			t.Errorf("JSON wildcard missed %q", allPat)
		}
		if _, w := parseComposerCooldownIgnores("[policy.cooldown.ignore] [" + allPat + "]\n"); !w {
			t.Errorf("array wildcard missed %q", allPat)
		}
		if _, w := parseComposerCooldownIgnores("[policy.cooldown.ignore." + allPat + ".reason] bypass\n"); !w {
			t.Errorf("subkey wildcard missed %q", allPat)
		}
	}
	for _, scoped := range []string{"vendor/*", "*/pkg", "acme/a", "vendor/**"} {
		if isComposerAllWildcard(scoped) {
			t.Errorf("isComposerAllWildcard(%q) = true; want false", scoped)
		}
	}

	// P2B3-6: TOML section header with inline comment.
	if got := findTOMLSectionString("[registry] # comment\nglobal-min-publish-age = \"48 hours\"\n", "registry", "global-min-publish-age"); got != "48 hours" {
		t.Fatalf("findTOMLSectionString with inline comment = %q", got)
	}

	testfs.RequireRoot(t)

	// P2B3-2: Composer Factory::getHomeDir() precedence under /etc/xdg & empty XDG dir.
	t.Run("composer xdg precedence and no empty-dir fallthrough", func(t *testing.T) {
		tr := testfs.New(t)
		tr.Dirs("/etc/xdg", "/usr/bin", "/home/u/.config/composer", "/home/u/.composer")
		tr.File("/usr/bin/composer", "#!/bin/sh\n", 0, 0, 0o755)
		// (a) Active ~/.config/composer/config.json has {"**": {}}, inactive ~/.composer/config.json is clean -> GAP!
		tr.File("/home/u/.config/composer/config.json", `{"config":{"policy":{"cooldown":{"period":172800,"block":true,"ignore":{"**":{}}}}}}`, 0, 0, 0o644)
		tr.File("/home/u/.composer/config.json", `{"config":{"policy":{"cooldown":{"period":172800,"block":true}}}}`, 0, 0, 0o644)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		compStub := func(bin string, _ []string, args ...string) (string, bool) {
			j := strings.Join(args, " ")
			if strings.Contains(j, "--version") {
				return "Composer version 2.11.3\n", true
			}
			return "[audit.block-insecure] true\n[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n[policy.cooldown.block] true\n", true
		}
		repA := Run(Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow, Env: map[string]string{"PATH": "/usr/bin"}, RunToolFn: compStub})
		if row := findRow(t, repA, "composer publish-age gate"); row.Status != StatusGAP {
			t.Fatalf("case (a) active XDG wildcard = %+v; want GAP", row)
		}

		// (b) Empty ~/.composer dir + valid ~/.config/composer/config.json -> OK!
		tr2 := testfs.New(t)
		tr2.Dirs("/etc/xdg", "/usr/bin", "/home/u/.config/composer", "/home/u/.composer")
		tr2.File("/usr/bin/composer", "#!/bin/sh\n", 0, 0, 0o755)
		tr2.File("/home/u/.config/composer/config.json", `{"config":{"policy":{"cooldown":{"period":172800,"block":true}}}}`, 0, 0, 0o644)
		r2, _ := trust.Open(tr2.Root)
		defer r2.Close()
		repB := Run(Options{Resolver: r2, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow, Env: map[string]string{"PATH": "/usr/bin"}, RunToolFn: compStub})
		if row := findRow(t, repB, "composer config in effect"); row.Status != StatusOK {
			t.Fatalf("case (b) valid XDG config with empty ~/.composer = %+v; want OK", row)
		}

		// (c) Empty XDG composer/ dir + populated ~/.composer/config.json -> GAP and NO --list --file call!
		tr3 := testfs.New(t)
		tr3.Dirs("/etc/xdg", "/usr/bin", "/home/u/.config/composer", "/home/u/.composer")
		tr3.File("/usr/bin/composer", "#!/bin/sh\n", 0, 0, 0o755)
		tr3.File("/home/u/.composer/config.json", `{"config":{"policy":{"cooldown":{"period":172800,"block":true}}}}`, 0, 0, 0o644)
		r3, _ := trust.Open(tr3.Root)
		defer r3.Close()
		calledList := false
		repC := Run(Options{
			Resolver: r3, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow,
			Env: map[string]string{"PATH": "/usr/bin"},
			RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
				if slices.Contains(args, "config") {
					calledList = true
				}
				return compStub(bin, nil, args...)
			},
		})
		if calledList {
			t.Fatal("case (c) called composer config --list --file despite empty active XDG composer dir")
		}
		if row := findRow(t, repC, "composer config in effect"); row.Status != StatusGAP {
			t.Fatalf("case (c) empty active XDG dir = %+v; want GAP", row)
		}

		// (d) P2B4-2 (M53): untrusted (0777) XDG composer/ dir must NOT fall through to ~/.composer!
		tr4 := testfs.New(t)
		tr4.Dirs("/etc/xdg", "/usr/bin", "/home/u/.config", "/home/u/.composer")
		tr4.Dir("/home/u/.config/composer", 0, 0, 0o777)
		tr4.File("/usr/bin/composer", "#!/bin/sh\n", 0, 0, 0o755)
		tr4.File("/home/u/.composer/config.json", `{"config":{"policy":{"cooldown":{"period":172800,"block":true}}}}`, 0, 0, 0o644)
		r4, _ := trust.Open(tr4.Root)
		defer r4.Close()
		calledList4 := false
		repD := Run(Options{
			Resolver: r4, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow,
			Env: map[string]string{"PATH": "/usr/bin"},
			RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
				if slices.Contains(args, "config") {
					calledList4 = true
				}
				return compStub(bin, nil, args...)
			},
		})
		if calledList4 {
			t.Fatal("case (d) called composer config --list --file despite untrusted XDG composer dir")
		}
		if row := findRow(t, repD, "composer config in effect"); row.Status != StatusGAP {
			t.Fatalf("case (d) untrusted XDG dir = %+v; want GAP", row)
		}

		// (e) P2B4-1: /etc/xdg absent and XDG_CONFIG_HOME unset, but XDG_CACHE_HOME present
		// triggers Composer Factory::useXdg() -> reads ~/.config/composer and asks about that file.
		tr5 := testfs.New(t)
		tr5.Dirs("/etc", "/usr/bin", "/home/u/.config/composer", "/home/u/.composer")
		tr5.File("/usr/bin/composer", "#!/bin/sh\n", 0, 0, 0o755)
		tr5.File("/home/u/.config/composer/config.json", `{"config":{"policy":{"cooldown":{"period":172800,"block":true,"ignore":{"**":{}}}}}}`, 0, 0, 0o644)
		tr5.File("/home/u/.composer/config.json", `{"config":{"policy":{"cooldown":{"period":172800,"block":true}}}}`, 0, 0, 0o644)
		r5, _ := trust.Open(tr5.Root)
		defer r5.Close()
		sawXDG := false
		repE := Run(Options{
			Resolver: r5, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow,
			Env: map[string]string{"PATH": "/usr/bin", "XDG_CACHE_HOME": ""},
			RunToolFn: func(bin string, env []string, args ...string) (string, bool) {
				if slices.Contains(args, "config") && slices.Contains(args, tr5.Root+"/home/u/.config/composer/config.json") {
					sawXDG = true
				}
				return compStub(bin, env, args...)
			},
		})
		if !sawXDG {
			t.Fatal("case (e) P2B4-1 did not select the XDG file for the Composer query")
		}
		if row := findRow(t, repE, "composer publish-age gate"); row.Status != StatusGAP {
			t.Fatalf("case (e) P2B4-1 XDG_CACHE_HOME active XDG wildcard = %+v; want GAP", row)
		}
	})

	// P2B3-5: isolated single-variable Composer env tests (kills M33, M34, M35) + pnpm npm_config_minimum_release_age_exclude (P2B3-4) + uv pyproject (kills M44).
	t.Run("isolated composer env pnpm exclude and uv pyproject", func(t *testing.T) {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/home/u/.composer", "/home/u/.config/uv", "/home/u/proj")
		for _, p := range []string{"/usr/bin/composer", "/usr/bin/pnpm", "/usr/bin/uv"} {
			tr.File(p, "#!/bin/sh\n", 0, 0, 0o755)
		}
		tr.File("/home/u/.composer/config.json", `{"config":{"policy":{"cooldown":{"period":172800,"block":true}}}}`, 0, 0, 0o644)
		tr.File("/home/u/.config/uv/uv.toml", "no-build = true\nexclude-newer = \"48 hours\"\n", 0, 0, 0o644)
		tr.File("/home/u/proj/pyproject.toml", "[tool.uv.pip]\nno-build = false\n", 0, 0, 0o644)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		stub := func(bin string, _ []string, args ...string) (string, bool) {
			j := strings.Join(args, " ")
			switch {
			case strings.HasSuffix(bin, "/composer") && strings.Contains(j, "--version"):
				return "Composer version 2.11.3\n", true
			case strings.HasSuffix(bin, "/composer") && strings.Contains(j, "config --list --file"):
				return "[audit.block-insecure] true\n[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n[policy.cooldown.block] true\n", true
			case strings.HasSuffix(bin, "/pnpm") && j == "--version":
				return "10.30.0\n", true
			case strings.HasSuffix(bin, "/pnpm") && strings.Contains(j, "ignore-scripts"):
				return "true\n", true
			case strings.HasSuffix(bin, "/pnpm") && strings.Contains(j, "release"):
				return "2880\n", true
			case strings.HasSuffix(bin, "/uv") && j == "--version":
				return "uv 0.11.16\n", true
			}
			return "", false
		}
		for _, tc := range []struct {
			key, val, prot, want string
		}{
			{"COMPOSER_NO_BLOCKING", "1", "composer publish-age gate", StatusGAP},
			{"COMPOSER_NO_SECURITY_BLOCKING", "1", "composer publish-age gate", StatusGAP},
			{"COMPOSER_AUDIT_ABANDONED", "ignore", "composer audit blocking", StatusGAP},
			{"COMPOSER_AUDIT_ABANDONED", "fail", "composer audit blocking", StatusOK},
			{"COMPOSER_SECURITY_BLOCKING_ABANDONED", "0", "composer audit blocking", StatusGAP},
			{"npm_config_minimum_release_age_exclude", "*", "pnpm age gate", StatusGAP},
			{"npm_config_minimum_release_age_exclude", "evil-pkg", "pnpm age gate", StatusWEAK},
		} {
			rep := Run(Options{
				Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", WorkDir: "/home/u/proj", Now: fixedNow,
				Env:       map[string]string{"PATH": "/usr/bin", tc.key: tc.val},
				RunToolFn: stub,
			})
			if row := findRow(t, rep, tc.prot); row.Status != tc.want {
				t.Errorf("%s=%s -> %s = %+v; want %s", tc.key, tc.val, tc.prot, row, tc.want)
			}
			// P2B4-2 (M57): npm_config_minimum_release_age_exclude also flags env config-redirect vars.
			if tc.key == "npm_config_minimum_release_age_exclude" {
				if row := findRow(t, rep, "env config-redirect vars"); row.Status != StatusWEAK || !strings.Contains(row.Detail, tc.key) {
					t.Errorf("%s=%s -> env config-redirect vars = %+v; want WEAK naming key", tc.key, tc.val, row)
				}
			}
			if row := findRow(t, rep, "uv repo config override"); row.Status != StatusWEAK {
				t.Errorf("[tool.uv.pip] override = %+v; want WEAK", row)
			}
		}

		// P2B4-2 (M60): sideEffectsCache / side-effects-cache in pnpm-workspace.yaml -> WEAK.
		for _, body := range []string{"sideEffectsCache: false\n", "side-effects-cache: false\n"} {
			trP := testfs.New(t)
			trP.Dirs("/etc", "/usr/bin", "/home/u/proj")
			trP.File("/usr/bin/pnpm", "#!/bin/sh\n", 0, 0, 0o755)
			trP.File("/home/u/proj/pnpm-workspace.yaml", body, 0, 0, 0o644)
			rP, _ := trust.Open(trP.Root)
			repP := Run(Options{
				Resolver: rP, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", WorkDir: "/home/u/proj", Now: fixedNow,
				Env: map[string]string{"PATH": "/usr/bin"}, RunToolFn: stub,
			})
			rP.Close()
			if row := findRow(t, repP, "pnpm repo config override"); row.Status != StatusWEAK {
				t.Errorf("pnpm-workspace.yaml %q -> %+v; want WEAK", body, row)
			}
		}
	})
}

func composerTestCooldown(data []byte) map[string]any {
	cd, _ := parseComposerFile(data).policy["cooldown"].(map[string]any)
	return cd
}
