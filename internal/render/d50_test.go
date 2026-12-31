package render

// Decision 50: the env layer exports pnpm_config_minimum_release_age_strict=true.

import (
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
)

// d50Strict is the variable decision 50 adds to the env layer, and its value.
const d50Strict, d50StrictValue = "pnpm_config_minimum_release_age_strict", "true"

// d50Comment is the profile.d script's comment on the line.
const d50Comment = `# pnpm 11+ installs a release younger than minimumReleaseAge, where no older
# one fits the range, when minimumReleaseAgeStrict is off. 11.0.0 to 11.0.3 and
# 12.0.0 to 12.2.1 leave it off when nothing sets it, and a project's
# pnpm-workspace.yaml can turn it off; this outranks both, and only the word
# true turns it on (MEASURED, decision 50; not in v2). pnpm 10 is strict
# whatever it says.
`

// v3Additions are the lines v3 adds to a file v2 rendered (rule 1.11), each
// after the one line of v2's that begins with after: TestRenderMatchesV2
// puts them into v2's bytes before comparing, so every other byte is still
// v2's, and a case where the line v2 wrote is not there once fails.
var v3Additions = map[string]struct{ after, add string }{
	// Decision 50, on Linux: the profile.d script and the /etc/environment
	// block. macOS's /etc/zshenv block is made from the profile.d script's
	// export lines (zshenvBlock).
	ProfileEnv: {"export pnpm_config_minimum_release_age_exclude=", d50Comment + "export " + d50Strict + "=" + d50StrictValue + "\n"},
	EnvBlock:   {"pnpm_config_minimum_release_age_exclude=", d50Strict + "=" + d50StrictValue + "\n"},
}

// withV3Additions is want, v2's bytes for the file key, with v3's lines in.
func withV3Additions(t *testing.T, key string, want []byte) []byte {
	t.Helper()
	if key == UserPrefix+"gradle" || key == "gradle" {
		// artifactUrls: v2 looked at the main address of a repository alone.
		at, end := strings.Index(gradleInit, "// A Maven repository on https"), strings.Index(gradleInit, "\n// Settings-level repositories")
		from, _, ok := strings.Cut(string(want), "def rejectHttp = ")
		_, to, ok2 := strings.Cut(string(want), "\n// Settings-level repositories")
		if at < 0 || !ok || !ok2 {
			t.Fatal("the Gradle script does not have the expected parts")
		}
		return []byte(from + gradleInit[at:end] + "\n// Settings-level repositories" + to)
	}
	// MEASURED by tests/pip/offline.py on Linux amd64, 2026-12-19.
	// Missing index timestamps made pip 26.0.1, 26.1.2 and 26.3.1 refuse.
	// Keep the historical fixtures intact and compare all other bytes.
	if key == EtcPipConf || key == UserPrefix+"pip" {
		const old = `Silently OPEN for --find-links,
; direct path/URL installs, and any simple index without PEP 700 upload-time
; metadata -- which is why supply-chain-verify never reports a parsed value as
; proof of enforcement on its own.`
		const current = `Index filtering depends on trustworthy
; upload times. Tested pip 26 releases refused an index without timestamps.
; A fixed date needs refreshing. Check direct URL and local installs separately.`
		updated := strings.Replace(string(want), old, current, 1)
		// v2's words on the source block: the LiteLLM packages of March 2026
		// were wheels, and the way out is sch's.
		for _, r := range [][2]string{
			{`Blocks the March-2026 LiteLLM / BufferZoneCorp-class attack
; where setup.py executes arbitrary code at install time. NOT an sdist named
`, `Blocks a package whose setup.py runs code at install time. NOT an sdist named
`},
			{`NOTE: this does NOT cover the October-2026 LiteLLM
; compromise, which shipped its payload inside the WHEEL (.pth +
; sitecustomize.py startup hooks) and was unaffected by only-binary. Trade-off:
`, `NOTE: this does NOT cover the LiteLLM
; compromises of March and October 2026, which shipped their payload inside the
; WHEEL (.pth and sitecustomize.py startup hooks, or code run at import). Trade-off:
`},
			{`Set pip_only_binary: false to disable.
`, `For one package: pip install --no-binary=NAME NAME.
; For all: sch apply without --block-source-builds.
`},
		} {
			updated = strings.Replace(updated, r[0], r[1], 1)
		}
		if key == EtcPipConf || updated == string(want) {
			return []byte(updated)
		}
		// The user copy includes a content checksum in its first line.
		first, body, _ := strings.Cut(updated, "\n")
		header, _, ok := strings.Cut(first, "; self-check ")
		if !ok {
			t.Fatal("missing historical pip signature")
		}
		signed, err := selfcheck.Sign([]byte(header + "\n" + body))
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	a, ok := v3Additions[key]
	if !ok {
		return want
	}
	var b strings.Builder
	n := 0
	for _, l := range strings.SplitAfter(string(want), "\n") {
		// Also check the new Composer lockfile event in both exports.
		l = strings.Replace(l, "pre-command-run,pre-pool-create", "pre-command-run,pre-pool-create,pre-operations-exec", 1)
		b.WriteString(l)
		if strings.HasPrefix(l, a.after) {
			if !strings.HasSuffix(l, "\n") {
				t.Fatalf("%s: v2's line %q is the last, with no newline", key, l)
			}
			n++
			b.WriteString(a.add)
		}
	}
	if n != 1 {
		t.Fatalf("%s: %d lines of v2's begin with %q", key, n, a.after)
	}
	return []byte(b.String())
}

// Decision 50: on Linux the profile.d script exports the strict setting and
// the /etc/environment block sets it, each right after pnpm's exclude list;
// on macOS the /etc/zshenv block fills it in (decision 35), as it does every
// variable of the profile.d script. The value is the word true, which every
// pnpm 11 and 12 reads as strict (MEASURED). CONTROL: on f3a37b0 none of the
// three holds it.
func TestD50_EnvLayerExportsPnpmStrict(t *testing.T) {
	files, err := Render(Defaults(), Facts{Now: time.Unix(1796301296, 0)})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range files {
		got[f.Name] = string(f.Data)
	}
	fill, err := envfile.FillLine(d50Strict, d50StrictValue)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ key, line, after string }{
		{ProfileEnv, "export " + d50Strict + "=" + d50StrictValue, "export pnpm_config_minimum_release_age_exclude="},
		{EnvBlock, d50Strict + "=" + d50StrictValue, "pnpm_config_minimum_release_age_exclude="},
		{ZshenvBlock, fill, ""},
	} {
		lines := strings.Split(got[tc.key], "\n")
		at := -1
		for i, l := range lines {
			if strings.Contains(l, d50Strict+"=") {
				if at >= 0 || l != tc.line {
					t.Fatalf("%s: %q (a second line, or not the one wanted, %q)", tc.key, l, tc.line)
				}
				at = i
			}
		}
		if at < 0 {
			t.Fatalf("%s: no %s line:\n%s", tc.key, d50Strict, got[tc.key])
		}
		// The line before it, past its comment: pnpm's exclude list.
		j := at - 1
		for j > 0 && strings.HasPrefix(lines[j], "#") {
			j--
		}
		if tc.key != ZshenvBlock && !strings.HasPrefix(lines[j], tc.after) {
			t.Errorf("%s: the line before it is %q", tc.key, lines[j])
		}
	}
}
