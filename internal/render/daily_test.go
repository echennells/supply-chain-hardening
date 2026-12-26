package render

// DECISION FOR ERIC: three settings v2 writes and v3 does not, because each
// made an ordinary "add a dependency" fail (Settings has the measurements).

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
)

// leftOut is one setting v3 leaves out of a file v2 rendered: the text v2
// wrote, exactly, and what stands there now.
type leftOut struct{ setting, v2, v3 string }

// notWritten are the settings v3 leaves out of the file key of case c. This
// list is the whole difference: every other byte of the file is still v2's.
func notWritten(c goldenCase, s Settings, f Facts, key string) []leftOut {
	v2 := func(name string) string { // v2's default for each is true
		if v, ok := c.Vars[name]; ok {
			return tf(v.(bool))
		}
		return "true"
	}
	switch key {
	case UserPrefix + "bundler":
		return []leftOut{{"BUNDLE_FROZEN", "BUNDLE_FROZEN: \"true\"\n", ""}}
	case UserPrefix + "bun":
		return []leftOut{
			{"frozenLockfile", "\nfrozenLockfile = " + v2("bun_frozen_lockfile") + "\n", "\n"},
			// and what the file's own comments said about it
			{"", "#   exact / frozenLockfile / auto = \"disable\"\n", "#   exact / auto = \"disable\"\n"},
			{"", "# frozenLockfile refuses install if package.json diverges from the\n" +
				"# lockfile — catches sneaky dep additions during build. Universal\n" +
				"# across all bun versions.\n#\n", ""},
		}
	case UserPrefix + "composer":
		if !policy.ComposerHasAuditBlock(f.Composer) {
			return nil
		}
		// "abandoned", which reports, stays and moves to the end of the block.
		insecure := "      \"block-insecure\": " + tf(s.ComposerAuditBlockInsecure)
		abandoned := "      \"abandoned\": \"" + s.ComposerAuditAbandoned + "\""
		return []leftOut{{"block-abandoned",
			abandoned + ",\n" + insecure + ",\n      \"block-abandoned\": " + v2("composer_audit_block_abandoned") + "    }",
			insecure + ",\n" + abandoned + "    }"}}
	}
	return nil
}

// withoutDailyBreakers is want, v2's bytes for the file key, without the
// settings of notWritten, signed again; left counts them. v2's text must be
// there exactly once.
func withoutDailyBreakers(t *testing.T, c goldenCase, s Settings, f Facts, key string, want []byte, left map[string]int) []byte {
	t.Helper()
	gone := notWritten(c, s, f, key)
	if len(gone) == 0 {
		return want
	}
	text := string(want)
	for _, l := range gone {
		if n := strings.Count(text, l.v2); n != 1 {
			t.Fatalf("%s %s: v2 wrote %q %d times", c.Name, key, l.v2, n)
		}
		text = strings.Replace(text, l.v2, l.v3, 1)
		if l.setting != "" {
			left[l.setting]++
		}
	}
	unsigned := selfCheckRe.ReplaceAllString(text, "")
	if unsigned == text {
		return []byte(text) // Composer's JSON carries no checksum
	}
	signed, err := selfcheck.Sign([]byte(unsigned))
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

var selfCheckRe = regexp.MustCompile(`; self-check sha256:[0-9a-f]{64}`)

// No file Render makes, for any case of the matrix, holds one of the three
// settings, on or off: a value of false would outrank what a CI job asks for
// (Bundler reads BUNDLE_DEPLOYMENT only while frozen is unset). Composer still
// refuses releases with a known advisory and still reports abandoned ones, and
// the waits and script settings are what they were. CONTROL: v2's own files
// hold all three.
func TestDailyBreakersNotWritten(t *testing.T) {
	names := []string{"BUNDLE_FROZEN", "frozenLockfile", "block-abandoned"}
	inV2 := map[string]bool{}
	files := 0
	for _, c := range loadManifest(t) {
		if _, ok := stricterThanV2[c.Name]; ok || c.Refused != "" {
			continue
		}
		s, f := caseInputs(t, c)
		fs, err := Render(s, f)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		for _, fl := range fs {
			files++
			for _, n := range names {
				if strings.Contains(string(fl.Data), n) {
					t.Errorf("%s: %s holds %s", c.Name, fl.Name, n)
				}
			}
			// What is written is still recognised as sch's own, by v3 and by v2,
			// or the next apply would refuse to replace it.
			if k, ok := strings.CutPrefix(fl.Name, UserPrefix); ok && k != "npmrc-new" {
				if got := selfcheck.Classify(selfcheck.Kind(k), fl.Data); got != selfcheck.Ours {
					t.Errorf("%s: %s is %s", c.Name, fl.Name, got)
				}
			}
		}
		for _, blob := range c.Files {
			b, err := os.ReadFile("testdata/v2/blobs/" + blob)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range names {
				inV2[n] = inV2[n] || strings.Contains(string(b), n)
			}
		}

		var doc struct {
			Config struct {
				Audit  map[string]any
				Policy struct {
					Cooldown struct {
						Period int
						Block  bool
					}
				}
			}
		}
		if err := json.Unmarshal([]byte(fileOf(t, fs, UserPrefix+"composer")), &doc); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		want := map[string]any{}
		if policy.ComposerHasAudit(f.Composer) {
			want["abandoned"] = s.ComposerAuditAbandoned
		}
		if policy.ComposerHasAuditBlock(f.Composer) {
			want["block-insecure"] = s.ComposerAuditBlockInsecure
		}
		for _, k := range []string{"abandoned", "block-insecure"} {
			if doc.Config.Audit[k] != want[k] {
				t.Errorf("%s: composer audit.%s is %v, want %v", c.Name, k, doc.Config.Audit[k], want[k])
			}
		}
		if cd := doc.Config.Policy.Cooldown; !cd.Block || cd.Period != policy.ComposerCooldownSeconds(s.ReleaseAgeHours) {
			t.Errorf("%s: composer cooldown %+v", c.Name, cd)
		}
	}
	if files < 1000 || len(inV2) != 3 || !inV2[names[0]] || !inV2[names[1]] || !inV2[names[2]] {
		t.Fatalf("%d files; in v2's: %v", files, inV2)
	}
}
