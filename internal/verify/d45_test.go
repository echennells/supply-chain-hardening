//go:build linux || darwin || windows

package verify

// Decision 45: under decision 43, a protective variable whose session value
// is at least as strict as the env layer's (a longer age gate, an earlier
// cutoff, install scripts off) is a note on the propagation row, not WEAK.
// A weaker value, or one sch cannot compare, stays WEAK. Which variables
// have an order, and why: envclass.go and the round's notes
// (2e-zshenv-followup-round-1.md).

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// d45Ordered is the order this round settled, held here apart from
// envclass.go: every other protective variable is not comparable, so a value
// of one that looks stricter is WEAK all the same.
var d45Ordered = []string{
	"NPM_CONFIG_IGNORE_SCRIPTS", "NPM_CONFIG_MIN_RELEASE_AGE", "pnpm_config_minimum_release_age",
	"PYTHONSAFEPATH", "PIP_UPLOADED_PRIOR_TO", "UV_EXCLUDE_NEWER", "COMPOSER_SKIP_SCRIPTS",
	"COMPOSER_POLICY_COOLDOWN_PERIOD", "BUNDLE_COOLDOWN", "POETRY_SOLVER_MIN_RELEASE_AGE",
	"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE",
}

// d45Unit is each age gate's unit in seconds; 100 years of it is the
// longest a session value may be and still be taken as stricter.
var d45Unit = map[string]int{
	"NPM_CONFIG_MIN_RELEASE_AGE": 86400, "pnpm_config_minimum_release_age": 60,
	"COMPOSER_POLICY_COOLDOWN_PERIOD": 1, "BUNDLE_COOLDOWN": 86400, "POETRY_SOLVER_MIN_RELEASE_AGE": 86400,
}

const d45Century = 100 * 365 * 86400

type d45Case struct{ name, value string }

// d45Cases are, for the layer's values in want, values at least as strict
// (strict) and values weaker or not comparable (weak), each differing from
// the layer's.
func d45Cases(t *testing.T, want map[string]string) (strict, weak []d45Case) {
	t.Helper()
	for name, unit := range d45Unit {
		n, err := strconv.Atoi(want[name])
		if err != nil || n < 1 {
			t.Fatalf("%s: the layer's value %q", name, want[name])
		}
		top := d45Century / unit
		more := strconv.Itoa(n + 1)
		strict = append(strict, d45Case{name, more}, d45Case{name, strconv.Itoa(top)})
		for _, v := range []string{strconv.Itoa(n - 1), "0", strconv.Itoa(top + 1), "0" + more, "+" + more, more + " ", " " + more,
			more + ".0", "1e9", "-1", "", "18446744073709551617", more + "d"} {
			weak = append(weak, d45Case{name, v})
		}
	}
	const cargo = "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE"
	if want[cargo] != "48 hours" {
		t.Fatalf("%s: the layer's value %q", cargo, want[cargo])
	}
	for _, v := range []string{"49 hours", "2 days", "7days", "5000 weeks"} {
		strict = append(strict, d45Case{cargo, v})
	}
	for _, v := range []string{"47 hours", "1 day", "0", "", "49", "49h", "5300 weeks", "49  hours", "allow"} {
		weak = append(weak, d45Case{cargo, v})
	}
	const z = "2006-01-02T15:04:05Z"
	for _, name := range []string{"PIP_UPLOADED_PRIOR_TO", "UV_EXCLUDE_NEWER"} {
		at, err := time.Parse(time.RFC3339, want[name])
		if err != nil {
			t.Fatalf("%s: the layer's value %q", name, want[name])
		}
		before := at.Add(-time.Second).UTC()
		strict = append(strict, d45Case{name, before.Format(z)}, d45Case{name, "1970-01-01T00:00:00Z"})
		for _, v := range []string{
			at.Add(time.Second).UTC().Format(z),            // later
			before.Format("2006-01-02T15:04:05+00:00"),     // an offset
			before.Format("2006-01-02T15:04:05.000Z"),      // a fraction
			before.Format("2006-01-02T15:04:05z"),          // a lower-case z
			before.Format("2006-01-02T15:04:05"),           // no zone
			before.Format("2006-01-02 15:04:05Z"),          // a space for the T
			before.Format("2006-01-02"),                    // a date
			"1969-12-31T23:59:59Z", "2026-02-30T00:00:00Z", // before 1970; no such day
			"30 days", "P30D", "",
		} {
			weak = append(weak, d45Case{name, v})
		}
	}
	strict = append(strict, d45Case{"PYTHONSAFEPATH", "0"}, d45Case{"PYTHONSAFEPATH", "yes"}, d45Case{"PYTHONSAFEPATH", " "})
	weak = append(weak, d45Case{"PYTHONSAFEPATH", ""})

	events := strings.Split(want["COMPOSER_SKIP_SCRIPTS"], ",")
	if len(events) < 3 {
		t.Fatalf("COMPOSER_SKIP_SCRIPTS: %q", want["COMPOSER_SKIP_SCRIPTS"])
	}
	reversed := slices.Clone(events)
	slices.Reverse(reversed)
	strict = append(strict, d45Case{"COMPOSER_SKIP_SCRIPTS", want["COMPOSER_SKIP_SCRIPTS"] + ",zz-extra-event"},
		d45Case{"COMPOSER_SKIP_SCRIPTS", strings.Join(reversed, ",")})
	weak = append(weak, d45Case{"COMPOSER_SKIP_SCRIPTS", strings.Join(events[1:], ",")},
		d45Case{"COMPOSER_SKIP_SCRIPTS", strings.Join(events, ", ")},
		d45Case{"COMPOSER_SKIP_SCRIPTS", ""}, d45Case{"COMPOSER_SKIP_SCRIPTS", "*"})

	// The layer's NPM_CONFIG_IGNORE_SCRIPTS is true here: nothing is
	// stricter (the layer with false: TestD45_ScriptsOffIsStricter).
	for _, v := range []string{"false", "1", "TRUE", " true", "yes", ""} {
		weak = append(weak, d45Case{"NPM_CONFIG_IGNORE_SCRIPTS", v})
	}
	// Not comparable, though some look stricter.
	for _, c := range []d45Case{
		{"NPM_CONFIG_ALLOW_GIT", "NONE"}, {"NPM_CONFIG_IGNORE_EXTENSION", "false"}, {"pnpm_config_minimum_release_age_exclude", "[ ]"},
		{"GOSUMDB", "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"},
		{"GONOSUMDB", ","}, {"GOPRIVATE", ","}, {"GOPROXY", "off"}, {"GONOPROXY", ","}, {"GOINSECURE", ","},
		{"GOFLAGS", "-mod=readonly -trimpath"}, {"GOTOOLCHAIN", "path"},
		{"COMPOSER_POLICY_COOLDOWN_BLOCK", "true"}, {"DOTNET_NUGET_SIGNATURE_VERIFICATION", "TRUE"},
	} {
		weak = append(weak, c)
	}
	for _, c := range append(slices.Clone(strict), weak...) {
		if c.value == want[c.name] {
			t.Fatalf("%s: case %q is the layer's own value", c.name, c.value)
		}
	}
	return strict, weak
}

// d45Run runs verify with the layer given, this session holding
// the layer's values but those in change, on profile.d or /etc/zshenv, and
// returns the propagation row.
func d45Run(t *testing.T, zsh bool, profile, zshenv string, want map[string]string, change ...d45Case) Row {
	t.Helper()
	withZshenvLayer(t, zsh)
	files := map[string]string{"/etc/profile.d/supply-chain-hardening.sh": profile}
	if zsh {
		files = map[string]string{"/etc/zshenv": zshenv}
	}
	env := map[string]string{"PATH": "/usr/bin", "SHELL": "/bin/zsh"}
	for k, v := range want {
		env[k] = v
	}
	for _, c := range change {
		env[c.name] = c.value
	}
	return findRow(t, envLayerRunFiles(t, files, env), "env layer propagation")
}

func d45Values(t *testing.T, set func(*render.Settings)) (profile, zshenv string, want map[string]string) {
	t.Helper()
	profile, zshenv, vars := layerWith(t, set)
	want = map[string]string{}
	for _, v := range vars {
		want[v.Name] = v.Value
	}
	return profile, zshenv, want
}

// d45Printed reports whether the row holds the case's value, for a value
// long enough to tell.
func d45Printed(row Row, c d45Case) bool {
	return len(strings.TrimSpace(c.value)) >= 6 && strings.Contains(row.Detail, strings.TrimSpace(c.value))
}

const d45Note = " protective variable(s) set to a value at least as strict as the env layer's ("

// A protective variable whose session value is at least as strict as the
// layer's leaves the row OK, with a note naming it (decision 45), on both
// platforms; with a weaker one beside it, the row is WEAK naming only that
// one, and keeps the note. No value is printed.
// CONTROL: on 00989c8 each of these rows is WEAK, "1 set to a value other
// than the env layer's (NAME)".
func TestD45_StricterProtectiveValueIsANote(t *testing.T) {
	testfs.NotOnWindows(t, "sch writes no settings for all accounts there yet")
	testfs.RequireRoot(t)
	profile, zshenv, want := d45Values(t, func(*render.Settings) {})
	strict, _ := d45Cases(t, want)
	seen := map[string]bool{}
	for _, zsh := range []bool{false, true} {
		for _, c := range strict {
			seen[c.name] = true
			row := d45Run(t, zsh, profile, zshenv, want, c)
			if row.Status != StatusOK || !strings.Contains(row.Detail, "note: 1"+d45Note+c.name+")") ||
				!strings.Contains(row.Detail, "(decision 45)") || strings.Contains(row.Detail, "value other than") || d45Printed(row, c) {
				t.Fatalf("zsh %v: %s=%q: %+v", zsh, c.name, c.value, row)
			}
		}
		row := d45Run(t, zsh, profile, zshenv, want, d45Case{"BUNDLE_COOLDOWN", "3650"}, d45Case{"GOTOOLCHAIN", "auto"})
		if row.Status != StatusWEAK || !strings.Contains(row.Detail, "1 set to a value other than the env layer's (GOTOOLCHAIN)") ||
			!strings.Contains(row.Detail, "note: 1"+d45Note+"BUNDLE_COOLDOWN)") {
			t.Fatalf("zsh %v: one stricter, one weaker: %+v", zsh, row)
		}
	}
	for _, n := range d45Ordered {
		if n != "NPM_CONFIG_IGNORE_SCRIPTS" && !seen[n] {
			t.Errorf("%s: no stricter case", n)
		}
	}
}

// Install scripts off: where the layer says NPM_CONFIG_IGNORE_SCRIPTS=false
// (npm_ignore_scripts: false), a session's true is stricter; no other word
// is taken for it.
// CONTROL: on 00989c8 the true case is WEAK.
func TestD45_ScriptsOffIsStricter(t *testing.T) {
	testfs.NotOnWindows(t, "sch writes no settings for all accounts there yet")
	testfs.RequireRoot(t)
	profile, zshenv, want := d45Values(t, func(s *render.Settings) { s.NpmIgnoreScripts = false })
	if want["NPM_CONFIG_IGNORE_SCRIPTS"] != "false" {
		t.Fatalf("the layer's NPM_CONFIG_IGNORE_SCRIPTS is %q", want["NPM_CONFIG_IGNORE_SCRIPTS"])
	}
	for _, zsh := range []bool{false, true} {
		row := d45Run(t, zsh, profile, zshenv, want, d45Case{"NPM_CONFIG_IGNORE_SCRIPTS", "true"})
		if row.Status != StatusOK || !strings.Contains(row.Detail, "note: 1"+d45Note+"NPM_CONFIG_IGNORE_SCRIPTS)") {
			t.Fatalf("zsh %v: true over false: %+v", zsh, row)
		}
		for _, v := range []string{"1", "TRUE", "yes", " true", "on"} {
			row := d45Run(t, zsh, profile, zshenv, want, d45Case{"NPM_CONFIG_IGNORE_SCRIPTS", v})
			if row.Status != StatusWEAK || !strings.Contains(row.Detail, "1 set to a value other than the env layer's (NPM_CONFIG_IGNORE_SCRIPTS)") {
				t.Fatalf("zsh %v: %q over false: %+v", zsh, v, row)
			}
		}
	}
}

// A weaker value, or one sch cannot compare, keeps the row WEAK naming the
// variable, with no note of decision 45: age gates shorter, over 100 years,
// or not written as a plain count; cutoffs later, before 1970, or in another
// form than YYYY-MM-DDTHH:MM:SSZ; fewer Composer events; an empty
// PYTHONSAFEPATH; and a value of any variable without an order (GOPROXY=off,
// GOTOOLCHAIN=path, ...).
// Kills a comparison that takes a weaker value as stricter. Passes on
// 00989c8 (every other value was WEAK).
func TestD45_WeakerOrNotComparableStaysWeak(t *testing.T) {
	testfs.NotOnWindows(t, "sch writes no settings for all accounts there yet")
	testfs.RequireRoot(t)
	profile, zshenv, want := d45Values(t, func(*render.Settings) {})
	_, weak := d45Cases(t, want)
	for _, zsh := range []bool{false, true} {
		for _, c := range weak {
			row := d45Run(t, zsh, profile, zshenv, want, c)
			if row.Status != StatusWEAK || !strings.Contains(row.Detail, "1 set to a value other than the env layer's ("+c.name+")") ||
				strings.Contains(row.Detail, d45Note) || d45Printed(row, c) {
				t.Fatalf("zsh %v: %s=%q: %+v", zsh, c.name, c.value, row)
			}
		}
	}
}
