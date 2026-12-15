//go:build linux || darwin

package verify

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// The control is the same session with no platform variables. The note
// counts as N/A, never as an extra verified tool or a strict-mode failure.
func TestD69_PlatformNames(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	env := map[string]string{
		"WORKSPACE_INSTANCE": "private-value", "AGENT_TRANSCRIPTS": "private-value",
		"SAND_SESSION": "private-value", "EDITOR_PLATFORM_PIP_MODE": "private-value",
		"NODE_DISABLE_COMPILE_CACHE": "1",
	}
	rep, calls := d631Run(t, d631With(s, env))
	note := zfu3Row(rep, "env other variables")
	want := "AGENT_TRANSCRIPTS, EDITOR_PLATFORM_PIP_MODE, SAND_SESSION, WORKSPACE_INSTANCE"
	if note.Status != StatusNA || note.Evidence != EvidenceByDesign || !strings.HasPrefix(note.Detail, want) ||
		strings.Contains(note.Detail, "NODE_DISABLE_COMPILE_CACHE") {
		t.Errorf("unexpected informational row: %+v", note)
	}
	if strings.Contains(d54Text(t, rep), "private-value") {
		t.Error("a session value was printed")
	}
	for tool, child := range calls {
		if strings.Contains(strings.Join(child, "\n"), "private-value") {
			t.Errorf("%s inherited a platform setting", tool)
		}
	}
	withoutNote := slices.DeleteFunc(slices.Clone(rep.Rows), func(r Row) bool { return r.Protection == note.Protection })
	if !slices.Equal(withoutNote, base.Rows) || !slices.Equal(rep.Result.ToolsSeen, base.Result.ToolsSeen) ||
		rep.Result.NADesign != base.Result.NADesign+1 || rep.ExitCode(true, "any") != base.ExitCode(true, "any") {
		t.Errorf("platform names changed coverage: %+v vs %+v", rep.Result, base.Result)
	}
}

// Near misses of reviewed prefixes stay visible but do not affect grades.
func TestD69_PrefixBoundaries(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	for _, name := range []string{"LCZZ", "LC_", "SDKMANZZ"} {
		rep, _ := d631Run(t, d631With(s, map[string]string{name: "x"}))
		if vouchFor(name) != nil || !invNames(zfu3Row(rep, "env other variables").Detail, name) ||
			!slices.Equal(d631GateOK(base), d631GateOK(rep)) {
			t.Errorf("%s should be informational only", name)
		}
	}
}

func TestD69_SessionGitConfig(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	safe := map[string]string{
		"GIT_CONFIG_COUNT": "2",
		"GIT_CONFIG_KEY_0": "advice.detachedHead", "GIT_CONFIG_VALUE_0": "false",
		"GIT_CONFIG_KEY_1": "advice.statusHints", "GIT_CONFIG_VALUE_1": "true",
	}
	for _, env := range []map[string]string{safe, {"GIT_CONFIG_COUNT": "0"}, {"NODE_DISABLE_COMPILE_CACHE": "1"}} {
		rep, calls := d631Run(t, d631With(s, env))
		if !slices.Equal(rep.Rows, base.Rows) {
			t.Errorf("unexpected change for %v: %+v", slices.Sorted(maps.Keys(env)), zfu3Row(rep, "env unvouched variables"))
		}
		for tool, child := range calls {
			if strings.Contains(strings.Join(child, "\n"), "GIT_CONFIG_KEY_") {
				t.Errorf("%s inherited Git settings", tool)
			}
		}
	}
	for _, tc := range []struct{ key, value string }{
		{"GIT_CONFIG_COUNT", ""}, {"GIT_CONFIG_COUNT", "-1"}, {"GIT_CONFIG_COUNT", "02"},
		{"GIT_CONFIG_COUNT", "999999999999999999999"}, {"GIT_CONFIG_COUNT", "3"},
		{"GIT_CONFIG_COUNT", "1"}, {"GIT_CONFIG_KEY_1", "other.private-key"},
		{"GIT_CONFIG_VALUE_1", "private-value"}, {"GIT_CONFIG_KEY_00", "advice.statusHints"},
		{"GIT_CONFIG_VALUE_3", "private-value"}, {"GIT_CONFIG_KEY_0", ""}, {"GIT_CONFIG_VALUE_0", ""},
	} {
		env := maps.Clone(safe)
		if tc.value == "" {
			delete(env, tc.key)
		} else {
			env[tc.key] = tc.value
		}
		rep, _ := d631Run(t, d631With(s, env))
		if got := d631GateOK(rep); len(got) != 0 {
			t.Errorf("invalid group (%s) left OK rows %v", tc.key, got)
		}
		note := zfu3Row(rep, "env unvouched variables")
		for k := range env {
			if !strings.Contains(note.Detail, k) {
				t.Errorf("invalid group (%s) omitted %s", tc.key, k)
			}
		}
		if strings.Contains(d54Text(t, rep), "private-") {
			t.Errorf("reported a Git key or value for %s", tc.key)
		}
	}
}

func TestD69_Scope(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	for _, tc := range []struct{ name, row string }{
		{"GO_FUTURE", "go checksum verification"}, {"PNPM_FUTURE", "pnpm age gate"},
		{"PROMPT_COMMAND", "npm age gate"}, {"XDG_FUTURE", "npm age gate"}, {"GIT_FUTURE", "pip native age gate"},
		{"PHP_FUTURE", "composer config in effect"}, {"nPm_cOnFiG_future", "npm age gate"},
		{"PYTHONFUTURE", "pip native age gate"}, {"NODE_FUTURE", "npm age gate"},
	} {
		rep, _ := d631Run(t, d631With(s, map[string]string{tc.name: "1", "AGENT_INSTANCE": "1"}))
		r := zfu3Row(rep, tc.row)
		if r.Status != StatusWEAK || !strings.Contains(r.Detail, tc.name) || strings.Contains(r.Detail, "AGENT_INSTANCE") {
			t.Errorf("%s: unexpected row %+v", tc.name, r)
		}
	}
	for _, name := range []string{"GO_FUTURE", "PNPM_FUTURE", "COMPOSER_FUTURE"} {
		rep, _ := d631Run(t, d631With(s, map[string]string{name: "1"}))
		if row := "pip native age gate"; zfu3Row(rep, row) != zfu3Row(base, row) {
			t.Errorf("unrelated %s changed pip", name)
		}
	}
	rep, _ := d631Run(t, d631With(s, map[string]string{"PIP_FIND_LINKS": "/work/wheels", "AGENT_INSTANCE": "1"}))
	if r := zfu3Row(rep, "pip native age gate"); r.Status != StatusGAP {
		t.Errorf("known GAP changed: %+v", r)
	}
}
