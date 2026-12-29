//go:build linux || darwin || windows

package verify

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
)

func TestPipCommandPolicy(t *testing.T) {
	for _, tc := range []struct{ line, gate, want string }{
		{"install.uploaded-prior-to='P1D'", "pip native age gate", StatusGAP},
		{"download.uploaded-prior-to='P1D'", "pip native age gate", StatusGAP},
		{"wheel.uploaded-prior-to='P1D'", "pip native age gate", StatusGAP},
		{"index.uploaded-prior-to='P1D'", "pip native age gate", StatusGAP},
		{"lock.uploaded-prior-to='P1D'", "pip native age gate", StatusGAP},
		{"lock.uploaded-prior-to='P2D'", "pip native age gate", StatusOK},
		{"lock.uploaded-prior-to='P14D'", "pip native age gate", StatusOK},
		{"lock.uploaded-prior-to='P1D'\nlock.uploaded-prior-to='P2D'", "pip native age gate", StatusWEAK},
		{"lock.uploaded-prior-to='private-marker-928'", "pip native age gate", StatusWEAK},
		{"list.uploaded-prior-to='P1D'", "pip native age gate", StatusOK},
		{"lock.only-binary=':none:'", "pip source-build blocking", StatusWEAK},
		{"install.uploaded-prior-to='P2D'", "pip native age gate", StatusOK},
		{"install.uploaded-prior-to='P14D'", "pip native age gate", StatusOK},
		{"global.uploaded-prior-to='P1D'", "pip native age gate", StatusWEAK},
		{"install.only-binary=':none:'", "pip source-build blocking", StatusGAP},
		{"install.no-binary='private-marker-928'", "pip source-build blocking", StatusGAP},
		{"install.no-binary=':none:'", "pip source-build blocking", StatusWEAK},
		{"install.only-binary=':all:'", "pip source-build blocking", StatusWEAK},
		{"install.only-binary=':none:'\n:env:.only-binary=':all:'", "pip source-build blocking", StatusGAP},
	} {
		t.Run(tc.line, func(t *testing.T) {
			s := projectSession(t)
			s.tools["python3"]["-m pip config list --log /dev/null"] += tc.line + "\n"
			rep, _ := d631Run(t, s)
			assertCountInvariant(t, rep)
			row := findRow(t, rep, tc.gate)
			if row.Status != tc.want || strings.Contains(row.Detail, "private-marker-928") {
				t.Fatalf("%+v", row)
			}
			if tc.gate == "pip source-build blocking" && tc.want == StatusWEAK && !strings.HasPrefix(row.Detail, "pip install ") {
				t.Errorf("missing install scope: %+v", row)
			}
		})
	}
}

func TestPipCutoffLayers(t *testing.T) {
	const global = "global.uploaded-prior-to='P2D'\n"
	const conflict = global + "global.uploaded-prior-to='P7D'\n"
	const install = "install.uploaded-prior-to='P2D'\n"
	const lock = "lock.uploaded-prior-to='P1D'\n"
	const literal = ":env:.uploaded-prior-to='P7D'\n"
	for _, tc := range []struct {
		name, config, want string
		env                map[string]string
	}{
		{"global conflict", conflict, StatusWEAK, nil},
		{"global conflict with short lock", conflict + lock, StatusGAP, nil},
		{"no global", install, StatusWEAK, nil},
		{"no global with short lock", install + lock, StatusGAP, nil},
		{"literal wins", global + lock + literal, StatusOK, nil},
		{"space inside section", global + lock + " " + literal, StatusGAP, nil},
		{"ignored lock", global + " " + lock, StatusOK, nil},
		{"invalid earlier duration", global + "lock.uploaded-prior-to='PT48H'\n" + literal, StatusGAP, nil},
		{"unknown earlier format", global + "lock.uploaded-prior-to='private-marker-928'\n" + literal, StatusWEAK, nil},
		{"empty session clears literal", global + lock + literal, StatusGAP, map[string]string{"PIP_UPLOADED_PRIOR_TO": ""}},
		{"empty alias clears literal", global + lock + literal, StatusGAP, map[string]string{"PIP_uploaded_prior_to": ""}},
		{"empty session clears short literal", global + ":env:.uploaded-prior-to='P1D'\n", StatusOK, map[string]string{"PIP_UPLOADED_PRIOR_TO": ""}},
		{"ambiguous final layer", global + lock + literal + ":env:.uploaded-prior-to='P8D'\n", StatusWEAK, nil},
		{"empty clears ambiguous layer", global + lock + literal + ":env:.uploaded-prior-to='P8D'\n", StatusGAP, map[string]string{"PIP_UPLOADED_PRIOR_TO": ""}},
		{"session order unknown", global + lock, StatusWEAK, map[string]string{"PIP_UPLOADED_PRIOR_TO": "P2D", "PIP_uploaded_prior_to": ""}},
		{"both session names empty", global + lock, StatusGAP, map[string]string{"PIP_UPLOADED_PRIOR_TO": "", "PIP_uploaded_prior_to": ""}},
		{"ambiguous final layer all short", global + lock + ":env:.uploaded-prior-to='P1D'\n:env:.uploaded-prior-to='P0D'\n", StatusGAP, nil},
		{"mixed final layer", global + lock + literal + ":env:.uploaded-prior-to='P0D'\n", StatusWEAK, nil},
		{"blank differs from empty", global + ":env:.uploaded-prior-to='P1D'\n", StatusWEAK, map[string]string{"PIP_UPLOADED_PRIOR_TO": " "}},
		{"fixed mixed session", global + lock, StatusWEAK, map[string]string{"PIP_UPLOADED_PRIOR_TO": "2026-12-06T12:00:00Z", "PIP_uploaded_prior_to": ""}},
		{"short or empty", global + lock + ":env:.uploaded-prior-to='P1D'\n:env:.uploaded-prior-to=''\n", StatusGAP, nil},
		{"strong or empty", global + lock + literal + ":env:.uploaded-prior-to=''\n", StatusWEAK, nil},
		{"no default", lock, StatusGAP, nil},
		{"recent mixed session", global + lock, StatusGAP, map[string]string{"PIP_UPLOADED_PRIOR_TO": "P0D", "PIP_uploaded_prior_to": ""}},
		{"session wins", global + lock, StatusOK, map[string]string{"PIP_UPLOADED_PRIOR_TO": "P2D"}},
		{"valid earlier alternatives", conflict + lock + "lock.uploaded-prior-to='P4D'\n", StatusOK, map[string]string{"PIP_UPLOADED_PRIOR_TO": "P2D"}},
		{"invalid earlier alternative", global + lock + "lock.uploaded-prior-to='PT48H'\n", StatusWEAK, map[string]string{"PIP_UPLOADED_PRIOR_TO": "P2D"}},
		{"valid alternatives before literal", global + lock + "lock.uploaded-prior-to='P4D'\n" + literal, StatusOK, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			s.tools["python3"]["-m pip config list --log /dev/null"] = tc.config
			rep, _ := d631Run(t, d631With(s, tc.env))
			assertCountInvariant(t, rep)
			row := findRow(t, rep, "pip native age gate")
			if row.Status != tc.want || strings.Contains(row.Detail, "private-marker-928") {
				t.Fatalf("wanted %s, got %+v", tc.want, row)
			}
			if tc.name == "short or empty" && (!strings.Contains(row.Detail, "conflicting") || !strings.Contains(condenseDetail(row.Detail), "pip lock")) {
				t.Errorf("missing conflict or primary lock reason: %+v", row)
			}
			if strings.HasSuffix(tc.name, "mixed session") {
				if !strings.Contains(row.Detail, "empty") {
					t.Errorf("missing session ambiguity: %+v", row)
				}
			} else if tc.want == StatusGAP && !strings.Contains(row.Detail, "pip lock cutoff") && !strings.Contains(row.Detail, "pip :env: cutoff") {
				t.Errorf("missing command reason: %+v", row)
			}
		})
	}
}

func TestPipCommandDates(t *testing.T) {
	// The clock is 2026-12-08 12:00 UTC and the requested wait is 48 hours.
	for _, tc := range []struct{ cutoff, want string }{
		{"2026-12-06T14:00:00+0300", StatusWEAK},
		{"2026-12-06T14:00:00+0000", StatusGAP},
		{"2026-12-06T14:00:00Z", StatusGAP},
		{"2026-12-06", StatusWEAK},
		{"2026-12-06T14:00:00", StatusWEAK},
		{"2026-12-08", StatusGAP},
		{"9999-06-01T00:00:00Z", StatusGAP},
		{"1600-01-01T00:00:00Z", StatusWEAK},
		{"private-marker-928", StatusWEAK},
	} {
		t.Run(tc.cutoff, func(t *testing.T) {
			s := projectSession(t)
			s.tools["python3"]["-m pip config list --log /dev/null"] = "global.uploaded-prior-to='2026-12-06T12:00:00Z'\nlock.uploaded-prior-to='" + tc.cutoff + "'\n"
			rep, _ := d631Run(t, s)
			assertCountInvariant(t, rep)
			row := findRow(t, rep, "pip native age gate")
			if row.Status != tc.want || !strings.Contains(row.Detail, "pip lock") || strings.Contains(row.Detail, "private-marker-928") {
				t.Fatalf("wanted %s with a lock explanation, got %+v", tc.want, row)
			}
		})
	}
}

// pip parses the command's cutoff even when a later setting wins.
// Keep the hour width as the only difference between each pair.
func TestPipOverriddenTimestampHour(t *testing.T) {
	for _, command := range []string{"install", "lock"} {
		for _, source := range []string{"file", "session"} {
			for _, suffix := range []string{"Z", "+00:00", "+05:00", "+0000", ".000Z"} {
				t.Run(command+"/"+source+"/"+suffix, func(t *testing.T) {
					for _, hour := range []string{"01", "1"} {
						date := "2026-12-06T" + hour + ":00:00" + suffix
						cfg := "global.uploaded-prior-to='P7D'\n" + command + ".uploaded-prior-to='" + date + "'\n"
						s := projectSession(t)
						if source == "file" {
							cfg += ":env:.uploaded-prior-to='P7D'\n"
						} else {
							s = d631With(s, map[string]string{"PIP_UPLOADED_PRIOR_TO": "P7D"})
						}
						s.tools["python3"]["-m pip config list --log /dev/null"] = cfg
						rep, _ := d631Run(t, s)
						assertCountInvariant(t, rep)
						row := findRow(t, rep, "pip native age gate")
						if hour == "01" {
							if row.Status != StatusOK {
								t.Errorf("valid %s under override: %+v", date, row)
							}
						} else if row.Status != StatusWEAK || !strings.Contains(row.Detail, "pip "+command+" cutoff") || strings.Contains(row.Detail, date) {
							t.Errorf("unconfirmed %s under override: %+v", date, row)
						}
					}
				})
			}
		}
	}
}

func TestPipSingleDigitHourUnconfirmed(t *testing.T) {
	const malformed = "2026-12-06T1:00:00+00:00"
	for _, source := range []string{"global", "session"} {
		s := projectSession(t)
		if source == "session" {
			s = d631With(s, map[string]string{"PIP_UPLOADED_PRIOR_TO": malformed})
		} else {
			s.tools["python3"]["-m pip config list --log /dev/null"] = "global.uploaded-prior-to='" + malformed + "'\n"
		}
		rep, _ := d631Run(t, s)
		row := findRow(t, rep, "pip native age gate")
		if row.Status != StatusWEAK || !strings.Contains(row.Detail, "unparsed") || strings.Contains(row.Detail, malformed) {
			t.Errorf("%s: expected an unparsed cutoff without its value, got %+v", source, row)
		}
	}
}

func TestPipMixedSessionCutoffs(t *testing.T) {
	const upper, lower = "PIP_UPLOADED_PRIOR_TO", "PIP_uploaded_prior_to"
	const malformed = "2026-12-06T1:00:00+00:00"
	for _, tc := range []struct{ other, want string }{
		{"P0D", StatusGAP},
		{"2026-12-08T11:00:00Z", StatusGAP},
		{"P7D", StatusWEAK},
		{"", StatusWEAK},
	} {
		for _, keys := range [][2]string{{upper, lower}, {lower, upper}} {
			s := d631With(projectSession(t), map[string]string{keys[0]: malformed, keys[1]: tc.other})
			rep, _ := d631Run(t, s)
			assertCountInvariant(t, rep)
			count := 0
			for i, row := range rep.Rows {
				if strings.Contains(row.Detail, malformed) || (tc.other != "" && strings.Contains(row.Detail, tc.other)) {
					t.Fatal("session value disclosed")
				}
				if row.Protection != "pip native age gate" {
					continue
				}
				count++
				if row.Status != tc.want || (tc.want == StatusGAP && rep.meta[i].class != ClassConfig) {
					t.Errorf("%s malformed, %s=%q: want %s, got %+v", keys[0], keys[1], tc.other, tc.want, row)
				}
			}
			if count != 1 {
				t.Fatalf("got %d pip age rows", count)
			}
		}
	}
}

func TestPipSessionWeakTie(t *testing.T) {
	const upper, lower = "PIP_UPLOADED_PRIOR_TO", "PIP_uploaded_prior_to"
	const fresh = "2026-12-06T12:00:00Z"
	for _, tc := range []struct{ other, reason, evidence string }{
		{"P1D", "shorter", EvidenceStatic},
		{"2026-12-06T1:00:00Z", "unparsed", EvidencePresent},
	} {
		for _, keys := range [][2]string{{upper, lower}, {lower, upper}} {
			rep, _ := d631Run(t, d631With(projectSession(t), map[string]string{keys[0]: fresh, keys[1]: tc.other}))
			row := findRow(t, rep, "pip native age gate")
			if row.Status != StatusWEAK || row.Evidence != tc.evidence || !strings.Contains(row.Detail, keys[1]) ||
				!strings.Contains(row.Detail, tc.reason) || strings.Contains(row.Detail, tc.other) || strings.Contains(row.Detail, fresh) {
				t.Errorf("expected %s diagnosis for %s, got %+v", tc.reason, keys[1], row)
			}
		}
	}
}

func TestPipSessionOffsetLimit(t *testing.T) {
	const key = "PIP_UPLOADED_PRIOR_TO"
	for _, zone := range []string{"+23:59", "+24:00", "-24:00", "+23:60"} {
		date := "2026-12-05T12:00:00" + zone
		for _, session := range []bool{false, true} {
			s := projectSession(t)
			if session {
				s = d631With(s, map[string]string{key: date})
			} else {
				s.tools["python3"]["-m pip config list --log /dev/null"] = "global.uploaded-prior-to='" + date + "'\n"
			}
			rep, _ := d631Run(t, s)
			row := findRow(t, rep, "pip native age gate")
			unconfirmed := zone != "+23:59"
			if row.Status != StatusWEAK || strings.Contains(row.Detail, "unparsed") != unconfirmed {
				t.Errorf("session=%t offset=%s: %+v", session, zone, row)
			}
			warned := false
			for _, r := range rep.Rows {
				if r.Protection == "env config-redirect vars" && strings.Contains(r.Detail, key) {
					warned = true
				}
				if session && strings.Contains(r.Detail, date) {
					t.Fatal("session cutoff disclosed")
				}
			}
			if warned != (session && unconfirmed) {
				t.Errorf("session=%t offset=%s: redirect warning=%t", session, zone, warned)
			}
		}
	}
}

func TestPipTimestampSessionWarning(t *testing.T) {
	const key = "PIP_UPLOADED_PRIOR_TO"
	for _, hour := range []string{"01", "1"} {
		date := "2026-12-06T" + hour + ":00:00+00:00"
		rep, _ := d631Run(t, d631With(projectSession(t), map[string]string{key: date}))
		warned := false
		for _, row := range rep.Rows {
			if row.Protection == "env config-redirect vars" {
				warned = row.Status == StatusWEAK && strings.Contains(row.Detail, key)
			}
			if strings.Contains(row.Detail, date) {
				t.Fatal("session cutoff disclosed")
			}
		}
		if warned != (hour == "1") {
			t.Errorf("hour %q: session warning = %t", hour, warned)
		}
	}
}

func TestPipCondensedGapReason(t *testing.T) {
	s := projectSession(t)
	s.tools["python3"]["-m pip config list --log /dev/null"] = "global.uploaded-prior-to='P0D'\nlock.uploaded-prior-to='2020-01-01'\n"
	rep, _ := d631Run(t, s)
	row := findRow(t, rep, "pip native age gate")
	if row.Status != StatusGAP || !strings.Contains(condenseDetail(row.Detail), "0 days") || !strings.Contains(row.Detail, "pip lock") {
		t.Fatalf("keep the gap first and the warning in the full detail: %+v", row)
	}
}

func TestPipBeforeFirstQuery(t *testing.T) {
	const setting = "[global]\npython = /private-marker-928\n"
	const current = "/home/u/.config/pip/pip.conf"
	const legacy = "/home/u/.pip/pip.conf"
	for _, tc := range []struct {
		name    string
		files   map[string]string
		blocked bool
	}{
		{"system", map[string]string{root.PipConfigDir + "/pip.conf": setting}, true},
		{"legacy", map[string]string{legacy: setting}, true},
		{"current", map[string]string{current: setting}, true},
		{"prefix", map[string]string{"/usr/pip.conf": setting}, true},
		{"later empty", map[string]string{legacy: setting, current: "[global]\npython=\n"}, true},
		{"site empty", map[string]string{current: setting, "/usr/pip.conf": "[global]\npython=\n"}, true},
		{"system then empty", map[string]string{root.PipConfigDir + "/pip.conf": setting, current: "[global]\npython=\n"}, true},
		{"all empty", map[string]string{legacy: "[global]\npython=\n", current: "[global]\npython=\n"}, false},
		{"unrelated", map[string]string{current: "[install]\npython=other\n"}, false},
		{"unreadable", map[string]string{current: strings.Repeat("x", maxConfigBytes+1)}, true},
		{"inline", map[string]string{current: "[global]\n--PYTHON: other\n"}, true},
		{"continuation", map[string]string{current: "[global]\npython=\n  other\n"}, true},
		{"defaults", map[string]string{current: "[DEFAULT]\npython=other\n[global]\nretries=1\n"}, true},
		{"section case", map[string]string{current: "[Global]\npython=other\n"}, false},
		{"duplicate", map[string]string{current: "[global]\npython=x\npython=\n"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			for p, b := range tc.files {
				s.files[p] = b
			}
			r, env := d631Run(t, s)
			assertCountInvariant(t, r)
			if _, ok := env["python3"]; ok == tc.blocked {
				t.Fatalf("launched python3 = %t", ok)
			}
			if _, ok := env["poetry"]; ok || findRow(t, r, "poetry publish-age gate").Status == StatusNA {
				t.Fatal("lost independent Poetry check")
			}
			if !tc.blocked && !slices.Contains(env["python3"], "_PIP_RUNNING_IN_SUBPROCESS=1") {
				t.Fatal("missing dispatch guard")
			}
			for _, gate := range []string{"pip native age gate", "pip source-build blocking"} {
				row := findRow(t, r, gate)
				if strings.Contains(row.Detail, "private-marker-928") || tc.blocked && (row.Status != StatusGAP || !strings.Contains(row.Detail, "interpreter")) {
					t.Errorf("%+v", row)
				}
			}
		})
	}
}

func TestPipOutputLimit(t *testing.T) {
	const key = "-m pip config list --log /dev/null"
	for _, tc := range []struct {
		name, line, age, source string
		size                    int
	}{
		{"complete", "", StatusOK, StatusWEAK, probe.ToolOutputLimit - 1},
		{"at limit", "", StatusWEAK, StatusGAP, probe.ToolOutputLimit},
		{"known short wait", "install.uploaded-prior-to='P1D'\n", StatusGAP, StatusGAP, probe.ToolOutputLimit},
		{"protective final override", "lock.uploaded-prior-to='P1D'\n:env:.uploaded-prior-to='P7D'\n", StatusWEAK, StatusGAP, probe.ToolOutputLimit},
		{"short final override", "lock.uploaded-prior-to='P1D'\n:env:.uploaded-prior-to='P1D'\n", StatusGAP, StatusGAP, probe.ToolOutputLimit},
		{"empty final override", "lock.uploaded-prior-to='P1D'\n:env:.uploaded-prior-to=''\n", StatusGAP, StatusGAP, probe.ToolOutputLimit},
		{"invalid command before override", "lock.uploaded-prior-to='Pbad'\n:env:.uploaded-prior-to='P7D'\n", StatusGAP, StatusGAP, probe.ToolOutputLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			head := s.tools["python3"][key] + tc.line + "global.z-other='private-marker-928"
			s.tools["python3"][key] = head + strings.Repeat("x", tc.size-len(head)-2) + "'\n"
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			for k, want := range map[string]string{"pip native age gate": tc.age, "pip source-build blocking": tc.source} {
				if row := findRow(t, r, k); row.Status != want || strings.Contains(row.Detail, "private-marker-928") {
					t.Errorf("%+v want %s", row, want)
				}
			}
		})
	}
}

func TestPipCutoffBeyondLimit(t *testing.T) {
	s := projectSession(t)
	s.tools["python3"]["-m pip config list --log /dev/null"] = strings.Repeat(" ", probe.ToolOutputLimit)
	r, _ := d631Run(t, s)
	row := findRow(t, r, "pip native age gate")
	if row.Status != StatusGAP || !strings.Contains(row.Detail, "output limit") || strings.Contains(row.Detail, "sch apply") {
		t.Errorf("incomplete readback described as absent: %+v", row)
	}
}

// A static date still goes stale. Report where it came from even when a
// fresh setting earns the same conservative grade as the file fallback.
func TestPipAbsoluteCutoffEvidence(t *testing.T) {
	tools := zfu3Pip(t)
	const gate = "pip native age gate"
	live := findRow(t, zfu3Run(t, tools, nil), gate)
	if live.Status != StatusWEAK || live.Evidence != EvidenceParsed || strings.Contains(live.Detail, "file presence") {
		t.Errorf("query result: %+v", live)
	}
	delete(tools["python3"], "-m pip config list --log /dev/null")
	file := d54RunFiles(t, tools, nil, map[string]string{"/home/u/.config/pip/pip.conf": "[global]\nuploaded-prior-to = " + fixedNow.Add(-55*3600e9).UTC().Format("2006-01-02T15:04:05Z") + "\n"})
	fallback := findRow(t, file, gate)
	if fallback.Status != StatusWEAK || fallback.Evidence != EvidencePresent || !strings.Contains(fallback.Detail, "file presence") {
		t.Errorf("file fallback: %+v", fallback)
	}
}

func TestPipSessionEvidence(t *testing.T) {
	for _, tc := range []struct{ mode, want, evidence string }{
		{"complete", StatusOK, EvidenceStatic},
		{"failed", StatusWEAK, EvidencePresent},
		{"capped", StatusWEAK, EvidencePresent},
		{"capped invalid first", StatusWEAK, EvidencePresent},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			tools := zfu3Pip(t)
			const key = "-m pip config list --log /dev/null"
			switch tc.mode {
			case "failed":
				delete(tools["python3"], key)
			case "capped":
				tools["python3"][key] = strings.Repeat(" ", probe.ToolOutputLimit)
			case "capped invalid first":
				const head = "lock.uploaded-prior-to='PT48H'\n"
				tools["python3"][key] = head + strings.Repeat(" ", probe.ToolOutputLimit-len(head))
			}
			row := findRow(t, zfu3Run(t, tools, map[string]string{"PIP_UPLOADED_PRIOR_TO": "P77D"}), "pip native age gate")
			if row.Status != tc.want || row.Evidence != tc.evidence || strings.Contains(row.Detail, "77") || strings.Contains(row.Detail, "reports") || !strings.Contains(row.Detail, "PIP_UPLOADED_PRIOR_TO") {
				t.Errorf("session readback: %+v", row)
			}
		})
	}
}

func TestPipSourceEvidence(t *testing.T) {
	for _, tc := range []struct {
		key, value       string
		failed           bool
		status, evidence string
	}{
		{"", "", false, StatusWEAK, EvidenceParsed},
		{"", "", true, StatusGAP, EvidencePresent},
		{"PIP_ONLY_BINARY", "", false, StatusWEAK, EvidenceParsed},
		{"PIP_NO_BINARY", ":none:", true, StatusGAP, EvidencePresent},
		{"PIP_ONLY_BINARY", ":none:", false, StatusGAP, EvidenceStatic},
		{"PIP_NO_BINARY", "private-marker-928", false, StatusGAP, EvidenceStatic},
		{"PIP_NO_BINARY", "private-marker-928", true, StatusGAP, EvidenceStatic},
	} {
		tools := zfu3Pip(t)
		if tc.failed {
			delete(tools["python3"], "-m pip config list --log /dev/null")
		}
		env := map[string]string{}
		if tc.key != "" {
			env[tc.key] = tc.value
		}
		r := findRow(t, zfu3Run(t, tools, env), "pip source-build blocking")
		if r.Status != tc.status || r.Evidence != tc.evidence || strings.Contains(r.Detail, "private-marker-928") {
			t.Errorf("%s failed=%v: %+v", tc.key, tc.failed, r)
		}
	}
}

func TestPipNoBinaryReset(t *testing.T) {
	for _, tc := range []struct {
		name, key, value, extra, status, evidence string
		redirect                                  bool
	}{
		{"reset", "PIP_NO_BINARY", ":none:", "", StatusWEAK, EvidenceParsed, false},
		{"alias", "PIP_No_Binary", ":none:", "", StatusWEAK, EvidenceParsed, false},
		{"file allows source", "PIP_NO_BINARY", ":none:", "install.only-binary=':none:'", StatusGAP, EvidenceParsed, false},
		{"force source", "PIP_NO_BINARY", ":all:", "", StatusGAP, EvidenceStatic, true},
		{"package", "PIP_NO_BINARY", "private-marker-928", "", StatusGAP, EvidenceStatic, true},
		{"other reset", "PIP_ONLY_BINARY", ":none:", "", StatusGAP, EvidenceStatic, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools := zfu3Pip(t)
			tools["python3"]["-m pip config list --log /dev/null"] += tc.extra + "\n"
			rep := zfu3Run(t, tools, map[string]string{tc.key: tc.value})
			row := findRow(t, rep, "pip source-build blocking")
			red := zfu3Row(rep, "env config-redirect vars")
			if row.Status != tc.status || row.Evidence != tc.evidence || strings.Contains(red.Detail, tc.key) != tc.redirect || strings.Contains(d54Text(t, rep), "private-marker-928") {
				t.Errorf("source %+v redirect %+v", row, red)
			}
		})
	}
}

func TestPipReportedEnvSection(t *testing.T) {
	for _, tc := range []struct {
		line, age, source string
	}{
		{"", StatusOK, StatusWEAK},
		{":env:.only-binary=':none:'", StatusOK, StatusGAP},
		{":env:.only-binary='sch-example'", StatusOK, StatusWEAK},
		{":env:.only-binary=':all:,sch-example'", StatusOK, StatusWEAK},
		{":env:.only-binary=':none:,sch-example'", StatusOK, StatusGAP},
		{":env:.only-binary='sch-example,:none:'", StatusOK, StatusGAP},
		{":env:.only-binary='sch-example'\n:env:.only-binary=':none:'", StatusOK, StatusGAP},
		{":env:.no-binary=':all:'", StatusOK, StatusGAP},
		{":env:.no-binary=':none:'", StatusOK, StatusWEAK},
		{":env:.uploaded-prior-to='P1D'", StatusGAP, StatusWEAK},
		{":env:.uploaded-prior-to='P7D'", StatusOK, StatusWEAK},
	} {
		t.Run(tc.line, func(t *testing.T) {
			for _, env := range []map[string]string{nil, {"PIP_NO_BINARY": ":none:"}} {
				s := projectSession(t)
				s.tools["python3"]["-m pip config list --log /dev/null"] += tc.line + "\n"
				rep, _ := d631Run(t, d631With(s, env))
				age := findRow(t, rep, "pip native age gate")
				source := findRow(t, rep, "pip source-build blocking")
				if age.Status != tc.age || source.Status != tc.source {
					t.Errorf("age %+v source %+v", age, source)
				}
			}
		})
	}
}

func TestPipListingScope(t *testing.T) {
	s := projectSession(t)
	const list = "-m pip config list --log /dev/null"
	s.answer = func(tool string, env []string, args string) (string, bool, bool) {
		combined := tool == "python3" && args == list
		for _, key := range []string{"PIP_USER", "PIP_SITE", "PIP_GLOBAL", "PIP_ISOLATED"} {
			var found []string
			for _, entry := range env {
				if strings.HasPrefix(entry, key+"=") {
					found = append(found, entry)
				}
			}
			if combined {
				if !slices.Equal(found, []string{key + "=0"}) {
					t.Errorf("missing or conflicting %s control on pip listing", key)
					return s.tools["python3"][list], true, true
				}
			} else if len(found) != 0 {
				t.Errorf("%s escaped to another query (%s)", key, tool)
			}
		}
		if combined {
			return s.tools["python3"][list] + "install.only-binary=':none:'\ninstall.uploaded-prior-to='P1D'\n", true, true
		}
		return "", false, false
	}
	rep, _ := d631Run(t, d631With(s, map[string]string{"PIP_USER": "1", "PIP_GLOBAL": "1", "PIP_SITE": "1", "PIP_ISOLATED": "1"}))
	for _, gate := range []string{"pip source-build blocking", "pip native age gate"} {
		if row := findRow(t, rep, gate); row.Status != StatusGAP || row.Evidence != EvidenceParsed {
			t.Errorf("expected conflicting installation policy, got %+v", row)
		}
	}
}

func TestPipSessionValidatesEarlierCutoffs(t *testing.T) {
	for _, section := range []string{"global", "install", "download", "wheel", "index", "lock"} {
		for _, tc := range []struct{ cutoff, want string }{
			{"PT48H", StatusGAP},
			{"unknown-marker", StatusWEAK},
			{"P999999D", StatusGAP},
			{"9999-06-01T00:00:00Z", StatusOK},
			{"0000-01-01", StatusGAP},
			{"0000-01-01T01:00:00+24:00", StatusGAP},
			{"0000-01-01T1:00:00Z", StatusGAP},
			{"0001-01-01", StatusWEAK},
			{"2020-01-01T12:00:00+24:00", StatusWEAK},
			{"2020-01-01T12:00:00-2400", StatusWEAK},
			{"P1D", StatusOK},
			{"2026-12-08T00:00:00Z", StatusOK},
		} {
			t.Run(section+"/"+tc.cutoff, func(t *testing.T) {
				s := projectSession(t)
				s.tools["python3"]["-m pip config list --log /dev/null"] = section + ".uploaded-prior-to='" + tc.cutoff + "'\n:env:.uploaded-prior-to='P0D'\n"
				rep, _ := d631Run(t, d631With(s, map[string]string{"PIP_Uploaded_Prior_To": "P77D"}))
				assertCountInvariant(t, rep)
				row := findRow(t, rep, "pip native age gate")
				if row.Status != tc.want || row.Evidence != EvidenceStatic || strings.Contains(row.Detail, "77") || strings.Contains(row.Detail, "unknown-marker") {
					t.Errorf("expected %s without setting values, got %+v", tc.want, row)
				}
				if tc.want != StatusOK && !strings.Contains(condenseDetail(row.Detail), section+" cutoff") {
					t.Errorf("missing earlier setting in compact output: %+v", row)
				}
			})
		}
	}
}

func TestPipDurationReadback(t *testing.T) {
	const global = "global.uploaded-prior-to='P14D'\n"
	const lock = "lock.uploaded-prior-to='P7D'\n"
	const literal = ":env:.uploaded-prior-to='P3D'\n"
	for _, tc := range []struct{ name, cfg, want, compact, full, absent string }{
		{"default only", global, StatusOK, "global default", "14 days", "override"},
		{"lock shorter", global + lock, StatusOK, "lock cutoff 7 days", "14 days", "refuses nothing"},
		{"two operations", global + lock + "wheel.uploaded-prior-to='P5D'\n", StatusOK, "wheel cutoff 5 days", "lock cutoff 7 days", "refuses nothing"},
		{"file wins", global + lock + literal, StatusOK, ":env: cutoff 3 days", "14 days", "lock cutoff 7 days"},
		{"default insufficient", "global.uploaded-prior-to='P0D'\n" + literal, StatusGAP, "global default", ":env: cutoff 3 days", "refuses nothing"},
		{"too short", global + "lock.uploaded-prior-to='P1D'\n", StatusGAP, "lock cutoff 1 day", "global default", "refuses nothing"},
		{"year zero", "global.uploaded-prior-to='0000-01-01'\n", StatusGAP, "invalid pip cutoff year", "invalid pip cutoff year", "stale"},
		{"unrepresentable", "global.uploaded-prior-to='P999999D'\n", StatusGAP, "global", "duration", "999999"},
		{"overlong", "global.uploaded-prior-to='P" + strings.Repeat("0", 5000) + "7D'\n", StatusGAP, "global", "duration", "000000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			s.tools["python3"]["-m pip config list --log /dev/null"] = tc.cfg
			rep, _ := d631Run(t, s)
			assertCountInvariant(t, rep)
			r := findRow(t, rep, "pip native age gate")
			if r.Status != tc.want || !strings.Contains(condenseDetail(r.Detail), tc.compact) || !strings.Contains(r.Detail, tc.full) || strings.Contains(r.Detail, tc.absent) {
				t.Errorf("want %s with %q and %q, got %+v", tc.want, tc.compact, tc.full, r)
			}
		})
	}
}

func TestPipSessionDurationBounds(t *testing.T) {
	for _, val := range []string{"0000-01-01", " P77D ", "P999999D", "P0D", "P9999999999999999999999D"} {
		rep := zfu3Run(t, zfu3Pip(t), map[string]string{"PIP_UPLOADED_PRIOR_TO": val})
		row := findRow(t, rep, "pip native age gate")
		if row.Status != StatusGAP || strings.Contains(row.Detail, "77") || strings.Contains(row.Detail, "999") || strings.Contains(row.Detail, "0 days") {
			t.Errorf("unusable or zero session wait: %+v", row)
		}
	}
}

func TestPipFallbackAndSessionPrivacy(t *testing.T) {
	tools := zfu3Pip(t)
	delete(tools["python3"], "-m pip config list --log /dev/null")
	rep := d54RunFiles(t, tools, nil, map[string]string{"/home/u/.config/pip/pip.conf": "[global]\nuploaded-prior-to = P7D\n"})
	if r := findRow(t, rep, "pip native age gate"); r.Status != StatusWEAK || !strings.HasPrefix(condenseDetail(r.Detail), "File only") {
		t.Errorf("missing file qualification: %+v", r)
	}
	path := fixturePath("/home/u/.config/pip/pip.conf")
	rep = d54RunFiles(t, tools, nil, map[string]string{path: "[global]\nuploaded-prior-to = PT48H\n"})
	if r := findRow(t, rep, "pip native age gate"); r.Status != StatusGAP || !strings.Contains(condenseDetail(r.Detail), "listing failed") || !strings.Contains(r.Detail, path) {
		t.Errorf("missing evidence for invalid file setting: %+v", r)
	}
	const cutoff = "2026-08-01T00:00:00Z"
	rep = zfu3Run(t, zfu3Pip(t), map[string]string{"PIP_UPLOADED_PRIOR_TO": "P7D", "PIP_uploaded_prior_to": cutoff})
	r := findRow(t, rep, "pip native age gate")
	if r.Status != StatusWEAK || !strings.Contains(r.Detail, "stale") {
		t.Fatalf("missing stale cutoff diagnosis: %+v", r)
	}
	var out bytes.Buffer
	FormatTable(&out, rep, FormatOptions{Verbose: true})
	if err := FormatJSON(&out, rep); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), cutoff) || strings.Contains(out.String(), "h old vs") {
		t.Error("session cutoff or its age was disclosed")
	}
}

func TestPipLimitInsideOverride(t *testing.T) {
	const key = "-m pip config list --log /dev/null"
	for _, tc := range []struct{ global, end, want string }{
		{"'P2D'", "", StatusWEAK},
		{"'P2D'", "'P7", StatusWEAK},
		{"'P2D'", "''", StatusGAP},
		{"'2026-12-06T12:00:00Z'", "'P7D'", StatusWEAK},
		{"'P2D'\nglobal.uploaded-prior-to='P7D'", "'P7D'", StatusWEAK},
	} {
		s := projectSession(t)
		head := "global.uploaded-prior-to=" + tc.global + "\nlock.uploaded-prior-to='P1D'\nglobal.padding='"
		tail := "'\n:env:.uploaded-prior-to=" + tc.end
		s.tools["python3"][key] = head + strings.Repeat("x", probe.ToolOutputLimit-len(head)-len(tail)) + tail
		r, _ := d631Run(t, s)
		assertCountInvariant(t, r)
		if row := findRow(t, r, "pip native age gate"); row.Status != tc.want || !strings.Contains(row.Detail, "output limit") {
			t.Errorf("global %q override %q: %+v", tc.global, tc.end, row)
		}
	}
}

func TestPipLimitInFinalKey(t *testing.T) {
	const key = "-m pip config list --log /dev/null"
	const override = ":env:.uploaded-prior-to="
	for n := 1; n <= len(override); n++ {
		s := projectSession(t)
		head := s.tools["python3"][key] + "lock.uploaded-prior-to='P1D'\nglobal.padding='"
		tail := "'\n" + override[:n]
		s.tools["python3"][key] = head + strings.Repeat("x", probe.ToolOutputLimit-len(head)-len(tail)) + tail
		r, _ := d631Run(t, s)
		assertCountInvariant(t, r)
		if row := findRow(t, r, "pip native age gate"); row.Status != StatusWEAK || !strings.Contains(row.Detail, "output limit") {
			t.Errorf("%s: %+v", override[:n], row)
		}
	}
}
