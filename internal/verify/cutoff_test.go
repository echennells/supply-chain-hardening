//go:build linux || darwin || windows

package verify

import (
	"cmp"
	"maps"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// Decision 82: the env layer counts pip's date at each login. A session that
// has such a date meets the policy, for the next login has a new one, and it
// is not a value of the session's own. A date from a plain export, one that
// is too young, and one that nobody can have got at a login are graded as
// before. The clock is 2026-12-08 12:00 UTC and the wait 48 hours.
func TestCutoffCountedAtLogin(t *testing.T) {
	testfs.NotOnWindows(t, "sch writes no settings for all accounts there yet")
	testfs.RequireRoot(t)
	const gate, layer = "pip native age gate", "env layer propagation"
	const today, lastWeek = "2026-12-06T00:00:00Z", "2026-11-29T00:00:00Z"
	const counted = "sets a new one at each login"
	for _, zsh := range []bool{false, true} {
		withZshenvLayer(t, zsh)
		for _, tc := range []struct {
			name, date  string
			plain       bool // the env layer has the date of the apply
			pip         string
			file        string // the cutoff of pip.conf, P2D if empty
			hours       int
			failed      bool // pip config list fails
			want, says  string
			differs     bool // the propagation row names it
			anotherName bool
		}{
			{name: "a login of today", date: today, want: StatusOK, says: counted},
			{name: "pip 26.0 takes a date too", date: today, pip: "26.0.1", file: today, want: StatusOK, says: counted},
			{name: "pip 26.0 stops at a wait in days, whatever the session has", date: today, pip: "26.0.1", want: StatusGAP, says: "sch apply --fixed-cutoff"},
			{name: "a login a week ago", date: lastWeek, want: StatusOK, says: counted},
			{name: "an older one", date: "2026-11-28T00:00:00Z", want: StatusWEAK, says: "is more than a week older than the date that"},
			{name: "too young", date: "2026-12-07T00:00:00Z", want: StatusGAP, says: "newer than the 48h age window", differs: true},
			{name: "no wait at all", date: "2099-01-01T00:00:00Z", want: StatusGAP, says: "newer than", differs: true},
			{name: "later than a login gives, and long enough", date: "2026-12-06T08:00:00Z", want: StatusWEAK, says: "session setting", differs: true},
			{name: "another form", date: "2026-12-05T00:00:00+00:00", want: StatusWEAK, differs: true},
			{name: "the listing fails", date: today, failed: true, want: StatusWEAK},
			{name: "a longer wait is wanted", date: today, hours: 72, want: StatusGAP, says: "newer than the 72h age window"},
			{name: "an old pip", date: today, pip: "25.3", want: StatusGAP, says: "does NOT implement"},
			{name: "another spelling beside it", date: today, anotherName: true, want: StatusGAP, says: "newer than", differs: true},
			{name: "CONTROL: a plain export", date: "2026-12-06T00:00:00Z", plain: true, want: StatusWEAK, says: "session setting"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				profile, zshenv, vars := layerWith(t, func(s *render.Settings) { s.AgentHost, s.Decisions.CutoffAtLogin = false, !tc.plain })
				if !tc.plain { // the apply was weeks ago, and that changes nothing
					old := strings.NewReplacer("echo "+today, "echo 2026-10-01T00:00:00Z")
					if old.Replace(profile) == profile || old.Replace(zshenv) == zshenv {
						t.Fatal("no date of the apply")
					}
					profile, zshenv = old.Replace(profile), old.Replace(zshenv)
				}
				s := projectSession(t)
				s.hours, s.files = tc.hours, maps.Clone(s.files)
				if s.files == nil {
					s.files = map[string]string{}
				}
				s.files["/etc/profile.d/supply-chain-hardening.sh"] = profile
				if zsh {
					delete(s.files, "/etc/profile.d/supply-chain-hardening.sh")
					s.files["/etc/zshenv"] = zshenv
				}
				env := map[string]string{"SHELL": "/bin/zsh"}
				for _, v := range vars {
					env[v.Name] = v.Value
				}
				env["PIP_UPLOADED_PRIOR_TO"] = tc.date
				if tc.anotherName {
					env["PIP_uploaded_prior_to"] = "2099-01-01T00:00:00Z"
				}
				s.tools["python3"]["-m pip config list --log /dev/null"] = "global.only-binary=':all:'\nglobal.uploaded-prior-to='" + cmp.Or(tc.file, "P2D") + "'\n"
				if tc.pip != "" {
					s.tools["python3"]["-m pip --version"] = "pip " + tc.pip + " from /usr/lib/python3/dist-packages/pip (python 3.12)\n"
				}
				if tc.failed {
					delete(s.tools["python3"], "-m pip config list --log /dev/null")
				}
				rep, _ := d631Run(t, d631With(s, env))
				assertCountInvariant(t, rep)
				row := findRow(t, rep, gate)
				if row.Status != tc.want || !strings.Contains(row.Detail, tc.says) || strings.Contains(row.Detail, "UPLOADED_PRIOR_TO="+tc.date) || tc.file == "" && strings.Contains(row.Detail, tc.date) {
					t.Errorf("zsh %v: %+v, want %s %q", zsh, row, tc.want, tc.says)
				}
				if tc.want == StatusOK && row.Evidence != EvidenceStatic {
					t.Errorf("zsh %v: evidence %s", zsh, row.Evidence)
				}
				if row := findRow(t, rep, layer); strings.Contains(row.Detail, "value other than") != tc.differs || (row.Status == StatusOK) == tc.differs {
					t.Errorf("zsh %v: %+v, differs %v", zsh, row, tc.differs)
				}
			})
		}
	}
}

// A tool that refuses the relative form is named with the way to a date.
func TestRelativeCutoffRefused(t *testing.T) {
	s := projectSession(t)
	s.tools["python3"]["-m pip --version"] = "pip 26.0.1 from /usr/lib/python3/dist-packages/pip (python 3.12)\n"
	s.tools["python3"]["-m pip config list --log /dev/null"] = "global.only-binary=':all:'\nglobal.uploaded-prior-to='P2D'\n"
	rep, _ := d631Run(t, s)
	if row := findRow(t, rep, "pip native age gate"); row.Status != StatusGAP || !strings.Contains(row.Detail, "sch apply --fixed-cutoff") {
		t.Errorf("%+v", row)
	}
}

// A full apply leaves a date in /etc/pip.conf and the wait in the person's own
// file. pip lists both without a word on which file each is from. The own file
// counts, so that is no conflict, and a pip that stops at it is named.
func TestOwnPipFileOutranksEtc(t *testing.T) {
	testfs.NotOnWindows(t, "sch writes no settings for all accounts there yet")
	testfs.RequireRoot(t)
	const date, fix = "2026-12-06T00:00:00Z", "sch apply --fixed-cutoff"
	etcFile, ownFile := root.PipConfigDir+"/pip.conf", "/home/u/.config/pip/pip.conf"
	for _, tc := range []struct {
		name, pip, etc, own string
		listed              []string
		login               bool
		want, says          string
	}{
		{"after a full apply", "26.1.2", date, "P2D", []string{date, "P2D"}, false, StatusOK, "2 days"},
		{"listed the other way round", "26.1.2", date, "P2D", []string{"P2D", date}, false, StatusOK, "2 days"},
		{"with the login's date", "26.1.2", date, "P2D", []string{date, "P2D"}, true, StatusOK, "sets a new one at each login"},
		{"pip 26.0 stops", "26.0.1", date, "P2D", []string{date, "P2D"}, false, StatusGAP, fix},
		{"pip 26.0 stops, whatever the login gives", "26.0.1", date, "P2D", []string{date, "P2D"}, true, StatusGAP, fix},
		{"only the outranked file has what pip 26.0 refuses", "26.0.1", "P2D", date, []string{"P2D", date}, false, StatusWEAK, "fresh cutoff"},
		{"the own wait is too short", "26.1.2", date, "P1D", []string{date, "P1D"}, false, StatusWEAK, "1 day is shorter"},
		{"one more file", "26.1.2", date, "P2D", []string{date, "P2D", "P0D"}, false, StatusWEAK, "conflicting"},
		{"one more file, with the date of /etc", "26.1.2", date, "P2D", []string{date, "P2D", date}, false, StatusWEAK, "conflicting"},
		{"pip reads another file", "26.1.2", date, "P2D", []string{"P0D", "P2D"}, false, StatusWEAK, "conflicting"},
		{"the own file has none", "26.1.2", date, "", []string{date, "P0D"}, false, StatusWEAK, "conflicting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			s.files = maps.Clone(s.files)
			if s.files == nil {
				s.files = map[string]string{}
			}
			s.files[etcFile] = "[global]\nuploaded-prior-to = " + tc.etc + "\n"
			s.files[ownFile] = "[global]\nuploaded-prior-to = " + tc.own + "\n"
			env := map[string]string{}
			if tc.login {
				profile, _, vars := layerWith(t, func(s *render.Settings) { s.AgentHost, s.Decisions.CutoffAtLogin = false, true })
				s.files["/etc/profile.d/supply-chain-hardening.sh"] = profile
				for _, v := range vars {
					env[v.Name] = v.Value
				}
				withZshenvLayer(t, false)
			}
			list := "global.only-binary=':all:'\n"
			for _, v := range tc.listed {
				list += "global.uploaded-prior-to='" + v + "'\n"
			}
			s.tools["python3"]["-m pip config list --log /dev/null"] = list
			s.tools["python3"]["-m pip --version"] = "pip " + tc.pip + " from /usr/lib/python3/dist-packages/pip (python 3.12)\n"
			rep, _ := d631Run(t, d631With(s, env))
			if row := findRow(t, rep, "pip native age gate"); row.Status != tc.want || !strings.Contains(row.Detail, tc.says) {
				t.Errorf("%+v, want %s %q", row, tc.want, tc.says)
			}
		})
	}
}
