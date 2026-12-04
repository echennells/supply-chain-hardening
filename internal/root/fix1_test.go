//go:build linux || darwin

package root

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
)

// S3C2-1 (rule 1.9): a merge keeps every foreign line, a token included, so it
// must never let anyone read the file who could not read the old one. Each
// file root merges (/etc/npmrc, npm's global config at /usr/etc/npmrc and
// /usr/local/etc/npmrc, and /etc/environment) starts as a file holding a
// token: it must end with its group kept and its mode no wider than ours
// (0644) and no wider than it was. CONTROLs: 0600 and 0644 end as they were.
// A second run changes nothing.
func TestMergeNeverWidensReaders(t *testing.T) {
	type tc struct {
		mode uint32
		gid  int
	}
	cases := []tc{
		{0o640, 42}, // root:adm-style group read: must not become 0644
		{0o440, 0},
		{0o604, 0},
		{0o400, 7},
		{0o600, 0},  // CONTROL
		{0o644, 0},  // CONTROL
		{0o644, 42}, // CONTROL: already world-readable; the group stays
	}
	const secret = "corp_token_S3C2_1_SECRET"
	for _, path := range []string{"/etc/npmrc", "/usr/etc/npmrc", "/usr/local/etc/npmrc", "/etc/environment"} {
		for _, c := range cases {
			label := fmt.Sprintf("%s %04o gid %d", path, c.mode, c.gid)
			tr, ex := hostTree(t)
			tr.Dirs("/usr", "/usr/etc", "/usr/local", "/usr/local/etc")
			content := "//corp.example/:_authToken=" + secret + "\n"
			o := Options{ReleaseAgeHours: 48, Configs: true}
			switch {
			case path == "/etc/environment":
				content = "CORP_TOKEN=" + secret + "\n"
				o = Options{ReleaseAgeHours: 48, EnvLayer: true}
			case path != "/etc/npmrc":
				o.NpmGlobalPath = path
			}
			tr.File(path, content, 0, c.gid, c.mode)
			for run := 1; run <= 2; run++ {
				rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow})
				for _, r := range rs {
					if r.Outcome == report.Refused {
						t.Fatalf("%s run %d: refused %s: %s", label, run, r.Dest, r.Detail)
					}
					if run == 2 && r.Dest == path && r.Outcome != string(safefs.Unchanged) {
						t.Fatalf("%s: second run %s %q; want unchanged", label, r.Outcome, r.Detail)
					}
					if strings.Contains(r.Detail, secret) {
						t.Fatalf("%s: the secret reached the report: %q", label, r.Detail)
					}
				}
				got := ownerOf(t, tr, path)
				want := owner{c.mode & 0o644, 0, uint32(c.gid)}
				if got != want {
					t.Fatalf("%s run %d: ended %04o uid %d gid %d; want %04o uid 0 gid %d",
						label, run, got.mode, got.uid, got.gid, want.mode, c.gid)
				}
				if b, _ := tr.Read(path); !strings.Contains(b, secret) {
					t.Fatalf("%s: CONTROL: the token was not kept, so the mode rule was not exercised:\n%s", label, b)
				}
			}
		}
	}
}

// A file root merges into that does not exist yet is ours: root:root 0644.
func TestMergeNewFileIsOurs(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dirs("/usr")
	o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, NpmGlobalPath: "/usr/etc/npmrc"}
	for _, r := range ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}) {
		if r.Outcome == report.Refused {
			t.Fatalf("refused %s: %s", r.Dest, r.Detail)
		}
	}
	for _, p := range []string{"/etc/npmrc", "/usr/etc/npmrc", "/etc/environment"} {
		if got := ownerOf(t, tr, p); got != (owner{0o644, 0, 0}) {
			t.Fatalf("%s: %+v; want 0644 0:0", p, got)
		}
	}
}
