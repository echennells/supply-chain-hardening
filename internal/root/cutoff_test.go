//go:build linux || darwin

package root

// Decision 82: the env layer's cutoff is counted at each login. These run the
// shells of this computer on the word as render writes it, with its date(1).

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/render"
)

func TestCutoffIsCountedAtLogin(t *testing.T) {
	const long = "1999-01-01T00:00:00Z" // the apply was long ago
	// A date(1) that gives the year of the person's calendar, as those of
	// Fedora 44 and Ubuntu 26.04 do.
	thai := filepath.Join(t.TempDir(), "date")
	if err := os.WriteFile(thai, []byte("#!/bin/sh\ncase $*,$LC_ALL in\n*,C) exec /bin/date \"$@\" ;;\n*%Y*) echo 2569-12-26T00:00:00Z ;;\n*) echo 1 ;;\nesac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, hours := range []int{1, 48, 8760} {
		shells := [][]string{{"/bin/sh", "-c"}, {"bash", "-c"}, {"dash", "-c"}, {"busybox", "sh", "-c"}, {"ksh", "-c"}, {"zsh", "-f", "-c"}}
		word, err := envfile.CutoffWord(hours, long)
		script := "set -eu\nexport A=" + word + "\n"
		if runtime.GOOS == "darwin" {
			shells = [][]string{{"/bin/zsh", "-f", "-c"}}
			script, err = envfile.FillCutoff("A", hours, long)
			script = "setopt errexit nounset\n" + script + "\n"
		}
		if err != nil {
			t.Fatal(err)
		}
		for i, sh := range shells {
			if _, err := exec.LookPath(sh[0]); err != nil && i > 0 {
				continue
			}
			run := func(script string) string {
				c := exec.Command(sh[0], append(slices.Clone(sh[1:]), script+`echo "$A"`)...)
				// The person's PATH and time zone change nothing, and a login
				// shows nothing of it.
				c.Env = []string{"PATH=/nonexistent", "TZ=Pacific/Kiritimati"}
				out, err := c.CombinedOutput()
				if err != nil {
					t.Fatalf("%v: %v\n%s\n%s", sh, err, out, script)
				}
				return strings.TrimSpace(string(out))
			}
			for _, date := range []string{"/bin/date", thai} {
				before, _ := policy.RollingCutoff(time.Now(), hours)
				got := run(strings.ReplaceAll(script, "/bin/date", date))
				after, _ := policy.RollingCutoff(time.Now(), hours)
				if got != before && got != after {
					t.Errorf("%v, %d hours, %s: %q, want %q", sh, hours, date, got, after)
				}
			}
			// Nor does it add to what bash says of a language that is not
			// installed.
			warns := func(script string) int {
				c := exec.Command(sh[0], append(slices.Clone(sh[1:]), script)...)
				c.Env = []string{"LC_ALL=xx_YY.UTF-8"}
				out, _ := c.CombinedOutput()
				return strings.Count(string(out), "\n")
			}
			if n, had := warns(script), warns("export A=1\n"); n != had {
				t.Errorf("%v with an unknown language: %d lines, %d without the cutoff", sh, n, had)
			}
			if got := run(strings.ReplaceAll(script, "/usr/bin/env", "/nonexistent")); got != long {
				t.Errorf("%v without env: %q, want %q", sh, got, long)
			}
			// Without date(1), or with one that does not know the options, it
			// is the date of the apply and the shell goes on.
			for _, date := range []string{"/nonexistent", "/bin/cat"} {
				if got := run(strings.ReplaceAll(script, "/bin/date", date)); got != long {
					t.Errorf("%v with %s for date: %q, want %q", sh, date, got, long)
				}
			}
		}
	}
}

// The whole computer's files hold a date: any uv and pip can read them.
func TestTheComputersFilesHoldADate(t *testing.T) {
	files, err := renderAll(Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, AgentHost: true}, Facts{Now: fixedTestNow})
	if err != nil {
		t.Fatal(err)
	}
	date, err := policy.RollingCutoff(fixedTestNow, 48)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		render.EtcPipConf: "\nuploaded-prior-to = " + date + "\n",
		render.EtcUVToml:  "\nexclude-newer = \"" + date + "\"\n",
	} {
		if !strings.Contains(string(files[name]), want) {
			t.Errorf("%s has no %q:\n%s", name, want, files[name])
		}
	}
}
