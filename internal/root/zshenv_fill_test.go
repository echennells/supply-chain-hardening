//go:build linux || darwin

package root

// ZSH1-1 (decision 35): sch's block in /etc/zshenv fills in only what the
// environment lacks. These run zsh on the block as render writes it, on both
// platforms.

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/render"
)

// lookZsh is zsh, required on macOS (/bin/zsh) and skipped where there is
// none.
func lookZsh(t *testing.T) string {
	t.Helper()
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		if runtime.GOOS == "darwin" {
			t.Fatalf("no zsh on macOS: %v", err)
		}
		t.Skipf("no zsh here: %v", err)
	}
	return zsh
}

// loginValue is the value that a login gets now from a word of the profile.d
// script, or from its line in /etc/zshenv. That line counts a cutoff with
// macOS's date, so elsewhere it gives the date of the apply.
func loginValue(word string) (string, bool) {
	hours, fixed, ok := envfile.ParseCutoffWord(word)
	if !ok {
		return render.ShellUnquote(word)
	}
	if runtime.GOOS != "darwin" {
		return fixed, true
	}
	now, err := policy.RollingCutoff(time.Now(), hours)
	return now, err == nil
}

// profileValues is the profile.d script's variables and values: what the
// block fills in.
func profileValues(t *testing.T, files map[string][]byte) map[string]string {
	t.Helper()
	want := map[string]string{}
	for _, l := range strings.Split(string(files[render.ProfileEnv]), "\n") {
		if rest, ok := strings.CutPrefix(l, "export "); ok {
			k, raw, _ := strings.Cut(rest, "=")
			v, ok := loginValue(raw)
			if !ok {
				t.Fatalf("the profile.d script's value of %s is not one sh reads plainly: %q", k, raw)
			}
			want[k] = v
		}
	}
	if len(want) < 20 {
		t.Fatalf("CONTROL: the profile.d script has %d variables", len(want))
	}
	return want
}

// zshEnv runs zsh -f with exactly env, the script, and file as $1, and
// returns the environment it printed last (env), its stderr and its status.
func zshEnv(t *testing.T, zsh string, flags []string, env []string, script, file string) (map[string]string, string, error) {
	t.Helper()
	args := append(append([]string{"-f"}, flags...), "-c", script, "zsh", file)
	c := exec.Command(zsh, args...)
	c.Env = env
	c.Dir = "/"
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	got := map[string]string{}
	for _, l := range strings.Split(out.String(), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			got[k] = v
		}
	}
	return got, errb.String(), err
}

// ZSH1-1 (decision 35): sourced as zsh reads /etc/zshenv, the block keeps
// what the environment has (a value the session set, an empty one too) and
// fills in only what it lacks. A zsh started with no environment (env -i, a
// launchd job running zsh) gets every value; a variable the session unset is
// filled in again; a child zsh keeps its parent's own value. CONTROL: on
// d3dd6ec the block set every variable in every zsh, so the session's
// GOPRIVATE and GOPROXY were replaced (the review's go list probe then asked
// proxy.golang.org for the private module path).
func TestZSH1_1BlockFillsOnlyWhatIsMissing(t *testing.T) {
	zsh := lookZsh(t)
	files, err := renderAll(Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{Now: fixedTestNow})
	if err != nil {
		t.Fatal(err)
	}
	want := profileValues(t, files)
	b, err := envfile.Zshenv.Apply([]byte("export ES_HOST_ZSHENV=1\n"), true, files[render.ZshenvBlock])
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "zshenv")
	if err := os.WriteFile(f, b, 0o644); err != nil {
		t.Fatal(err)
	}
	const path = "PATH=/usr/bin:/bin"
	session := map[string]string{"GOPRIVATE": "git.example.invalid", "GOPROXY": "https://goproxy.example.invalid", "NPM_CONFIG_IGNORE_SCRIPTS": ""}
	check := func(label string, got map[string]string, kept map[string]string) {
		t.Helper()
		for k, v := range want {
			w := v
			if s, ok := kept[k]; ok {
				w = s
			}
			if g, ok := got[k]; !ok || g != w {
				t.Errorf("%s: %s=%q (set: %v), want %q", label, k, g, ok, w)
			}
		}
		if got["ES_HOST_ZSHENV"] != "1" {
			t.Errorf("%s: the host's line below the block did not run", label)
		}
	}
	env := []string{path}
	for k, v := range session {
		env = append(env, k+"="+v)
	}
	got, _, err := zshEnv(t, zsh, nil, env, `. "$1" && env`, f)
	if err != nil {
		t.Fatal(err)
	}
	check("a session's own values (GOPRIVATE, GOPROXY, an empty NPM_CONFIG_IGNORE_SCRIPTS)", got, session)

	got, _, err = zshEnv(t, zsh, nil, []string{path}, `. "$1" && env`, f)
	if err != nil {
		t.Fatal(err)
	}
	check("an environment with none of them", got, nil)

	got, _, err = zshEnv(t, zsh, nil, append(env, "UV_LINK_MODE=symlink"), `unset GOPROXY UV_LINK_MODE; . "$1" && env`, f)
	if err != nil {
		t.Fatal(err)
	}
	check("unset in the session, then a zsh", got, map[string]string{"GOPRIVATE": session["GOPRIVATE"], "NPM_CONFIG_IGNORE_SCRIPTS": ""})

	// A child zsh of a session that set its own: the parent read the block
	// before its .zshrc set GOPRIVATE, the child reads it again.
	got, _, err = zshEnv(t, zsh, nil, []string{path},
		`. "$1" && export GOPRIVATE=corp.example.invalid && "$0" -f -c '. "$1" && env' "$0" "$1"`, f)
	if err != nil {
		t.Fatal(err)
	}
	check("a child zsh of a session that set GOPRIVATE after the block", got, map[string]string{"GOPRIVATE": "corp.example.invalid"})
}

// ZSH1-1: the fill lines run under the options a zsh can be started with,
// and under sh and ksh emulation, and print nothing (the review's matrix of
// every option, on macos-15, runs in go.yml's stock-Mac job).
func TestZSH1_1BlockUnderZshOptions(t *testing.T) {
	zsh := lookZsh(t)
	files, err := renderAll(Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{Now: fixedTestNow})
	if err != nil {
		t.Fatal(err)
	}
	want := profileValues(t, files)
	f := filepath.Join(t.TempDir(), "zshenv")
	if err := os.WriteFile(f, files[render.ZshenvBlock], 0o644); err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{
		nil, {"-u"}, {"-e"}, {"-u", "-e"}, {"-o", "errreturn"}, {"-o", "printexitvalue"}, {"-o", "shwordsplit"},
		{"-o", "globsubst"}, {"-o", "ksharrays"}, {"-o", "kshglob"}, {"-o", "extendedglob"}, {"-o", "noglob"},
		{"-o", "cshnullglob"}, {"-o", "nullglob"}, {"-o", "posixbuiltins"}, {"-o", "posixidentifiers"},
		{"-o", "rcquotes"}, {"-o", "magicequalsubst"}, {"-o", "globassign"}, {"-o", "noexec"},
		{"-o", "warncreateglobal"}, {"-o", "allexport"}, {"-o", "cshjunkiequotes"}, {"-o", "ignorebraces"},
	} {
		for _, emu := range []string{"", "emulate sh; ", "emulate ksh; ", "emulate -R zsh; "} {
			got, stderr, err := zshEnv(t, zsh, flags, []string{"PATH=/usr/bin:/bin"}, emu+`. "$1"; env`, f)
			label := strings.Join(flags, " ") + " " + emu
			if len(flags) == 2 && flags[1] == "noexec" {
				if err != nil || stderr != "" || len(got) != 0 {
					t.Errorf("%s: %v %q %d", label, err, stderr, len(got))
				}
				continue
			}
			if err != nil || stderr != "" {
				t.Errorf("%s: %v, stderr %q", label, err, stderr)
				continue
			}
			for k, v := range want {
				if got[k] != v {
					t.Errorf("%s: %s=%q, want %q", label, k, got[k], v)
				}
			}
		}
	}
}
