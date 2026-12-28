//go:build linux || darwin

package root

// Decision 33: on macOS the env layer is sch's block in /etc/zshenv. Root
// merges it in (merge_env, on the allowlist there only), first in the file,
// keeping every host byte, the file's group and its mode (never wider), and
// records it; remove takes the block out and gives back the file exactly as
// it was, or deletes the file sch made. What zsh might read instead, a link
// and a block envfile refuses are refused before anything is written. These
// run the macOS plan on both platforms (zshenvLayer). CONTROL: on 0460de3
// there is no zshenv layer at all: these do not build there.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func zshenvHost(t *testing.T) (*testfs.Tree, *Executor) {
	t.Helper()
	zshenvLayer = true
	t.Cleanup(func() { zshenvLayer = false })
	return hostTree(t)
}

// zshenvWant is /etc/zshenv after an apply of o over host.
func zshenvWant(t *testing.T, o Options, f Facts, host string, exists bool) string {
	t.Helper()
	files, err := renderAll(o, f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := envfile.Zshenv.Apply([]byte(host), exists, files[render.ZshenvBlock])
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestZshenvPlanAndAllowlist(t *testing.T) {
	o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}
	for _, zsh := range []bool{false, true} {
		zshenvLayer = zsh
		steps, err := compute(o, Facts{Now: fixedTestNow})
		zshenvLayer = false
		if err != nil {
			t.Fatal(err)
		}
		var dests []string
		for _, s := range steps {
			dests = append(dests, string(s.op)+" "+s.dest)
		}
		all := strings.Join(dests, ", ")
		has := func(d string) bool { return strings.Contains(all, d) }
		if zsh != has("merge_env /etc/zshenv") || zsh == has("/etc/profile.d/") || zsh == has("/etc/environment") {
			t.Fatalf("zshenv layer %v: %s", zsh, all)
		}
		zshenvLayer = zsh
		a := DefaultAllowlist()
		zshenvLayer = false
		if _, ok := a.Match(OpMergeEnv, ZshenvPath); ok != zsh {
			t.Fatalf("zshenv layer %v: merge_env on /etc/zshenv allowed: %v", zsh, ok)
		}
		if _, ok := a.Match(OpWriteFile, ZshenvPath); ok {
			t.Fatal("write_file on /etc/zshenv is allowed: only the block may be merged in")
		}

		// Toggling the shell layer does not change the platform's package paths.
		want := append([]Rule(nil), rootRules...)
		if runtime.GOOS == "linux" {
			want = append(want, Rule{Path: "/root/.composer", Ops: []Op{OpEnsureDir}})
		}
		if runtime.GOOS == "darwin" {
			const pip = "/Library/Application Support/pip"
			want = append(want, Rule{Path: pip, Ops: []Op{OpEnsureDir}},
				Rule{Path: pip + "/pip.conf", Ops: []Op{OpWriteFile}})
		}
		if zsh {
			want = append(want, Rule{Path: ZshenvPath, Ops: []Op{OpMergeEnv}})
		}
		if !reflect.DeepEqual(a.Rules, want) {
			t.Fatalf("%s zshenv layer %v: got allowlist %+v, want %+v", runtime.GOOS, zsh, a.Rules, want)
		}
	}
}

// Stock macOS has no /etc/zshenv: root makes it, 0644 root:wheel, holding the
// block only; a re-run changes nothing; a new window replaces the block;
// remove deletes the file.
func TestZshenvCreatedThenRemoved(t *testing.T) {
	tr, ex := zshenvHost(t)
	before := tr.Snapshot()
	o, f := Options{ReleaseAgeHours: 72, EnvLayer: true}, Facts{Now: fixedTestNow}
	want(t, ex.Apply(context.Background(), o, f), "created", "updated")
	got, _ := tr.Read(ZshenvPath)
	if got != zshenvWant(t, o, f, "", false) || !strings.HasPrefix(got, "# BEGIN SUPPLY CHAIN HARDENING (managed by sch)\n") ||
		!strings.Contains(got, "export NPM_CONFIG_MIN_RELEASE_AGE='3'\n") || !strings.Contains(got, "export NPM_CONFIG_IGNORE_SCRIPTS='true'\n") {
		t.Fatalf("/etc/zshenv:\n%s", got)
	}
	if ow := ownerOf(t, tr, ZshenvPath); ow != (owner{0o644, 0, 0}) {
		t.Fatalf("/etc/zshenv is %+v; want 0644 root:wheel", ow)
	}
	if tr.Exists("/etc/profile.d/supply-chain-hardening.sh") || tr.Exists("/etc/environment") {
		t.Fatal("the Linux env layer was written on macOS")
	}
	rec := readRecord(t, tr)
	if e := rec.Files[ZshenvPath]; e.Prior != PriorAbsent || e.SHA256 != hexsum([]byte(got)) || e.PriorTrimNL {
		t.Fatalf("record %+v", e)
	}
	want(t, ex.Apply(context.Background(), o, f), "unchanged", "unchanged")
	o.ReleaseAgeHours = 96
	want(t, ex.Apply(context.Background(), o, f), "replaced", "updated")
	if got, _ := tr.Read(ZshenvPath); got != zshenvWant(t, o, f, "", false) {
		t.Fatalf("after a new window:\n%s", got)
	}
	if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
		t.Fatalf("remove: %+v", rs)
	}
	assertSameFS(t, tr, before)
}

// A host's /etc/zshenv (Apple ships none; nix and others write one): the
// block goes first, the host's bytes follow unchanged, its mode and group
// are kept, and remove gives back the very bytes and mode.
func TestZshenvHostFileKeptExactly(t *testing.T) {
	for _, tc := range []struct {
		name, host string
		mode       uint32
		gid        int
		note       bool
	}{
		{"0444 like Apple's own", "# host\nexport PATH=/opt/x/bin:$PATH\n", 0o444, 0, false},
		{"0644, no final newline", "[[ -o interactive ]] || return\nexport LATE=1", 0o644, 0, false},
		{"0640, staff", "export TOKEN=hostsecret\n", 0o640, 20, true},
		{"empty", "", 0o644, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, ex := zshenvHost(t)
			tr.File(ZshenvPath, tc.host, 0, tc.gid, tc.mode)
			before := tr.Snapshot()
			o, f := Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{Now: fixedTestNow}
			rs := ex.Apply(context.Background(), o, f)
			want(t, rs, "replaced", "updated")
			if strings.Contains(rs[0].Detail, "other account skips it") != tc.note {
				t.Fatalf("the note on who reads it: %q", rs[0].Detail)
			}
			got, _ := tr.Read(ZshenvPath)
			if got != zshenvWant(t, o, f, tc.host, true) || !strings.HasSuffix(got, "(managed by sch)\n"+tc.host) {
				t.Fatalf("/etc/zshenv:\n%s", got)
			}
			if ow := ownerOf(t, tr, ZshenvPath); ow != (owner{tc.mode, 0, uint32(tc.gid)}) {
				t.Fatalf("/etc/zshenv is %+v; want %04o gid %d", ow, tc.mode, tc.gid)
			}
			if e := readRecord(t, tr).Files[ZshenvPath]; e.Prior != PriorMergedEnv || e.PriorTrimNL || e.PriorMode != tc.mode {
				t.Fatalf("record %+v", e)
			}
			if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
				t.Fatalf("remove: %+v", rs)
			}
			assertSameFS(t, tr, before)
		})
	}
}

// Lines the host adds after sch made the file stay when sch's block goes.
func TestZshenvRemoveKeepsLinesAddedLater(t *testing.T) {
	tr, ex := zshenvHost(t)
	o, f := Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{Now: fixedTestNow}
	want(t, ex.Apply(context.Background(), o, f), "created", "updated")
	made, _ := tr.Read(ZshenvPath)
	tr.File(ZshenvPath, made+"export ADDED=1\n", 0, 0, 0o644)
	want(t, ex.Apply(context.Background(), o, f), "unchanged", "updated")
	if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
		t.Fatalf("remove: %+v", rs)
	}
	if got, ok := tr.Read(ZshenvPath); !ok || got != "export ADDED=1\n" {
		t.Fatalf("after remove: %v %q", ok, got)
	}
}

// What is refused, before anything at all is written.
func TestZshenvRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant func(*testfs.Tree)
		want  string
	}{
		{"a link (nix-darwin makes one)", func(tr *testfs.Tree) {
			tr.File("/etc/static-zshenv", "export A=1\n", 0, 0, 0o644)
			tr.Link(ZshenvPath, "static-zshenv", 0, 0)
		}, "not a regular file"},
		// Decision 36: --env-layer refuses (this run's options), naming the
		// way out; the default leaves it out (zshenv2_test.go).
		{"a compiled zshenv.zwc beside it", func(tr *testfs.Tree) {
			tr.File("/etc/zshenv.zwc", "ZWC", 0, 0, 0o644)
		}, "/etc/zshenv.zwc is there"},
		{"CRLF", func(tr *testfs.Tree) { tr.File(ZshenvPath, "export A=1\r\n", 0, 0, 0o644) }, "control character"},
		{"half a block", func(tr *testfs.Tree) {
			tr.File(ZshenvPath, "# BEGIN SUPPLY CHAIN HARDENING (managed by sch)\nexport A='1'\n", 0, 0, 0o644)
		}, "one marker"},
		{"v2's marker", func(tr *testfs.Tree) {
			tr.File(ZshenvPath, "# BEGIN SUPPLY CHAIN HARDENING (managed by ansible)\n", 0, 0, 0o644)
		}, "looks like a marker"},
		{"its owner may not read it, others may", func(tr *testfs.Tree) { tr.File(ZshenvPath, "export A=1\n", 501, 20, 0o044) }, "its owner (uid 501) may not read it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, ex := zshenvHost(t)
			tc.plant(tr)
			before := tr.Snapshot()
			rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}, Facts{Now: fixedTestNow})
			if !report.AnyRefused(rs) {
				t.Fatalf("not refused: %+v", outcomes(rs))
			}
			found := false
			for _, r := range rs {
				if r.Dest == ZshenvPath && r.Outcome == report.Refused && strings.Contains(r.Detail, tc.want) && strings.Contains(r.Detail, "--env-layer=false") {
					found = true
				}
			}
			if !found {
				t.Fatalf("no refusal of /etc/zshenv with %q: %q", tc.want, outcomes(rs))
			}
			sameButRecordDir(t, tr, before)
		})
	}
}

// The block's text: only comments and fill lines (decision 35; exactly the
// lines envfile.ZshenvVars takes), and the same names and values as the
// profile.d script, for every option the env layer depends on. The review's
// x1 (one variable left) and x4 (another value) fail it.
func TestZshenvBlockMatchesProfile(t *testing.T) {
	tru, fls := true, false
	for _, o := range []Options{
		{ReleaseAgeHours: 1, EnvLayer: true},
		{ReleaseAgeHours: 48, EnvLayer: true, AgentHost: true},
		{ReleaseAgeHours: 8760, EnvLayer: true, AgentHost: true, PythonSafePath: &fls},
		{ReleaseAgeHours: 72, EnvLayer: true, UVExcludeNewerEnv: &tru, NpmVersions: []string{"11.5.0"}},
		{ReleaseAgeHours: 72, EnvLayer: true, NpmVersions: []string{"10.9.0", "-"}, YarnVersion: "4.9.0", ComposerVersion: "2.8.0"},
	} {
		files, err := renderAll(o, Facts{Now: fixedTestNow})
		if err != nil {
			t.Fatal(err)
		}
		zb := files[render.ZshenvBlock]
		for _, l := range strings.Split(strings.TrimSuffix(string(zb), "\n"), "\n") {
			if !envfile.ZshenvLine(l) {
				t.Fatalf("%+v: not a line of the grammar: %q", o, l)
			}
		}
		vars, err := envfile.ZshenvVars(zb)
		if err != nil {
			t.Fatalf("%+v: %v", o, err)
		}
		var prof, zsh []string
		for _, l := range strings.Split(string(files[render.ProfileEnv]), "\n") {
			if rest, ok := strings.CutPrefix(l, "export "); ok {
				k, raw, _ := strings.Cut(rest, "=")
				hours, v, ok := envfile.ParseCutoffWord(raw)
				if !ok {
					v, ok = render.ShellUnquote(raw)
				}
				if !ok {
					t.Fatalf("%+v: the profile.d value of %s: %q", o, k, raw)
				}
				if (k == "PIP_UPLOADED_PRIOR_TO") != (hours == o.ReleaseAgeHours) {
					t.Fatalf("%+v: %s is counted back %d hours at login", o, k, hours)
				}
				prof = append(prof, fmt.Sprintf("%s=%s %d", k, v, hours))
			}
		}
		for _, v := range vars {
			zsh = append(zsh, fmt.Sprintf("%s=%s %d", v.Name, v.Value, v.Hours))
		}
		if strings.Join(prof, "\n") != strings.Join(zsh, "\n") || len(zsh) < 20 {
			t.Fatalf("%+v: the block's variables differ from the profile.d script's:\n%s\n--\n%s", o, strings.Join(prof, "\n"), strings.Join(zsh, "\n"))
		}
	}
}

// Nothing written may break a login (decision 33): zsh parses /etc/zshenv as
// sch leaves it (zsh -n), and sourcing it in an environment with none of them
// exports every variable of the block with exactly the profile.d script's
// value (decision 35: one the environment has is kept, zshenv2_test.go),
// with a host's file below kept working. Root runs no shell (rule 1.3): this is the test of it. zsh is
// required on macOS (/bin/zsh); where it is not installed this is skipped.
func TestZshenvParsesAndExportsInZsh(t *testing.T) {
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		if runtime.GOOS == "darwin" {
			t.Fatalf("no zsh on macOS: %v", err)
		}
		t.Skipf("no zsh here: %v", err)
	}
	tru, fls := true, false
	for i, o := range []Options{
		{ReleaseAgeHours: 1, EnvLayer: true},
		{ReleaseAgeHours: 8760, EnvLayer: true, AgentHost: true, PythonSafePath: &fls},
		{ReleaseAgeHours: 72, EnvLayer: true, UVExcludeNewerEnv: &tru, NpmVersions: []string{"10.9.0", "-"}, YarnVersion: "4.9.0", ComposerVersion: "2.8.0"},
	} {
		files, err := renderAll(o, Facts{Now: fixedTestNow})
		if err != nil {
			t.Fatal(err)
		}
		const host = "# the host's own\nexport ES_HOST_ZSHENV=1\n"
		b, err := envfile.Zshenv.Apply([]byte(host), true, files[render.ZshenvBlock])
		if err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(t.TempDir(), "zshenv")
		if err := os.WriteFile(f, b, 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(zsh, "-n", f).CombinedOutput(); err != nil || len(out) != 0 {
			t.Fatalf("%d: zsh -n: %v %q\n%s", i, err, out, b)
		}
		c := exec.Command(zsh, "-f", "-c", `. "$1" && env`, "zsh", f)
		c.Env = []string{"PATH=/usr/bin:/bin"}
		out, err := c.Output()
		if err != nil {
			t.Fatalf("%d: sourcing it: %v", i, err)
		}
		env := map[string]string{}
		for _, l := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				env[k] = v
			}
		}
		n := 0
		for _, l := range strings.Split(string(files[render.ProfileEnv]), "\n") {
			if rest, ok := strings.CutPrefix(l, "export "); ok {
				k, raw, _ := strings.Cut(rest, "=")
				v, _ := loginValue(raw)
				if got, ok := env[k]; !ok || got != v {
					t.Errorf("%d: zsh exported %s=%q (set: %v); the profile.d script exports %q", i, k, got, ok, v)
				}
				n++
			}
		}
		if n < 20 || env["ES_HOST_ZSHENV"] != "1" {
			t.Fatalf("CONTROL: %d: %d variables; the host's line ran: %v", i, n, env["ES_HOST_ZSHENV"] == "1")
		}
	}
}
