//go:build linux || darwin

package root

// Review 2E-zshenv-2, root's half: ZSH2-1 (a preview of a /etc/zshenv the
// person may not read), ZSH2-4 (a re-apply after the host changed a file sch
// wrote), ZSH2-5 (a preview's tense, the one-step way out) and ZSH2-6 (a
// write error under the default apply). These run the macOS plan on both
// platforms (zshenvLayer), as zshenv_test.go does.

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// ZSH2-1: sch preflight as the person previews root's half as the person,
// and a /etc/zshenv only root may read was "refused", rc 1, where the
// default apply writes the block (a root 0600 file) or leaves the file alone
// (the owner may not read it, others may: kept). The preview now says the
// file is unchecked, and what root's apply does in each case; it refuses
// nothing. With --env-layer asked for it says root's apply refuses where it
// does not take the file. (ZFU1-1: what a stat tells, the 0044 file among
// it, is judged, not unchecked.) The apply as root is the measure the preview must agree with.
// CONTROL: on 3807685 the preview's outcome is refused, naming
// "permission denied".
func TestZSH2_1PreviewOfAZshenvOnlyRootMayRead(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct {
		name     string
		uid, gid int
		mode     uint32
		apply    string // the default apply's outcome, as root
	}{
		{"root's 0600 file", 0, 0, 0o600, "replaced"},
		// ZFU1-1: the person's 0044 file, whose mode root does not keep, is
		// judged from a stat now (TestZFU1_1PreviewJudgesWhatAStatTells).
	} {
		for _, flag := range []string{"default", "env-layer"} {
			t.Run(tc.name+" "+flag, func(t *testing.T) {
				tr, ex := zshenvHost(t)
				tr.File(ZshenvPath, "export HOSTVAR=1\n", tc.uid, tc.gid, tc.mode)
				out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperZSH2Preview", tr.Root, flag)
				if err != nil {
					t.Fatalf("child: %v\n%s", err, out)
				}
				var line string
				for _, l := range strings.Split(out, "\n") {
					if strings.HasPrefix(l, "ZSHENV ") {
						line = strings.TrimPrefix(l, "ZSHENV ")
					}
				}
				outcome, detail, _ := strings.Cut(line, " ")
				if outcome != report.Unchecked || !strings.Contains(detail, "permission denied") ||
					!strings.Contains(detail, "only root can check it") || !strings.Contains(detail, "sch apply writes the env layer into it if root takes it as it is") {
					t.Fatalf("the preview: %q\n%s", line, out)
				}
				want := "if it does not, it leaves the file as it is and goes on without the env layer (decision 36)"
				if flag == "env-layer" {
					want = "if it does not, it refuses; " + EnvLayerWayOut
				}
				if !strings.HasSuffix(detail, want) {
					t.Fatalf("the preview for %s: %q", flag, detail)
				}
				if strings.Contains(out, "REFUSED "+ZshenvPath) {
					t.Fatalf("the preview refused /etc/zshenv:\n%s", out)
				}
				if flag == "default" {
					// The measure: root's default apply refuses nothing and
					// writes the block, or keeps the file.
					o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, EnvLayerDefault: true}
					rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow})
					if z := zshenvResult(t, rs); report.AnyRefused(rs) || z.Outcome != tc.apply {
						t.Fatalf("root's default apply: %s %q (all %q)", z.Outcome, z.Detail, outcomes(rs))
					}
				}
			})
		}
	}
	// Not for a file the person may read, nor for root: the preview as root
	// reads the file and says what it does.
	tr, ex := zshenvHost(t)
	tr.File(ZshenvPath, "export HOSTVAR=1\n", 0, 0, 0o600)
	ex.DryRun = true
	o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, EnvLayerDefault: true}
	if z := zshenvResult(t, ex.Apply(context.Background(), o, Facts{Now: fixedTestNow})); z.Outcome != "would replace" {
		t.Fatalf("CONTROL: root's preview of a 0600 file: %s %q", z.Outcome, z.Detail)
	}
}

// TestHelperZSH2Preview runs root's half as a preview, as sch preflight does
// as the person: args are the tree and "default" or "env-layer".
func TestHelperZSH2Preview(t *testing.T) {
	args := testfs.ChildArgs(t)
	zshenvLayer = true
	r, err := trust.Open(args[0])
	if err != nil {
		fmt.Println(err)
		return
	}
	defer r.Close()
	o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, EnvLayerDefault: args[1] == "default"}
	ex := &Executor{Resolver: r, Allow: DefaultAllowlist(), DryRun: true}
	for _, x := range ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}) {
		if x.Dest == ZshenvPath {
			fmt.Printf("ZSHENV %s %s\n", x.Outcome, x.Detail)
		}
		if x.Outcome == report.Refused {
			fmt.Printf("REFUSED %s %s\n", x.Dest, x.Detail)
		}
	}
}

// ZSH2-4: after an apply wrote the block, the host changes /etc/zshenv in a
// way root does not take. The block an earlier apply wrote is still in force
// (MEASURED by review 2E-zshenv-2: a new zsh still gets its values), and the
// re-apply's line now says so, and that --env-layer=false does not take it
// out, where it said only that the env layer was not written. A block still
// intact in a file root reads is named as such; through a link root reads no
// further, so the line says what of it the change kept. CONTROL: on 3807685
// the line said "the env layer was not written and the rest was applied" and
// nothing of the block in force.
func TestZSH2_4ReapplyAfterAHostEditSaysTheOldBlockStays(t *testing.T) {
	testfs.RequireRoot(t)
	o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, EnvLayerDefault: true}
	intact := "sch's block from an earlier apply is still in it, with that apply's values, and in force for every zsh that reads the file"
	kept := "an earlier apply wrote sch's block in it (root's record names the file): what of that block the change kept is still in force"
	for _, tc := range []struct {
		name   string
		change func(*testfs.Tree, string)
		want   string
	}{
		{"a line with a CR", func(tr *testfs.Tree, b string) { tr.File(ZshenvPath, b+"# a\r\n", 0, 0, 0o644) }, intact},
		{"a comment with the marker's words", func(tr *testfs.Tree, b string) {
			tr.File(ZshenvPath, b+"# see SUPPLY CHAIN HARDENING docs\n", 0, 0, 0o644)
		}, intact},
		{"a link to a copy", func(tr *testfs.Tree, b string) {
			tr.File("/etc/zz-static-zshenv", b, 0, 0, 0o644)
			if err := os.Remove(tr.Path(ZshenvPath)); err != nil {
				panic(err)
			}
			tr.Link(ZshenvPath, "zz-static-zshenv", 0, 0)
		}, kept},
		{"a .zwc beside it", func(tr *testfs.Tree, _ string) { tr.File("/etc/zshenv.zwc", "ZWC", 0, 0, 0o644) },
			"sch's block from an earlier apply is still in it, with that apply's values, and in force for every zsh that reads the file and not /etc/zshenv.zwc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, ex := zshenvHost(t)
			if rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}); report.AnyRefused(rs) {
				t.Fatalf("the first apply: %q", outcomes(rs))
			}
			b, _ := tr.Read(ZshenvPath)
			tc.change(tr, b)
			for _, dry := range []bool{false, true} {
				ex.DryRun = dry
				z := zshenvResult(t, ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}))
				if z.Outcome != report.Kept || !strings.Contains(z.Detail, tc.want) ||
					!strings.Contains(z.Detail, "nor take it out with --env-layer=false") || strings.Contains(z.Detail, "to go without it, apply with --env-layer=false") {
					t.Fatalf("dry %v: %s %q", dry, z.Outcome, z.Detail)
				}
			}
			ex.DryRun = false
			// --env-layer asked for: refused, saying the same.
			oe := o
			oe.EnvLayerDefault = false
			z := zshenvResult(t, ex.Apply(context.Background(), oe, Facts{Now: fixedTestNow}))
			if z.Outcome != report.Refused || !strings.Contains(z.Detail, tc.want) || !strings.HasSuffix(z.Detail, "; "+EnvLayerWayOut) {
				t.Fatalf("--env-layer: %s %q", z.Outcome, z.Detail)
			}
		})
	}
	// CONTROL: a host file sch never wrote says nothing of an earlier block.
	tr, ex := zshenvHost(t)
	tr.File(ZshenvPath, "export A=1\r\n", 0, 0, 0o644)
	z := zshenvResult(t, ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}))
	if z.Outcome != report.Kept || strings.Contains(z.Detail, "earlier apply") || !strings.Contains(z.Detail, "to go without it, apply with --env-layer=false") {
		t.Fatalf("CONTROL: a host file sch never wrote: %s %q", z.Outcome, z.Detail)
	}
}

// ZSH2-5: a preview (sch preflight, apply --dry-run) of a default apply that
// leaves the env layer out says the layer would not be written; the apply
// says it was not. Neither says the rest was applied: another step may still
// refuse the run. CONTROL: on 3807685 both said "the env layer was not
// written and the rest was applied".
func TestZSH2_5PreviewSaysWhatAnApplyWouldDo(t *testing.T) {
	testfs.RequireRoot(t)
	o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, EnvLayerDefault: true}
	for _, dry := range []bool{true, false} {
		tr, ex := zshenvHost(t)
		tr.File("/etc/static-zshenv", "export A=1\n", 0, 0, 0o644)
		tr.Link(ZshenvPath, "static-zshenv", 0, 0)
		ex.DryRun = dry
		z := zshenvResult(t, ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}))
		want, not := "so the env layer was not written (decision 36)", "would not be written"
		if dry {
			want, not = "so the env layer would not be written (decision 36)", "was not written"
		}
		if z.Outcome != report.Kept || !strings.Contains(z.Detail, want) || strings.Contains(z.Detail, not) ||
			strings.Contains(z.Detail, "was applied") || !strings.Contains(z.Detail, "to go without it, apply with --env-layer=false") {
			t.Fatalf("dry %v: %s %q", dry, z.Outcome, z.Detail)
		}
	}
}

// ZSH2-5: the refusal's way out is one step. With --agent-host (or
// --python-safe-path, --uv-exclude-newer-env) the env layer is needed, and
// --env-layer=false alone is refused in turn (POL1-7): the way out names the
// flags that turn those variables off too, which cmd/sch takes in one run
// (TestZSH2_5WayOutIsOneStep). CONTROL: on 3807685 it named
// --env-layer=false only.
func TestZSH2_5RefusalNamesTheWholeWayOut(t *testing.T) {
	testfs.RequireRoot(t)
	tru := true
	for _, tc := range []struct {
		name string
		o    Options
		want string
	}{
		{"--agent-host", Options{AgentHost: true}, "pass --env-layer=false --uv-exclude-newer-env=false to apply without the env layer (UV_EXCLUDE_NEWER would be exported only by it)"},
		{"both", Options{AgentHost: true, PythonSafePath: &tru}, "pass --env-layer=false --python-safe-path=false --uv-exclude-newer-env=false to apply without the env layer (PYTHONSAFEPATH and UV_EXCLUDE_NEWER would be exported only by it)"},
		{"--python-safe-path", Options{PythonSafePath: &tru}, "pass --env-layer=false --python-safe-path=false to apply without the env layer (PYTHONSAFEPATH would be exported only by it)"},
		{"--uv-exclude-newer-env", Options{UVExcludeNewerEnv: &tru}, "pass --env-layer=false --uv-exclude-newer-env=false to apply without the env layer (UV_EXCLUDE_NEWER would be exported only by it)"},
		{"--env-layer", Options{}, EnvLayerWayOut},
	} {
		tr, ex := zshenvHost(t)
		tr.File("/etc/static-zshenv", "export A=1\n", 0, 0, 0o644)
		tr.Link(ZshenvPath, "static-zshenv", 0, 0)
		o := tc.o
		o.ReleaseAgeHours, o.Configs, o.EnvLayer = 48, true, true
		z := zshenvResult(t, ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}))
		if z.Outcome != report.Refused || !strings.HasSuffix(z.Detail, "; "+tc.want) {
			t.Fatalf("%s: %s %q", tc.name, z.Outcome, z.Detail)
		}
	}
}

// ZSH2-6: a default apply keeps (decision 36) only a host file root does not
// take; an error of reading or writing /etc/zshenv refuses the run, naming the
// way out, as with --env-layer. No test held this: making zshenvRefusal keep
// on every error passed every test (the review's surviving mutant). This one
// fails on that mutant; zsh2_linux_test.go adds a real write error.
func TestZSH2_6DefaultKeepsOnlyAHostFile(t *testing.T) {
	s := step{op: OpMergeEnv, dest: ZshenvPath, reason: "the env layer"}
	def := Options{ReleaseAgeHours: 48, EnvLayer: true, EnvLayerDefault: true}
	for _, dry := range []bool{false, true} {
		r := zshenvRefusal(s, def, dry, "", "/etc/zshenv cannot be replaced: input/output error", false)
		if r.Outcome != report.Refused || !strings.HasSuffix(r.Detail, "; "+EnvLayerWayOut) || strings.Contains(r.Detail, ZshenvNotTaken) {
			t.Fatalf("dry %v: a write error under the default: %s %q", dry, r.Outcome, r.Detail)
		}
		if r := zshenvRefusal(s, def, dry, "", "exists and is a symbolic link", true); r.Outcome != report.Kept {
			t.Fatalf("CONTROL: dry %v: a host file under the default: %s %q", dry, r.Outcome, r.Detail)
		}
	}
	// /etc/environment (Linux) is refused whatever it is.
	if r := zshenvRefusal(step{op: OpMergeEnv, dest: "/etc/environment"}, def, false, "", "x", true); r.Outcome != report.Refused || r.Detail != "x" {
		t.Fatalf("/etc/environment: %s %q", r.Outcome, r.Detail)
	}
}
