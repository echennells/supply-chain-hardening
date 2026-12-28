//go:build linux || darwin

package root

// Review 2E-zshenv-followup-1, root's half: ZFU1-1 (a preview as the person
// of a /etc/zshenv it may not read judges what a stat tells, as root's apply
// does), ZFU1-2 (a host line above the block an earlier apply wrote), ZFU1-3
// (an error of writing the file says that block stays; the real write error
// is in zfu2_linux_test.go), ZFU1-4 (root writes no file larger than it reads
// again) and ZFU1-8 (a preview as the person of a too-large file it may
// read). These run the macOS plan on both platforms (zshenvLayer).

import (
	"context"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// zfu2Preview runs root's half as the person (TestHelperZSH2Preview) and
// returns its /etc/zshenv line: outcome, detail.
func zfu2Preview(t *testing.T, tr *testfs.Tree, flag string) (string, string) {
	t.Helper()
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
	return outcome, detail
}

// zfu2Big is a host /etc/zshenv of n bytes: comment lines.
func zfu2Big(n int) string {
	line := "# a host comment that makes the file large\n"
	b := strings.Repeat(line, n/len(line)-1)
	return b + "#" + strings.Repeat("x", n-len(b)-2) + "\n"
}

// ZFU1-1: under --env-layer the preview of a file the person may not read
// was unchecked (rc 0, nothing counted) where root's apply refuses the run.
// What root's apply judges without reading the file (its size, a .zwc
// beside it, a mode it does not keep) the preview now judges from a stat, in
// the same order, and agrees with the apply: kept under the default env
// layer, refused under --env-layer. Only a file whose bytes decide is still
// unchecked (TestZSH2_1PreviewOfAZshenvOnlyRootMayRead). CONTROL: on
// 92a98a7 each preview here is unchecked.
func TestZFU1_1PreviewJudgesWhatAStatTells(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct {
		name  string
		plant func(*testfs.Tree)
		why   string
	}{
		{"the person's 0044 file", func(tr *testfs.Tree) {
			tr.File(ZshenvPath, "export HOSTVAR=1\n", testfs.UID, testfs.UserGID, 0o044)
		}, "its owner (uid 1000) may not read it but others may"},
		{"root's 0600 file larger than root reads", func(tr *testfs.Tree) {
			tr.File(ZshenvPath, zfu2Big(maxConfigFile+1), 0, 0, 0o600)
		}, "too large to be read"},
		{"root's 0600 file with a .zwc beside it", func(tr *testfs.Tree) {
			tr.File(ZshenvPath, "export HOSTVAR=1\n", 0, 0, 0o600)
			tr.File("/etc/zshenv.zwc", "ZWC", 0, 0, 0o644)
		}, "/etc/zshenv.zwc is there"},
	} {
		for _, flag := range []string{"default", "env-layer"} {
			t.Run(tc.name+" "+flag, func(t *testing.T) {
				tr, ex := zshenvHost(t)
				tc.plant(tr)
				want := report.Kept
				if flag == "env-layer" {
					want = report.Refused
				}
				outcome, detail := zfu2Preview(t, tr, flag)
				if outcome != want || !strings.Contains(detail, tc.why) {
					t.Fatalf("the preview as the person: %s %q; want %s", outcome, detail, want)
				}
				// The measure: root's apply, as root.
				o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, EnvLayerDefault: flag == "default"}
				if z := zshenvResult(t, ex.Apply(context.Background(), o, Facts{Now: fixedTestNow})); z.Outcome != want {
					t.Fatalf("root's apply: %s %q; the preview said %s", z.Outcome, z.Detail, want)
				}
			})
		}
	}
}

// ZFU1-8: a preview as the person of a file it may read that is larger than
// root reads is what root's apply does, kept or refused, not unchecked: only
// a file the person may not read is unchecked. CONTROL: the review's
// surviving mutant z1b (any read error of the preview unchecked) fails here.
func TestZFU1_8PreviewOfATooLargeFileThePersonMayRead(t *testing.T) {
	testfs.RequireRoot(t)
	for _, flag := range []string{"default", "env-layer"} {
		tr, _ := zshenvHost(t)
		tr.File(ZshenvPath, zfu2Big(maxConfigFile+1), 0, 0, 0o644)
		want := report.Kept
		if flag == "env-layer" {
			want = report.Refused
		}
		if outcome, detail := zfu2Preview(t, tr, flag); outcome != want || !strings.Contains(detail, "too large to be read") {
			t.Fatalf("%s: %s %q; want %s", flag, outcome, detail, want)
		}
	}
}

// ZFU1-2: after an apply, the host puts a line zsh stops at above the block
// (return 0, with a CR root does not take). zsh then never reads the block,
// and the re-apply said the block was "in force for every zsh that reads the
// file". It now says how many lines of the host's zsh runs first, and that
// the block is in force only where they let zsh through. A comment above it
// is not such a line. CONTROL: on 92a98a7 the line says "in force for every
// zsh that reads the file" with the return above.
func TestZFU1_2AHostLineAboveTheEarlierBlock(t *testing.T) {
	testfs.RequireRoot(t)
	o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, EnvLayerDefault: true}
	every := "and in force for every zsh that reads the file"
	for _, tc := range []struct {
		name, above string
		hedged      bool
	}{
		{"a return", "return 0 # host\r\n", true},
		{"a comment", "# host\r\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, ex := zshenvHost(t)
			if rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}); report.AnyRefused(rs) {
				t.Fatalf("the first apply: %q", outcomes(rs))
			}
			b, _ := tr.Read(ZshenvPath)
			tr.File(ZshenvPath, tc.above+b, 0, 0, 0o644)
			for _, oo := range []Options{o, func() Options { x := o; x.EnvLayerDefault = false; return x }()} {
				z := zshenvResult(t, ex.Apply(context.Background(), oo, Facts{Now: fixedTestNow}))
				if z.Outcome != report.Kept && z.Outcome != report.Refused {
					t.Fatalf("default %v: %s %q", oo.EnvLayerDefault, z.Outcome, z.Detail)
				}
				hedge := "below 1 line(s) of the host's that zsh runs first: it is in force only for a zsh that reads the file and that those lines let through to it"
				if tc.hedged && (strings.Contains(z.Detail, every) || !strings.Contains(z.Detail, hedge)) {
					t.Fatalf("default %v: %q", oo.EnvLayerDefault, z.Detail)
				}
				if !tc.hedged && (!strings.Contains(z.Detail, every) || strings.Contains(z.Detail, "below")) {
					t.Fatalf("CONTROL: default %v: %q", oo.EnvLayerDefault, z.Detail)
				}
			}
		})
	}
}

// ZFU1-2, the words: a .zwc and lines above together.
func TestZFU1_2BlockInForceWords(t *testing.T) {
	for _, tc := range []struct {
		above int
		zwc   bool
		want  string
	}{
		{0, false, "and in force for every zsh that reads the file"},
		{0, true, "and in force for every zsh that reads the file and not /etc/zshenv.zwc"},
		{2, false, "below 2 line(s) of the host's that zsh runs first: it is in force only for a zsh that reads the file and that those lines let through to it"},
		{2, true, "below 2 line(s) of the host's that zsh runs first: it is in force only for a zsh that reads the file and not /etc/zshenv.zwc and that those lines let through to it"},
	} {
		if got := ZshenvBlockInForce(tc.above, tc.zwc); !strings.HasSuffix(got, tc.want) && !strings.Contains(got, tc.want) {
			t.Errorf("%d %v: %q", tc.above, tc.zwc, got)
		}
	}
	// AboveIntact counts the lines that are not blank or a comment above
	// the one begin marker, a CR taken as blank; 0 where Intact is not.
	blk := "# BEGIN SUPPLY CHAIN HARDENING (managed by sch)\n[ -n \"${A+x}\" ] || export A='1'\n# END SUPPLY CHAIN HARDENING (managed by sch)\n"
	for _, tc := range []struct {
		file string
		want int
	}{
		{blk, 0},
		{"return 0 # host\r\n\r\n# c\r\n  \n" + blk, 1},
		{"a\nb\n" + blk + "c\n", 2},
		{"a\n", 0},
		{"a\n" + blk + blk, 0},
	} {
		if got := envfile.Zshenv.AboveIntact([]byte(tc.file)); got != tc.want {
			t.Errorf("AboveIntact(%q) = %d, want %d", tc.file, got, tc.want)
		}
	}
}

// ZFU1-3: an error of reading, copying or writing /etc/zshenv after an
// earlier apply wrote its block refused the run naming --env-layer=false and
// nothing of that block; following that way out left the block in force,
// unseen. The refusal now says the block stays, and that --env-layer=false
// does not take it out, as a host refusal does (ZSH2-4). CONTROL: on 92a98a7
// a non-host refusal carried no earlier block.
func TestZFU1_3AWriteErrorSaysTheEarlierBlockStays(t *testing.T) {
	rec := &Record{Files: map[string]RecordEntry{ZshenvPath: {}}}
	blk := "# BEGIN SUPPLY CHAIN HARDENING (managed by sch)\n[ -n \"${A+x}\" ] || export A='1'\n# END SUPPLY CHAIN HARDENING (managed by sch)\n"
	s := step{op: OpMergeEnv, dest: ZshenvPath, reason: "the env layer"}
	for _, tc := range []struct {
		name     string
		existing []byte
		want     string
	}{
		{"read", []byte(blk + "export H=1\n"), "sch's block from an earlier apply is still in it, with that apply's values, and in force for every zsh that reads the file; this apply did not update it, and --env-layer=false does not take it out"},
		{"not read", nil, "an earlier apply wrote sch's block in it (root's record names the file): what of that block is still in it stays in force, with that apply's values; this apply did not update it, and --env-layer=false does not take it out"},
	} {
		for _, def := range []bool{true, false} {
			o := Options{ReleaseAgeHours: 48, EnvLayer: true, EnvLayerDefault: def}
			r := zshenvRefusal(s, o, false, zshenvEarlier(rec, tc.existing, false, false), "/etc/zshenv could not be renamed into place: device or resource busy", false)
			if r.Outcome != report.Refused || !strings.Contains(r.Detail, tc.want) || !strings.HasSuffix(r.Detail, "; "+EnvLayerWayOut) ||
				strings.Contains(r.Detail, ZshenvNotTaken) || strings.Contains(r.Detail, "the change kept") {
				t.Fatalf("%s, default %v: %s %q", tc.name, def, r.Outcome, r.Detail)
			}
		}
	}
	// CONTROL: no record of the file, nothing of an earlier block.
	if got := zshenvEarlier(&Record{}, []byte(blk), false, false); got != "" {
		t.Fatalf("CONTROL: no record: %q", got)
	}
}

// ZFU1-4: a host /etc/zshenv just under root's cap took the block and came
// out larger than root reads, so the next apply, sch verify and sch remove
// could not read it. Root now does not write past its cap: a file that
// would be larger with the block is the host's file root does not take
// (kept by default, refused with --env-layer), and stays as it was; one that
// comes out at the cap exactly is written. CONTROL: on 92a98a7 the first is
// replaced, at more than 16 MiB.
func TestZFU1_4RootWritesNoFilePastItsCap(t *testing.T) {
	testfs.RequireRoot(t)
	o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, EnvLayerDefault: true}
	blockLen := len(zshenvWant(t, o, Facts{Now: fixedTestNow}, "#\n", true)) - 2
	for _, tc := range []struct {
		name  string
		size  int
		dflt  bool
		want  string
		wrote bool
	}{
		{"one byte past the cap, default", maxConfigFile - blockLen + 1, true, report.Kept, false},
		{"one byte past the cap, --env-layer", maxConfigFile - blockLen + 1, false, report.Refused, false},
		{"at the cap", maxConfigFile - blockLen, true, "replaced", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, ex := zshenvHost(t)
			host := zfu2Big(tc.size)
			tr.File(ZshenvPath, host, 0, 0, 0o644)
			oo := o
			oo.EnvLayerDefault = tc.dflt
			z := zshenvResult(t, ex.Apply(context.Background(), oo, Facts{Now: fixedTestNow}))
			after, _ := tr.Read(ZshenvPath)
			if z.Outcome != tc.want || (after != host) == !tc.wrote || len(after) > maxConfigFile {
				t.Fatalf("%s %q, %d bytes after (cap %d)", z.Outcome, z.Detail, len(after), maxConfigFile)
			}
			if !tc.wrote && !strings.Contains(z.Detail, "would be larger than root reads (16 MiB)") {
				t.Fatalf("the reason: %q", z.Detail)
			}
		})
	}
}
