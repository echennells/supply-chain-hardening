package npmrc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

type blob struct {
	S   *string `json:"s"`
	B64 *string `json:"b64"`
}

func (b *blob) bytes(t testing.TB) []byte {
	t.Helper()
	switch {
	case b == nil:
		return nil
	case b.S != nil:
		return []byte(*b.S)
	case b.B64 != nil:
		d, err := base64.StdEncoding.DecodeString(*b.B64)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	t.Fatal("empty blob")
	return nil
}

type golden struct {
	Bodies map[string]*blob `json:"bodies"`
	Blocks map[string]*blob `json:"blocks"`
	Cases  []struct {
		Name  string   `json:"name"`
		Body  string   `json:"body"`
		In    *blob    `json:"in"`
		RC    int      `json:"rc"`
		Notes []string `json:"notes"`
		Out   *struct {
			BOM   bool  `json:"bom"`
			Keep  *blob `json:"keep"`
			Whole *blob `json:"whole"`
		} `json:"out"`
		Again *struct {
			RC    int      `json:"rc"`
			Notes []string `json:"notes"`
			Same  bool     `json:"same"`
		} `json:"again"`
	} `json:"cases"`
}

func load(t testing.TB) golden {
	t.Helper()
	b, err := os.ReadFile("testdata/v2/merge.json")
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

// v2Notes is what files/user-config.sh npmrc printed for a merge, as Merge's
// result says it: the notes in order, "copy" when a line was taken out, then
// "ok" or "changed".
func v2Notes(r Result) []string {
	n := append([]string(nil), r.Notes...)
	if len(r.Removed) > 0 {
		n = append(n, "copy")
	}
	if r.Unchanged {
		return append(n, "ok")
	}
	return append(n, "changed")
}

// Every case of the corpus (hand-picked shapes, then seeded random files),
// merged with each body, gives v2's bytes and v2's notes; a file v2 refused,
// Merge refuses. A second merge of the output changes nothing, as in v2.
func TestMergeMatchesV2(t *testing.T) {
	g := load(t)
	if len(g.Cases) < 500 {
		t.Fatalf("only %d cases", len(g.Cases))
	}
	refused, removed, unsure, diverged := 0, 0, 0, 0
	var named []string
	for i, c := range g.Cases {
		body := g.Bodies[c.Body]
		settings := body.bytes(t)
		in := c.In.bytes(t)
		r, err := Merge(in, c.In != nil, settings)
		if c.RC != 0 {
			refused++
			if err == nil {
				t.Errorf("%d %s/%s: merged, v2 refused (%v)", i, c.Name, c.Body, c.Notes)
			} else if strings.Contains(err.Error(), "=") {
				t.Errorf("%d: an error must name no value: %v", i, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%d %s/%s: %v (v2 %v)", i, c.Name, c.Body, err, c.Notes)
			continue
		}
		var want []byte
		switch {
		case c.Out.Whole != nil:
			want = c.Out.Whole.bytes(t)
		default:
			blk := g.Blocks[c.Body]
			if c.Out.BOM {
				want = []byte("\xef\xbb\xbf")
			}
			want = append(append(want, blk.bytes(t)...), c.Out.Keep.bytes(t)...)
		}
		if !bytes.Equal(r.Content, want) || strings.Join(v2Notes(r), "|") != strings.Join(c.Notes, "|") {
			// DELIBERATE DIVERGENCE (S3C1-1, S3C1-6): Merge takes out lines v2
			// keeps where npm reads one of the block's keys from them (a v2
			// defect). Allowed only where v2's output is defeated in npm.
			if why := v2Defect(in, settings, r, want, c.Notes); why != "" {
				t.Errorf("%d %s/%s: %s\n got %q %q\nwant %q %q", i, c.Name, c.Body, why, r.Content, v2Notes(r), want, c.Notes)
			} else if diverged++; !strings.HasPrefix(c.Name, "random-") {
				named = append(named, c.Name)
			}
		}
		if len(r.Removed) > 0 {
			removed++
		}
		if len(r.Notes) > len(r.Removed) {
			unsure++
		}
		r2, err := Merge(r.Content, true, settings)
		if err != nil || !bytes.Equal(r2.Content, r.Content) || !r2.Unchanged || len(r2.Removed) > 0 {
			t.Errorf("%d %s/%s: second merge changed it: %v %q", i, c.Name, c.Body, err, r2.Notes)
		}
		if c.Again != nil && bytes.Equal(r.Content, want) && strings.Join(v2Notes(r2), "|") != strings.Join(c.Again.Notes, "|") {
			t.Errorf("%d %s/%s: second notes %q, v2 %q", i, c.Name, c.Body, v2Notes(r2), c.Again.Notes)
		}
	}
	// CONTROL: the corpus reaches refusals, removals and the other notes.
	if refused == 0 || removed == 0 || unsure == 0 {
		t.Fatalf("corpus too thin: refused %d removed %d other notes %d", refused, removed, unsure)
	}
	// The hand-made cases where Merge departs from v2, on purpose: a quoted
	// key with an escape, a [section] named after a dotted key of the block's,
	// and keys that hold ${VAR}.
	sort.Strings(named)
	if want := "quoted-escape quoted-escape quoted-escape quoted-escape section-ours-dotted section-ours-dotted section-ours-dotted section-ours-dotted " +
		"var-key-all var-key-all var-key-all var-key-all var-key-prefix var-key-prefix var-key-prefix var-key-prefix"; strings.Join(named, " ") != want {
		t.Errorf("hand-made cases that depart from v2: %q", named)
	}
	t.Logf("%d cases: %d refused, %d with lines removed, %d with other notes; %d depart from v2 on purpose", len(g.Cases), refused, removed, unsure, diverged)
}

// v2Defect explains why Merge's result r may differ from v2's (want, with
// notes v2): it is v2's output less lines v2 keeps that npm reads one of the
// block's keys from (the model's matters), with v2's "unsure" notes about them
// given way to "removed" ones, and npm does not get the block from v2's
// output (inModel). It returns "" when that holds, else what does not.
func v2Defect(in, settings []byte, r Result, want []byte, v2 []string) string {
	blk, _ := Merge(nil, false, settings)
	block := blk.Content[:blk.BlockLen]
	if len(inModel(in, settings, Result{Content: want, Notes: v2})) == 0 {
		return "npm gets the block from v2's output too"
	}
	got := r.Content[r.BlockLen:]
	keep := want[bytes.Index(want, []byte(End+"\n"))+len(End)+1:]
	segs := segments(bytes.TrimPrefix(in, []byte(bom)))
	for i, sg := range segs {
		line := []byte(sg.text + sg.end)
		inGot, inKeep := bytes.HasPrefix(got, line), bytes.HasPrefix(keep, line)
		switch {
		case inGot && inKeep:
			got, keep = got[len(line):], keep[len(line):]
		case inKeep:
			if !matters(block, segs, i, r.Content[r.BlockLen:]) {
				return fmt.Sprintf("takes out %q, which v2 keeps and npm reads no key of the block's from", sg.text)
			}
			keep = keep[len(line):]
		case inGot:
			return fmt.Sprintf("keeps %q, which v2 takes out", sg.text)
		}
	}
	if len(got) != 0 || len(keep) != 0 {
		return "not v2's output less some lines"
	}
	for _, n := range v2 {
		if !containsStr(r.Notes, n) && n != "copy" && n != "ok" && n != "changed" && !strings.HasPrefix(n, "unsure line ") {
			return fmt.Sprintf("drops v2's note %q", n)
		}
	}
	for _, n := range r.Notes {
		if !containsStr(v2, n) && !strings.HasPrefix(n, "removed ") && !strings.HasPrefix(n, "line ") {
			return fmt.Sprintf("adds the note %q", n)
		}
	}
	return ""
}

const testSettings = "; Managed by ansible-supply-chain-security\n; a comment\nignore-scripts=true\nmin-release-age=2\nallow-git=none\n"

func TestMergeBasics(t *testing.T) {
	r, err := Merge(nil, false, []byte(testSettings))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(r.Content, []byte(BeginPrefix+"Managed by ansible-supply-chain-security; self-check sha256:")) ||
		!bytes.HasSuffix(r.Content, []byte(End+"\n")) || r.Unchanged {
		t.Fatalf("%q", r.Content)
	}
	tok := "//r/:_authToken=SECRET\nregistry=https://r/\n"
	r, err = Merge([]byte("ignore-scripts=false\n"+tok), true, []byte(testSettings))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(r.Content, []byte(End+"\n"+tok)) || len(r.Removed) != 1 || r.Removed[0] != "ignore-scripts" {
		t.Fatalf("%q %v", r.Content, r.Removed)
	}
	for _, n := range r.Notes {
		if strings.Contains(n, "SECRET") || strings.Contains(n, "false") {
			t.Fatalf("a note carries a value: %q", n)
		}
	}
	if _, err := Merge([]byte("a=1\x00\n"), true, []byte(testSettings)); err == nil {
		t.Fatal("NUL accepted")
	}
	if _, err := Merge(nil, false, []byte("ignore-scripts=true\n")); err == nil {
		t.Fatal("settings with no marker accepted")
	}
	if _, err := Merge([]byte(BeginPrefix+"x\nfoo=SECRET\n"), true, []byte(testSettings)); err != nil {
		t.Fatalf("an unterminated block of another shape is the user's text: %v", err)
	}
}

// S3C1R2-1 and S3C1R2-6: every spelling npm resolves to top-level "before"
// (or may expand to "before" from the environment) carries the "before" unsure
// note when the block sets min-release-age, matching plain before=... (the
// control); npm 10's ${A?B} forms are removed when they may become a block key.
func TestMergeBeforeSpellings(t *testing.T) {
	blk, err := Merge(nil, false, []byte(testSettings))
	if err != nil {
		t.Fatal(err)
	}
	block := string(blk.Content)
	mustNote := []struct {
		name, line string
	}{
		{"control-plain", "before=2099-12-31\n"},
		{"env-prefix", "${X?}before=2099-12-31\n"},
		{"env-mid", "bef${X?}ore=2099-12-31\n"},
		{"env-null", "${X?}before=null\n"},
		{"env-npm10", "${A?B}before=2099-12-31\n"},
		{"json-array", "'[\"before\"]'=2099-12-31\n"},
		{"json-nested-array", "'[[\"before\"]]'=2099-12-31\n"},
		{"json-escape", "\"bef\\u006fre\"=2099-12-31\n"},
		{"dotted-null", "before.x=null\n"},
		{"dotted-obj", "before.x='{}'\n"},
		{"dotted-proto", "__proto__.before.x=null\n"},
		{"array-key", "before[]=2099-12-31\n"},
		{"section", "[before]\na=1\n"},
		{"section-uspace", "[before]\u2005\na=1\n"},
		{"section-dotted", "[before.x]\na=1\n"},
		{"section-env", "[${X?}before]\na=1\n"},
	}
	hasBefore := func(notes []string) bool {
		for _, n := range notes {
			if strings.HasPrefix(n, "unsure line ") && strings.Contains(n, "before, which npm uses instead of min-release-age") {
				return true
			}
		}
		return false
	}
	for _, c := range mustNote {
		r, err := Merge([]byte(block+c.line), true, []byte(testSettings))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !hasBefore(r.Notes) {
			t.Errorf("%s (%q): missing before note; notes=%q", c.name, c.line, r.Notes)
		}
		if !strings.Contains(string(r.Content), c.line) {
			t.Errorf("%s: before line should be kept and noted, not removed", c.name)
		}
	}
	// CONTROL: lines that do NOT set top-level before get no before note.
	for _, c := range []struct {
		name, line string
	}{
		{"dotted-string", "before.x=1\n"},
		{"escaped-dot", "before\\.x=null\n"},
		{"in-other-section", "[other]\nbefore=2099-12-31\n"},
		{"unrelated", "registry=https://r.example/\n"},
	} {
		r, err := Merge([]byte(block+c.line), true, []byte(testSettings))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if hasBefore(r.Notes) {
			t.Errorf("%s (%q): unexpected before note: %q", c.name, c.line, r.Notes)
		}
	}
	// CONTROL: a body without min-release-age emits no before note.
	noMRA := "; Managed by ansible-supply-chain-security\nignore-scripts=true\n"
	for _, c := range mustNote {
		r, err := Merge([]byte(c.line), true, []byte(noMRA))
		if err != nil {
			t.Errorf("no-mra %s: %v", c.name, err)
			continue
		}
		if hasBefore(r.Notes) {
			t.Errorf("no-mra %s: unexpected before note when block has no min-release-age: %q", c.name, r.Notes)
		}
	}
	// S3C1R2-6: npm 10's ${A?B} forms that may expand to a block key are removed fail-closed.
	for _, c := range []struct {
		name, line string
	}{
		{"npm10-key", "${A?B}=false\n"},
		{"npm10-sec-dotted", "[${A?B}.x]\ny=1\n"},
		{"npm10-sec-plain", "[${A?B}]\ny=1\n"},
	} {
		r, err := Merge([]byte(block+c.line), true, []byte(testSettings))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if len(r.Removed) == 0 || strings.Contains(string(r.Content), c.line) {
			t.Errorf("%s (%q): expected fail-closed removal; removed=%q notes=%q", c.name, c.line, r.Removed, r.Notes)
		}
	}
}

// S3C1R3-1: multi-line escaped-dot cascades in ini.decode post-processing.
// Single-line allow-git\.x=null (control) must stay; cascading multi-line
// chains targeting a block key must have their cascading line(s) removed with
// a "removed <key>" note and satisfy inModel; chains targeting "before" must
// carry the "before" unsure note.
func TestMergeEscapedDotCascade(t *testing.T) {
	settings := load(t).Bodies["default"].bytes(t)
	blk, err := Merge(nil, false, settings)
	if err != nil {
		t.Fatal(err)
	}
	block := string(blk.Content)
	// CONTROL: single-line escaped-dot key does NOT overwrite allow-git and stays.
	ctrl, err := Merge([]byte(block+"allow-git\\.x=null\n"), true, settings)
	if err != nil {
		t.Fatal(err)
	}
	if len(ctrl.Removed) != 0 || !strings.Contains(string(ctrl.Content), "allow-git\\.x=null\n") {
		t.Errorf("control single-line escaped-dot removed unexpectedly: removed=%q notes=%q", ctrl.Removed, ctrl.Notes)
	}
	blockCases := []struct {
		name, body, wantKey string
	}{
		{"2line-allow-git", "allow-git\\.x=null\nallow-git.x=1\n", "allow-git"},
		{"2line-ignore-scripts-jsonarr", "ignore-scripts\\.x=null\n'[\"ignore-scripts.x\"]'=2099-12-31\n", "ignore-scripts"},
		{"2line-array-val", "allow-git\\.x=null\nallow-git.x[]=1\n", "allow-git"},
		{"3line-deep-chain", "allow-git\\.a.b=null\nallow-git\\.a=1\nallow-git.a=1\n", "allow-git"},
		{"falsy-section-chain", "allow-git\\.x=false\nallow-git.x=1\n[allow-git\\.x]\n", "allow-git"},
		{"falsy-zero-section-chain", "allow-git\\.x='0'\nallow-git.x=1\n[allow-git\\.x]\n", "allow-git"},
		{"proto-esc-chain", "__proto__.allow-git\\.x=null\nallow-git.x=1\n", "allow-git"},
		{"env-esc-chain", "allow-${X?}git\\.x=null\nallow-${X?}git.x=1\n", "allow-git"},
		{"multi-backslash-quoted", "\"allow-git\\\\\\\\.x\"=null\nallow-git\\.x=1\nallow-git.x=1\n", "allow-git"},
		{"multi-backslash-unquoted", "allow-git\\\\\\.x=null\nallow-git\\.x=1\nallow-git.x=1\n", "allow-git"},
		{"dup-cascading-lines", "allow-git\\.x=null\nallow-git.x=1\nallow-git.x=2\n", "allow-git"},
		{"mra-cascade", "min-release-age\\.x=null\nmin-release-age.x=1\n", "min-release-age"},
		{"fund-cascade", "fund\\.x=null\nfund.x=1\n", "fund"},
		// S3C1R4-1: key canonicalisation (JS Number::toString, WTF-8 lone surrogates, WHATWG UTF-8).
		{"jsnum-1e0", "'[\"allow-git\\\\.x\", 1e0]'=null\nallow-git.x,1=1\n", "allow-git"},
		{"jsnum-0.0", "'[\"allow-git\\\\.x\", 0.0]'=null\nallow-git.x,0=1\n", "allow-git"},
		{"jsnum-neg0", "'[\"allow-git\\\\.x\", -0]'=null\nallow-git.x,0=1\n", "allow-git"},
		{"jsnum-inf", "'[\"allow-git\\\\.x\", 1e999]'=null\nallow-git.x,Infinity=1\n", "allow-git"},
		{"jsnum-falsy-sec", "'[\"allow-git\\\\.x\", 1e0]'=false\nallow-git.x,1=1\n[allow-git\\.x,1]\n", "allow-git"},
		{"surr-distinct", `'["allow-git\\.\ud800"]'=null` + "\n" + `'["allow-git\\.\ud801"]'=1` + "\n" + `'["allow-git.\ud800"]'=1` + "\n", "allow-git"},
		{"surr-vs-fffd", `'["allow-git\\.\ud800"]'=null` + "\n" + "allow-git\\.\ufffd=1\n" + `'["allow-git.\ud800"]'=1` + "\n", "allow-git"},
		{"utf8-invalid-80-81", "allow-git\\.\x80=null\nallow-git.\x81=1\n", "allow-git"},
		{"utf8-invalid-80-fffd", "allow-git\\.\x80=null\nallow-git.\ufffd=1\n", "allow-git"},
		{"utf8-invalid-falsy-sec", "allow-git\\.\x80=false\nallow-git.\x81=1\n[allow-git\\.\x82]\n", "allow-git"},
	}
	for _, c := range blockCases {
		in := []byte(block + c.body)
		r, err := Merge(in, true, settings)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !containsStr(r.Removed, c.wantKey) {
			t.Errorf("%s: expected removed %q, got removed=%q notes=%q", c.name, c.wantKey, r.Removed, r.Notes)
		}
		if why := inModel(in, settings, r); len(why) > 0 {
			t.Errorf("%s: breaks inModel: %v", c.name, why)
		}
		r2, err := Merge(r.Content, true, settings)
		if err != nil || !r2.Unchanged || len(r2.Removed) != 0 {
			t.Errorf("%s: not idempotent: err=%v unchanged=%v removed=%q", c.name, err, r2.Unchanged, r2.Removed)
		}
	}
	// CONTROL (S3C1R4-1): distinct lone surrogates \ud800 and \ud801 do NOT
	// collide in V8, so this 2-line input must NOT trigger a false removal.
	surrCtrl, err := Merge([]byte(block+`'["allow-git\\.\ud800"]'=null`+"\n"+`'["allow-git.\ud801"]'=1`+"\n"), true, settings)
	if err != nil {
		t.Fatal(err)
	}
	if len(surrCtrl.Removed) != 0 {
		t.Errorf("surr-non-cascade control removed unexpectedly: removed=%q notes=%q", surrCtrl.Removed, surrCtrl.Notes)
	}
	// Cascades targeting "before" must carry the "before" unsure note when min-release-age is in the block.
	for _, c := range []struct {
		name, body string
	}{
		{"before-2line", "before\\.x=null\nbefore.x=1\n"},
		{"before-env-2line", "bef${X?}ore\\.x=null\nbef${X?}ore.x=1\n"},
		{"before-falsy-section", "before\\.x=false\nbefore.x=1\n[before\\.x]\n"},
		{"before-jsnum", "'[\"before\\\\.x\", 1e0]'=null\nbefore.x,1=1\n"},
		{"before-surr", `'["before\\.\ud800"]'=null` + "\n" + `'["before\\.\ud801"]'=1` + "\n" + `'["before.\ud800"]'=1` + "\n"},
		{"before-utf8", "before\\.\x80=null\nbefore.\x81=1\n"},
	} {
		in := []byte(block + c.body)
		r, err := Merge(in, true, settings)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !hasBeforeNote(r.Notes) {
			t.Errorf("%s: missing before note; notes=%q", c.name, r.Notes)
		}
		if why := inModel(in, settings, r); len(why) > 0 {
			t.Errorf("%s: breaks inModel: %v", c.name, why)
		}
	}
	// S3C1R4-2: removing a [section] header must not leave v2's s.section = "in"
	// dirty and break idempotency on a subsequent kept "[foo] " + key/before.
	for _, c := range []struct {
		name, body string
	}{
		{"removed-sec-then-maybe-fund", "[allow-git.x]\n[foo] \nfund=true\n"},
		{"removed-sec-then-maybe-before", "[allow-git.x]\n[foo] \nbefore=2099-01-01\n"},
		{"kept-sec-then-removed-sec-then-maybe", "[other]\n[allow-git.x]\n[foo] \nfund=true\n"},
	} {
		in := []byte(block + c.body)
		r1, err := Merge(in, true, settings)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		r2, err := Merge(r1.Content, true, settings)
		if err != nil || !r2.Unchanged || !bytes.Equal(r2.Content, r1.Content) || len(r2.Removed) != 0 {
			t.Errorf("%s: not idempotent: r1.Removed=%q r1.Notes=%q; r2.Unchanged=%v r2.Removed=%q r2.Notes=%q",
				c.name, r1.Removed, r1.Notes, r2.Unchanged, r2.Removed, r2.Notes)
		}
		if c.name == "removed-sec-then-maybe-before" && !hasBeforeNote(r1.Notes) {
			t.Errorf("%s: missing before note on first run: r1.Notes=%q r2.Notes=%q", c.name, r1.Notes, r2.Notes)
		}
	}
	// S3C1R5-1: lines directly inside a removed [section] must NOT be parsed as
	// top-level by dropV2 (otherwise min-release-age=999 becomes an orphaned
	// top-level "stricter min-release-age" and fund=true emits a spurious
	// "removed fund" note).
	for _, c := range []struct {
		name, body, wantRemoved string
		wantEmptyKeep           bool
	}{
		{"dropped-sec-child-mra", "[allow-git.x]\nmin-release-age=999\n", "allow-git", true},
		{"dropped-fund-child-mra", "[fund]\nmin-release-age=999\n", "fund", true},
		{"dropped-sec-child-fund", "[allow-git.x]\nfund=true\n", "allow-git", true},
	} {
		in := []byte(block + c.body)
		r1, err := Merge(in, true, settings)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if c.wantEmptyKeep && len(r1.Content) != r1.BlockLen {
			t.Errorf("%s: child line leaked out of dropped section: keep=%q notes=%q", c.name, r1.Content[r1.BlockLen:], r1.Notes)
		}
		if len(r1.Removed) != 1 || r1.Removed[0] != c.wantRemoved {
			t.Errorf("%s: removed=%q want [%s]; notes=%q", c.name, r1.Removed, c.wantRemoved, r1.Notes)
		}
		if why := inModel(in, settings, r1); len(why) > 0 {
			t.Errorf("%s: breaks inModel: %v", c.name, why)
		}
	}
}

// FuzzMerge checks, for any file and two sets of settings:
//   - the merge is idempotent (a second one changes nothing and removes nothing);
//   - the block is on top, once: one begin line and one end line in the file;
//   - the rest is the input's lines (parts between line ends, each with its
//     ending) in order, and a line that goes is ours, names one of the block's
//     keys, or matters to npm (the model of npmmodel_test.go): no line of the
//     user's is lost or altered;
//   - npm, as the model reads the output, gets the block's values (inModel).
//     The model is not Merge's reader: TestNpmModelMatchesNpm pins it to what
//     npm 10, 11 and 12 read from the differential's corpus.
func FuzzMerge(f *testing.F) {
	g := load(f)
	for i, c := range g.Cases {
		if i%3 == 0 && c.In != nil {
			f.Add(c.In.bytes(f), i%2 == 0)
		}
	}
	f.Add([]byte("ignore-scripts=false\r\n[x]\nfund=true\n"), true)
	f.Add([]byte("allow-git.x=null\n[allow-git.y]\u2005\n\"ignore\\u002dscripts\"=false\nignore-scripts${X?}=false\n"), false)
	settingsA := g.Bodies["default"].bytes(f)
	settingsB := g.Bodies["npm-11.2.0"].bytes(f)
	f.Fuzz(func(t *testing.T, in []byte, b bool) {
		settings := settingsA
		if b {
			settings = settingsB
		}
		r, err := Merge(in, true, settings)
		if err != nil {
			return
		}
		r2, err := Merge(r.Content, true, settings)
		if err != nil || !bytes.Equal(r2.Content, r.Content) || !r2.Unchanged || len(r2.Removed) != 0 {
			t.Fatalf("not idempotent: %v\n%q\n%q", err, r.Content, r2.Content)
		}
		out := segments(bytes.TrimPrefix(r.Content, []byte(bom)))
		begins, ends := 0, 0
		for _, sg := range out {
			if strings.HasPrefix(sg.text, BeginPrefix) {
				begins++
			}
			if sg.text == End {
				ends++
			}
		}
		head := strings.TrimPrefix(string(r.Content), bom)
		if begins != 1 || ends != 1 || !strings.HasPrefix(head, BeginPrefix) {
			t.Fatalf("block not on top once: %q", r.Content)
		}
		keys := blockKeys(settings)
		tail := string(r.Content[r.BlockLen:])
		segs := segments(bytes.TrimPrefix(in, []byte(bom)))
		block := bytes.TrimPrefix(r.Content[:r.BlockLen], []byte(bom))
		for i, sg := range segs {
			if strings.HasPrefix(tail, sg.text+sg.end) {
				tail = tail[len(sg.text+sg.end):]
				continue
			}
			if !mayGo(sg.text, keys) && !matters(block, segs, i, r.Content[r.BlockLen:]) {
				t.Fatalf("the user's line %q is gone:\nin  %q\nout %q", sg.text, in, r.Content)
			}
		}
		if tail != "" {
			t.Fatalf("output has %q, which is not the input's", tail)
		}
		if why := inModel(in, settings, r); len(why) > 0 {
			t.Fatalf("npm, as the model reads it, does not get the block: %v\nin  %q\nout %q", why, in, r.Content)
		}
	})
}

func FuzzMergeRemoveBefore(f *testing.F) {
	settingsA := []byte("; Managed by ansible-supply-chain-security\nignore-scripts=true\nmin-release-age=2\nallow-git=none\n")
	settingsB := []byte("; Managed by ansible-supply-chain-security\nignore-scripts=true\nmin-release-age=2\nallow-git=none\nignore-extension=true\n")
	seeds := []string{
		"before=2099-12-31\nregistry=https://r.example/\n",
		"before=null\n",
		"${X?}before=null\n",
		"'[\"before\"]'=2099-12-31\n",
		"__proto__.before\\.x=null\nbefore.x=1\n",
		"[before]\na=1\n[other]\nkeep=1\n",
		"[before.${X}]\na=1\n",
		"ignore-extension=false\n",
		"min-release-age-exclude[]=@fuzz-priv/*\n",
		"min-release-age-exclude[]=\"\\u002a\"\n",
		"[x]=1\rmin-release-age-exclude[]=*\n",
		"allow-git.x=null\n\"ignore\\u002dscripts\"=false\n",
	}
	for i, s := range seeds {
		f.Add([]byte(s), i%2 == 0)
	}
	opts := Options{RemoveBefore: true, WarnWildcardExclude: true}
	f.Fuzz(func(t *testing.T, in []byte, ext bool) {
		settings := settingsA
		if ext {
			settings = settingsB
		}
		r, err := MergeWithOptions(in, true, settings, opts)
		if err != nil {
			return
		}
		if len(r.Removed) > 0 && !r.Copy {
			t.Fatalf("Removed=%v with Copy=false\nin  %q\nout %q", r.Removed, in, r.Content)
		}
		r2, err := MergeWithOptions(r.Content, true, settings, opts)
		if err != nil || !bytes.Equal(r2.Content, r.Content) || !r2.Unchanged || len(r2.Removed) != 0 {
			t.Fatalf("RemoveBefore not idempotent: err=%v unchanged=%v removed=%v\nin  %q\nout %q\nout2 %q", err, r2.Unchanged, r2.Removed, in, r.Content, r2.Content)
		}
		out := segments(bytes.TrimPrefix(r.Content, []byte(bom)))
		begins, ends := 0, 0
		for _, sg := range out {
			if strings.HasPrefix(sg.text, BeginPrefix) {
				begins++
			}
			if sg.text == End {
				ends++
			}
		}
		head := strings.TrimPrefix(string(r.Content), bom)
		if begins != 1 || ends != 1 || !strings.HasPrefix(head, BeginPrefix) {
			t.Fatalf("block not on top once: %q", r.Content)
		}
		tail := string(r.Content[r.BlockLen:])
		for _, sg := range segments(bytes.TrimPrefix(in, []byte(bom))) {
			if strings.HasPrefix(tail, sg.text+sg.end) {
				tail = tail[len(sg.text+sg.end):]
			}
		}
		if tail != "" {
			t.Fatalf("output tail has %q not copied from input %q", tail, in)
		}
		for _, n := range r.Notes {
			if strings.Contains(n, "wildcard glob") && (strings.Contains(n, "@") || strings.Contains(n, "*")) {
				t.Fatalf("wildcard warning leaked pattern text: %q", n)
			}
		}
		if why := inModel(in, settings, r); len(why) > 0 {
			t.Fatalf("inModel failed: %v\nin  %q\nout %q", why, in, r.Content)
		}
		names := envNames(whatwgUTF8(r.Content))
		for _, major := range []int{10, 11, 12} {
			for _, env := range []func(string) (string, bool){envA, envB(names)} {
				if npmHasBefore(r.Content, major, env) {
					t.Fatalf("npm %d still sees own before after RemoveBefore:\nin  %q\nout %q\nnotes %q", major, in, r.Content, r.Notes)
				}
			}
		}
	})
}

type segment struct{ text, end string }

// segments splits as npm does: at newlines, and each line at carriage
// returns; a part keeps its ending.
func segments(b []byte) []segment {
	var out []segment
	rest := string(b)
	for rest != "" {
		line, end := rest, ""
		if i := strings.IndexByte(rest, '\n'); i >= 0 {
			line, end, rest = rest[:i], "\n", rest[i+1:]
		} else {
			rest = ""
		}
		for {
			i := strings.IndexByte(line, '\r')
			if i < 0 {
				out = append(out, segment{line, end})
				break
			}
			if line[i+1:] == "" {
				out = append(out, segment{line[:i], "\r" + end})
				break
			}
			out = append(out, segment{line[:i], "\r"})
			line = line[i+1:]
		}
	}
	return out
}

func blockKeys(settings []byte) map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(string(settings), "\n") {
		if l == "" || l[0] == ';' || l[0] == '#' {
			continue
		}
		if k, _, ok := strings.Cut(l, "="); ok {
			m[k] = true
		}
	}
	return m
}

// mayGo: a line Merge may take out: blank-free comment or marker lines (ours
// in a file an earlier version wrote, or after a block that was edited), and
// any line that names one of the block's keys (min-release-age and allow-git
// too, which a file an earlier version wrote whole carried).
func mayGo(text string, keys map[string]bool) bool {
	t := jsTrim(text)
	if t == "" {
		return false
	}
	if t[0] == ';' || t[0] == '#' || strings.HasPrefix(text, BeginPrefix) || text == End {
		return true
	}
	for k := range keys {
		if strings.Contains(text, k) {
			return true
		}
	}
	return strings.Contains(text, "min-release-age") || strings.Contains(text, "allow-git")
}

func hasNote(r Result, prefix string) bool {
	for _, n := range r.Notes {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}
