package npmrc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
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
	refused, removed, unsure := 0, 0, 0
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
		if !bytes.Equal(r.Content, want) {
			t.Errorf("%d %s/%s:\n got %q\nwant %q", i, c.Name, c.Body, r.Content, want)
			continue
		}
		if got := v2Notes(r); strings.Join(got, "|") != strings.Join(c.Notes, "|") {
			t.Errorf("%d %s/%s: notes %q, v2 %q", i, c.Name, c.Body, got, c.Notes)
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
		if c.Again != nil && strings.Join(v2Notes(r2), "|") != strings.Join(c.Again.Notes, "|") {
			t.Errorf("%d %s/%s: second notes %q, v2 %q", i, c.Name, c.Body, v2Notes(r2), c.Again.Notes)
		}
	}
	// CONTROL: the corpus reaches refusals, removals and the other notes.
	if refused == 0 || removed == 0 || unsure == 0 {
		t.Fatalf("corpus too thin: refused %d removed %d other notes %d", refused, removed, unsure)
	}
	t.Logf("%d cases: %d refused, %d with lines removed, %d with other notes", len(g.Cases), refused, removed, unsure)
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

// FuzzMerge checks, for any file and two sets of settings:
//   - the merge is idempotent (a second one changes nothing and removes nothing);
//   - the block is on top, once: one begin line and one end line in the file;
//   - the rest is the input's lines (parts between line ends, each with its
//     ending) in order, and a line that goes is ours or names one of the
//     block's keys: no line of the user's is lost or altered;
//   - before a [section], a kept line sets one of the block's keys only as a
//     stricter min-release-age the result reports.
func FuzzMerge(f *testing.F) {
	g := load(f)
	for i, c := range g.Cases {
		if i%3 == 0 && c.In != nil {
			f.Add(c.In.bytes(f), i%2 == 0)
		}
	}
	f.Add([]byte("ignore-scripts=false\r\n[x]\nfund=true\n"), true)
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
		for _, sg := range segments(bytes.TrimPrefix(in, []byte(bom))) {
			if strings.HasPrefix(tail, sg.text+sg.end) {
				tail = tail[len(sg.text+sg.end):]
				continue
			}
			if !mayGo(sg.text, keys) {
				t.Fatalf("the user's line %q is gone:\nin  %q\nout %q", sg.text, in, r.Content)
			}
		}
		if tail != "" {
			t.Fatalf("output has %q, which is not the input's", tail)
		}
		for _, sg := range segments(r.Content[r.BlockLen:]) {
			if isSection(sg.text) {
				break
			}
			k, _, _ := strings.Cut(jsTrim(sg.text), "=")
			if k = jsTrim(k); keys[k] && !(k == "min-release-age" && hasNote(r, "stricter min-release-age")) {
				t.Fatalf("kept %q sets the block's %s: %q", sg.text, k, r.Content)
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

func isSection(text string) bool {
	return len(text) >= 2 && text[0] == '[' && text[len(text)-1] == ']' && !strings.Contains(text[1:len(text)-1], "]")
}

func hasNote(r Result, prefix string) bool {
	for _, n := range r.Notes {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}
