package selfcheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// blob is the generator's JSON form of bytes: text, or base64 when not UTF-8.
type blob struct {
	S   *string `json:"s"`
	B64 *string `json:"b64"`
}

func (b *blob) bytes(t *testing.T) []byte {
	t.Helper()
	switch {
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
	Classify []struct {
		Kind   string `json:"kind"`
		Label  string `json:"label"`
		In     *blob  `json:"in"`
		Blob   string `json:"blob"`
		Line   *int   `json:"line"`
		SHA256 string `json:"sha256"`
		Class  string `json:"class"`
	} `json:"classify"`
	Sign []struct {
		In  *blob `json:"in"`
		RC  int   `json:"rc"`
		Out *blob `json:"out"`
	} `json:"sign"`
	Cksum []struct {
		In  string `json:"in"`
		Sum string `json:"sum"`
	} `json:"cksum"`
	Settings map[string]string `json:"settings"`
	Lines    []string          `json:"ucf_lines"`
}

func load(t *testing.T) golden {
	t.Helper()
	b, err := os.ReadFile("testdata/v2/selfcheck.json")
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

var (
	sumRe    = regexp.MustCompile(`self-check sha256:([0-9a-f]{64})`)
	cutoffRe = regexp.MustCompile(`(?m)^(?:exclude-newer = "|uploaded-prior-to = )([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]*Z)`)
)

// rebuild makes a corpus input from the render golden it was made from, as
// tests/v2golden/generate.py mutated it (selfcheck_corpus), and returns the
// candidate whose sha256 is the one recorded.
func rebuild(t *testing.T, name, label string, line *int, sum string) []byte {
	t.Helper()
	data, err := os.ReadFile("../render/testdata/v2/blobs/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var cands [][]byte
	lines := bytes.Split(data, []byte("\n"))
	join := func(ls [][]byte) []byte { return bytes.Join(ls, []byte("\n")) }
	h := ""
	if m := sumRe.FindSubmatch(data); m != nil {
		h = string(m[1])
	}
	switch label {
	case "written":
		cands = append(cands, data)
	case "appended":
		cands = append(cands, append(bytes.Clone(data), "//r/:_authToken=T\n"...))
	case "no-final-newline":
		cands = append(cands, data[:len(data)-1])
	case "crlf":
		cands = append(cands, bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n")))
	case "line-dropped":
		i := *line
		cands = append(cands, join(append(append([][]byte{}, lines[:i]...), lines[i+1:]...)))
	case "line-doubled":
		i := *line
		cands = append(cands, join(append(append(append([][]byte{}, lines[:i]...), lines[i]), lines[i:]...)))
	case "sum-flipped":
		f := "0"
		if h[0] == '0' {
			f = "1"
		}
		cands = append(cands, bytes.ReplaceAll(data, []byte(h), []byte(f+h[1:])))
	case "sum-md5":
		cands = append(cands, bytes.ReplaceAll(data, []byte("sha256:"+h), []byte("md5:0123abcd")))
	case "unsigned":
		cands = append(cands, bytes.ReplaceAll(data, []byte("; self-check sha256:"+h), nil))
	case "cutoff-advanced", "cutoff-garbled":
		to := "2031-01-02T00:00:00Z"
		if label == "cutoff-garbled" {
			to = "2031-01-02"
		}
		for _, m := range cutoffRe.FindAllSubmatch(data, -1) {
			cands = append(cands, bytes.ReplaceAll(data, m[1], []byte(to)))
		}
	}
	for _, c := range cands {
		if x := sha256.Sum256(c); hex.EncodeToString(x[:]) == sum {
			return c
		}
	}
	t.Fatalf("%s %s: cannot rebuild the input", name, label)
	return nil
}

// Every input of the corpus (each file v2 writes, mutated; files of earlier
// versions; foreign, empty and stock files) gets the class files/user-config.sh's
// user_cfg_class gives it, but for input holding a NUL byte: v3 calls that
// foreign whatever v2 said, since bash's read and grep do not see what is
// after one (see Classify).
func TestClassifyMatchesV2(t *testing.T) {
	g := load(t)
	if len(g.Classify) < 500 {
		t.Fatalf("only %d classify cases", len(g.Classify))
	}
	seen := map[string]int{}
	nulDiffer := 0
	for _, c := range g.Classify {
		var in []byte
		if c.Blob != "" {
			in = rebuild(t, c.Blob, c.Label, c.Line, c.SHA256)
		} else {
			in = c.In.bytes(t)
		}
		if h := sha256.Sum256(in); hex.EncodeToString(h[:]) != c.SHA256 {
			t.Fatalf("%s %s: input differs from the one v2 classified", c.Kind, c.Label)
		}
		got := Classify(Kind(c.Kind), in).String()
		want := c.Class
		if bytes.IndexByte(in, 0) >= 0 {
			if got != "foreign" {
				t.Errorf("%s %s: NUL input gave %s", c.Kind, c.Label, got)
			}
			if want != "foreign" {
				nulDiffer++
			}
			continue
		}
		seen[want]++
		if got != want {
			t.Errorf("%s %s: got %s, v2 %s", c.Kind, c.Label, got, want)
		}
	}
	// CONTROL: the corpus exercises every class.
	for _, cl := range []string{"ours", "foreign", "stock"} {
		if seen[cl] == 0 {
			t.Errorf("no %s case in the corpus", cl)
		}
	}
	t.Logf("classes %v; NUL inputs v2 did not call foreign: %d", seen, nulDiffer)
}

// ucf_sign, on every body v2 signs and on the marker shapes it accepts.
func TestSignMatchesV2(t *testing.T) {
	g := load(t)
	if len(g.Sign) < 10 {
		t.Fatalf("only %d sign cases", len(g.Sign))
	}
	for i, c := range g.Sign {
		in := c.In.bytes(t)
		got, err := Sign(in)
		if c.RC != 0 {
			if err == nil {
				t.Errorf("case %d %q: signed, v2 refused", i, in)
			}
			continue
		}
		if err != nil {
			t.Errorf("case %d %q: %v", i, in, err)
			continue
		}
		// v2's file is ucf_sign's output with its trailing newlines cut and
		// one added (ucf_replace: want=$(ucf_sign), then "$want"$'\n').
		want := append(bytes.TrimRight(c.Out.bytes(t), "\n"), '\n')
		if !bytes.Equal(got, want) {
			t.Errorf("case %d:\n got %q\nwant %q", i, got, want)
		}
	}
}

func TestCksumMatchesPOSIX(t *testing.T) {
	g := load(t)
	if len(g.Cksum) < 10 {
		t.Fatal("no cksum vectors")
	}
	for _, c := range g.Cksum {
		d, _ := base64.StdEncoding.DecodeString(c.In)
		if got := Sum("cksum", d); got != c.Sum {
			t.Errorf("%d bytes: got %s, v2 %s", len(d), got, c.Sum)
		}
	}
}

// The patterns and the line list are v2's own, character for character.
func TestV2PatternsAreV2s(t *testing.T) {
	g := load(t)
	for k, want := range g.Settings {
		got := v2Settings[Kind(k)]
		if Kind(k) == ComposerHome {
			got = v2Settings[Composer]
		}
		if got != want {
			t.Errorf("%s: pattern\n got %q\nwant %q", k, got, want)
		}
	}
	if len(g.Lines) != len(v2LineSums) {
		t.Fatalf("UCF_LINES has %d sums, v2 %d", len(v2LineSums), len(g.Lines))
	}
	want := make([]int, len(g.Lines))
	for i, s := range g.Lines {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		want[i] = n
	}
	sort.Ints(want)
	for i := range want {
		if uint32(want[i]) != v2LineSums[i] {
			t.Fatalf("UCF_LINES[%d] = %d, v2 %d", i, v2LineSums[i], want[i])
		}
	}
}

const signedYAML = "# Managed by ansible-supply-chain-security\nminimumReleaseAge: 2880\nignoreScripts: true\n"

// What Sign writes is ours; one byte changed anywhere, a line added or a
// trailing newline lost is not. The marker can carry v2's cksum form too.
func TestSignedFileInvariants(t *testing.T) {
	f, err := Sign([]byte(signedYAML))
	if err != nil {
		t.Fatal(err)
	}
	if Classify(PnpmYAML, f) != Ours {
		t.Fatalf("own file not ours: %q", f)
	}
	for i := range f {
		m := bytes.Clone(f)
		m[i] ^= 0x01
		if Classify(PnpmYAML, m) == Ours {
			// flipping a digit in a cutoff-free file always changes the sum,
			// and the marker no longer parses or names another sum otherwise
			t.Errorf("flip at %d still ours: %q", i, m)
		}
	}
	for _, m := range [][]byte{
		append(bytes.Clone(f), "//r/:_authToken=T\n"...),
		append(bytes.Clone(f), "# just a comment\n"...),
		f[:len(f)-1],
		bytes.ReplaceAll(f, []byte("\n"), []byte("\r\n")),
	} {
		if Classify(PnpmYAML, m) == Ours {
			t.Errorf("changed file still ours: %q", m)
		}
	}
	// The cksum form of the marker, which v2 writes where no sha256 tool exists.
	lines := strings.SplitN(string(f), "\n", 2)
	body := []byte(lines[1])
	ck := "# Managed by ansible-supply-chain-security; self-check " + Sum("cksum", body) + "\n" + lines[1]
	if Classify(PnpmYAML, []byte(ck)) != Ours {
		t.Errorf("cksum-signed file not ours: %q", ck)
	}
	md5 := "# Managed by ansible-supply-chain-security; self-check md5:0123\n" + lines[1]
	if Classify(PnpmYAML, []byte(md5)) != Foreign {
		t.Error("an unknown algorithm must not vouch for a file")
	}
}

// A cutoff advanced in place by the age-gate refresh still counts as written.
func TestAdvancedCutoffStillOurs(t *testing.T) {
	body := "; Managed by ansible-supply-chain-security\n[global]\nuploaded-prior-to = 2026-12-01T00:00:00Z\n"
	f, err := Sign([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	adv := bytes.Replace(f, []byte("2026-12-01T00:00:00Z"), []byte("2027-01-09T00:00:00.5Z"), 1)
	if Classify(Pip, adv) != Ours {
		t.Fatal("advanced cutoff not ours")
	}
	bad := bytes.Replace(f, []byte("2026-12-01T00:00:00Z"), []byte("2027-01-09"), 1)
	if Classify(Pip, bad) != Foreign {
		t.Fatal("a cutoff of another shape is a change")
	}
}

func TestWritten(t *testing.T) {
	got, err := Written(Composer, []byte("{\n  \"config\": {}\n}\n\n\n"))
	if err != nil || string(got) != "{\n  \"config\": {}\n}\n" {
		t.Fatalf("composer: %q %v", got, err)
	}
	if _, err := Written(Pip, []byte("[global]\n")); err == nil {
		t.Fatal("a body with no marker was written")
	}
	if _, err := Written(Pip, []byte("; Managed by x\n\x00\n")); err == nil {
		t.Fatal("NUL accepted")
	}
	if _, err := Written(Kind("nope"), []byte("; Managed by x\n")); err == nil {
		t.Fatal("unknown kind accepted")
	}
}

func TestEtcMarkedV2(t *testing.T) {
	for in, want := range map[string]bool{
		"; Managed by ansible-supply-chain-security\nx=1\n": true,
		"x=1\n# Managed by supply-chain-harden action\n":    true,
		"x=1\n# managed by supply-chain-harden\n":           false,
		"registry=https://r/\n":                             false,
		"":                                                  false,
		"a\x00b\nManaged by supply-chain-harden\n":          true, // grep -q matches past a NUL too
	} {
		if EtcMarkedV2([]byte(in)) != want {
			t.Errorf("%q: want %v", in, want)
		}
	}
}

// FuzzSign: whatever follows a marker, Sign's file is ours, and a line added
// to it makes it foreign; a body holding NUL is refused.
func FuzzSign(f *testing.F) {
	f.Add([]byte("minimumReleaseAge: 2880\n"))
	f.Add([]byte("exclude-newer = \"2026-12-01T00:00:00Z\"\r\n\n\n"))
	f.Add([]byte("; Managed by ansible-supply-chain-security\n"))
	f.Fuzz(func(t *testing.T, rest []byte) {
		body := append([]byte("# Managed by ansible-supply-chain-security\n"), rest...)
		w, err := Sign(body)
		if bytes.IndexByte(rest, 0) >= 0 {
			if err == nil {
				t.Fatal("NUL signed")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if c := Classify(Pip, w); c != Ours {
			t.Fatalf("signed file is %s: %q", c, w)
		}
		if c := Classify(Pip, append(bytes.Clone(w), "x=1\n"...)); c == Ours {
			t.Fatalf("a line added and still ours: %q", w)
		}
	})
}
