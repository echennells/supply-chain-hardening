package envfile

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
	Marker string `json:"marker"`
	Cases  []struct {
		Block   string `json:"block"`
		Name    string `json:"name"`
		In      *blob  `json:"in"`
		Ansible map[string]struct {
			OK  bool   `json:"ok"`
			Out *blob  `json:"out"`
			Msg string `json:"msg"`
		} `json:"ansible"`
	} `json:"cases"`
}

func load(t testing.TB) golden {
	t.Helper()
	b, err := os.ReadFile("testdata/v2/blockinfile.json")
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

func readBlock(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../render/testdata/v2/blobs/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// refusedOnPurpose are the corpus inputs v3 refuses, where v2's blockinfile
// writes something: a control character or a line break other than \n, which
// /etc/environment's two readers (pam_env and systemd) do not split alike, or
// bytes that are not UTF-8; and a marker that is half there, doubled, out of
// order or not exactly the marker, where blockinfile adds a second block and
// leaves the first.
var refusedOnPurpose = map[string]string{
	"begin-only":            "marker",
	"end-only":              "marker",
	"end-before-begin":      "marker",
	"two-blocks":            "marker",
	"marker-trailing-space": "marker",
	"marker-crlf":           "control",
	"ours-nonl":             "marker",
	"old-marker-other":      "marker",
	"crlf-host":             "control",
	"cr-host":               "control",
	"vt":                    "control",
	"ff":                    "control",
	"fs":                    "control",
	"nel":                   "control",
	"lsep":                  "control",
	"nul":                   "control",
	"esc":                   "control",
	"del":                   "control",
	"invalid-utf8":          "control",
}

// Every other input of the corpus, with each block, gives what
// ansible.builtin.blockinfile (tasks/shell_env.yml's task, run as the module)
// wrote under ansible-core 2.21 and 2.18, byte for byte.
func TestApplyMatchesBlockinfile(t *testing.T) {
	g := load(t)
	if g.Marker != Marker {
		t.Fatalf("v2's marker is %q", g.Marker)
	}
	if len(g.Cases) < 60 {
		t.Fatalf("only %d cases", len(g.Cases))
	}
	matched, refused := 0, 0
	names := map[string]bool{}
	for _, c := range g.Cases {
		names[c.Name] = true
		block := readBlock(t, c.Block)
		out, err := Apply(c.In.bytes(t), c.In != nil, block)
		if why, ok := refusedOnPurpose[c.Name]; ok {
			if err == nil {
				t.Errorf("%s: applied, want a refusal (%s)", c.Name, why)
			} else if strings.Contains(err.Error(), "=") {
				t.Errorf("%s: an error must name no value: %v", c.Name, err)
			}
			refused++
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		for ver, a := range c.Ansible {
			if !a.OK {
				t.Errorf("%s: ansible-core %s failed where v3 applies: %s", c.Name, ver, a.Msg)
				continue
			}
			if want := a.Out.bytes(t); !bytes.Equal(out, want) {
				t.Errorf("%s (ansible-core %s):\n got %q\nwant %q", c.Name, ver, out, want)
			}
		}
		matched++
	}
	for n := range refusedOnPurpose {
		if !names[n] {
			t.Errorf("refusal %s is not in the corpus", n)
		}
	}
	t.Logf("%d applied byte for byte as blockinfile, %d refused on purpose", matched, refused)
}

const testBlock = "NPM_CONFIG_IGNORE_SCRIPTS=true\nUV_LINK_MODE=copy"

// Applying twice changes nothing; the host's lines stay, in order; there is
// one block, and a second apply with another block replaces it in place.
func TestApplyInvariants(t *testing.T) {
	host := "PATH=\"/usr/bin\"\nLANG=C.UTF-8\n"
	one, err := Apply([]byte(host), true, []byte(testBlock))
	if err != nil {
		t.Fatal(err)
	}
	two, err := Apply(one, true, []byte(testBlock))
	if err != nil || !bytes.Equal(one, two) {
		t.Fatalf("not idempotent: %v %q", err, two)
	}
	if !bytes.HasPrefix(one, []byte(host)) || bytes.Count(one, []byte("SUPPLY CHAIN HARDENING")) != 2 {
		t.Fatalf("%q", one)
	}
	mid := append(append([]byte(nil), one...), "TZ=UTC\n"...)
	three, err := Apply(mid, true, []byte("UV_LINK_MODE=copy\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := host + "# BEGIN SUPPLY CHAIN HARDENING (managed by ansible)\nUV_LINK_MODE=copy\n# END SUPPLY CHAIN HARDENING (managed by ansible)\nTZ=UTC\n"
	if string(three) != want {
		t.Fatalf("\n got %q\nwant %q", three, want)
	}
	for _, b := range []string{"", "A=1\n\x1bB=2", "A=1\r\nB=2", "# BEGIN SUPPLY CHAIN HARDENING (managed by ansible)"} {
		if _, err := Apply([]byte(host), true, []byte(b)); err == nil {
			t.Errorf("block %q accepted", b)
		}
	}
}

// FuzzApply: whatever the file, Apply refuses or gives a file that a second
// Apply leaves as it is, with every host line kept in order and one block.
func FuzzApply(f *testing.F) {
	g := load(f)
	for _, c := range g.Cases {
		if c.In != nil {
			f.Add(c.In.bytes(f))
		}
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		out, err := Apply(in, true, []byte(testBlock))
		if err != nil {
			return
		}
		again, err := Apply(out, true, []byte(testBlock))
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("not idempotent: %v\n%q\n%q", err, out, again)
		}
		if bytes.Count(out, []byte(Environment.begin)) != 1 || bytes.Count(out, []byte(Environment.end)) != 1 {
			t.Fatalf("not one block: %q", out)
		}
		// host lines: the input's lines outside its block, in order
		host := hostLines(in)
		rest := hostLines(out)
		if strings.Join(host, "\n") != strings.Join(rest, "\n") {
			t.Fatalf("host lines changed:\n%q\n%q", host, rest)
		}
	})
}

func hostLines(b []byte) []string {
	var out []string
	if len(b) == 0 {
		return nil
	}
	in := false
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		switch {
		case l+"\n" == Environment.begin:
			in = true
		case l+"\n" == Environment.end:
			in = false
		case !in:
			out = append(out, l)
		}
	}
	return out
}
