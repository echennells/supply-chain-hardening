// Command mkcorpus writes the corpus of the npm differential (tests/npmini):
// ~/.npmrc inputs, and what internal/npmrc.Merge makes of each with two of
// the settings bodies v2 renders. tests/npmini/run.sh then has npm itself read
// every file (resolve.js) and assembles internal/npmrc/testdata/npm.
//
//	go run ./tests/npmini/mkcorpus -out <dir>
//
// Inputs: every input of internal/npmrc/testdata/v2/merge.json (with the body
// v2 merged it with), tests/npmini/cases.json (hand-made cases, and the
// reviewer's cases of S3C1-1/S3C1-6; with the bodies default and npm-11.2.0
// unless a case names its own), and 4000 generated from a fixed seed.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
)

type blob struct {
	S   *string `json:"s"`
	B64 *string `json:"b64"`
}

func (b *blob) bytes() []byte {
	switch {
	case b == nil:
		return nil
	case b.S != nil:
		return []byte(*b.S)
	case b.B64 != nil:
		d, err := base64.StdEncoding.DecodeString(*b.B64)
		if err != nil {
			panic(err)
		}
		return d
	}
	panic("empty blob")
}

// Input is one ~/.npmrc of the corpus.
type Input struct {
	Name   string   `json:"name"`
	B64    string   `json:"b64"`
	Bodies []string `json:"bodies"`
}

// Output is Merge's result for an input and a body.
type Output struct {
	In      int      `json:"in"`
	Body    string   `json:"body"`
	SHA256  string   `json:"sha256,omitempty"`
	Err     string   `json:"err,omitempty"`
	Notes   []string `json:"notes,omitempty"`
	Removed []string `json:"removed,omitempty"`
}

type file struct {
	ID  string `json:"id"`
	B64 string `json:"b64"`
}

func main() {
	out := flag.String("out", "", "directory to write corpus.json and files.json to")
	root := flag.String("root", ".", "the repository")
	n := flag.Int("random", 4000, "generated inputs")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "-out is required")
		os.Exit(2)
	}
	var g struct {
		Bodies map[string]*blob `json:"bodies"`
		Cases  []struct {
			Name string `json:"name"`
			Body string `json:"body"`
			In   *blob  `json:"in"`
		} `json:"cases"`
	}
	read(filepath.Join(*root, "internal/npmrc/testdata/v2/merge.json"), &g)
	var hand []struct {
		Name   string   `json:"name"`
		S      string   `json:"s"`
		B64    string   `json:"b64"`
		Bodies []string `json:"bodies"`
	}
	read(filepath.Join(*root, "tests/npmini/cases.json"), &hand)

	bodies := map[string][]byte{}
	for k, b := range g.Bodies {
		bodies[k] = b.bytes()
	}
	both := []string{"default", "npm-11.2.0"}
	var ins []Input
	seen := map[string]int{}
	add := func(name string, data []byte, bs ...string) {
		k := string(data)
		if i, ok := seen[k]; ok {
			for _, b := range bs {
				if !contains(ins[i].Bodies, b) {
					ins[i].Bodies = append(ins[i].Bodies, b)
				}
			}
			return
		}
		seen[k] = len(ins)
		ins = append(ins, Input{Name: name, B64: base64.StdEncoding.EncodeToString(data), Bodies: append([]string(nil), bs...)})
	}
	for _, h := range hand {
		data := []byte(h.S)
		if h.B64 != "" {
			d, err := base64.StdEncoding.DecodeString(h.B64)
			if err != nil {
				panic(err)
			}
			data = d
		}
		bs := both
		if h.Bodies != nil {
			bs = h.Bodies
		}
		add("hand:"+h.Name, data, bs...)
	}
	for _, c := range g.Cases {
		if c.In != nil {
			add("v2:"+c.Name, c.In.bytes(), c.Body)
		}
	}
	r := rand.New(rand.NewPCG(20261203, 1))
	for i := 0; i < *n; i++ {
		add(fmt.Sprintf("gen:%05d", i), generate(r), both...)
	}

	var outs []Output
	var files []file
	names := make([]string, 0, len(bodies))
	for name := range bodies {
		names = append(names, name)
	}
	sort.Strings(names) // a reproducible file: the same bytes on every run
	for _, name := range names {
		res, err := npmrc.Merge(nil, false, bodies[name])
		if err != nil {
			panic(err)
		}
		files = append(files, file{"block:" + name, base64.StdEncoding.EncodeToString(res.Content[:res.BlockLen])})
	}
	for i, in := range ins {
		data, _ := base64.StdEncoding.DecodeString(in.B64)
		files = append(files, file{fmt.Sprintf("in:%d", i), in.B64})
		for _, b := range in.Bodies {
			res, err := npmrc.Merge(data, true, bodies[b])
			o := Output{In: i, Body: b, Notes: res.Notes, Removed: res.Removed}
			if err != nil {
				o.Err = err.Error()
			} else {
				h := sha256.Sum256(res.Content)
				o.SHA256 = hex.EncodeToString(h[:])
				files = append(files, file{fmt.Sprintf("out:%d:%s", i, b), base64.StdEncoding.EncodeToString(res.Content)})
			}
			outs = append(outs, o)
		}
	}
	write(filepath.Join(*out, "corpus.json"), map[string]any{"inputs": ins, "outputs": outs})
	write(filepath.Join(*out, "files.json"), files)
	fmt.Printf("%d inputs, %d merges, %d files for npm\n", len(ins), len(outs), len(files))
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func read(p string, v any) {
	b, err := os.ReadFile(p)
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		panic(fmt.Sprintf("%s: %v", p, err))
	}
}

func write(p string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		panic(err)
	}
}

// The generator: lines built from the spellings npm's ini reader treats
// specially (sections, dotted names, quotes, JSON escapes, ${VAR}, Unicode
// spaces, inline comments, carriage returns), around the block's keys.
var (
	gKeys   = []string{"ignore-scripts", "audit", "save-exact", "fund", "update-notifier", "min-release-age", "allow-git", "before", "registry", "//r/:_authToken", "min-release-age-exclude", "ignore-scripts-x", "x"}
	gSpaces = []string{" ", "\t", "\v", "\f", "\u00a0", "\u2005", "\u3000", "\ufeff", "\u2028", "\u0085", "\u180e", ""}
	gVals   = []string{"true", "false", "null", `"null"`, `'null'`, `'{}'`, `'{"a":1}'`, `'[1]'`, "all", "none", "0", "1", "365", `"x"`, "", "T", `"true"`, `'false'`, " true ", "true ;c", "nul\\l"}
)

func pick[T any](r *rand.Rand, l []T) T { return l[r.IntN(len(l))] }

func jsonEscape(r *rand.Rand, s string) string {
	var b strings.Builder
	for _, c := range s {
		if r.IntN(4) == 0 {
			fmt.Fprintf(&b, `\u%04x`, c)
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}

func genKey(r *rand.Rand) string {
	k := pick(r, gKeys)
	switch r.IntN(14) {
	case 0:
		k += ".x"
	case 1:
		k += ".x.y"
	case 2:
		k += `\.x`
	case 3:
		k = "__proto__." + k + ".x"
	case 4:
		k += "${X?}"
	case 5:
		k = "${X}" + k[min(3, len(k)):]
	case 6:
		k += "[]"
	case 7:
		k = strings.ToUpper(k[:1]) + k[1:]
	case 8:
		k += ";c"
	}
	switch r.IntN(9) {
	case 0:
		k = `"` + jsonEscape(r, k) + `"`
	case 1:
		k = `'` + k + `'`
	case 2:
		k = `'"` + k + `"'`
	case 3:
		k = `'["` + k + `"]'`
	}
	return pick(r, gSpaces[:5]) + k + pick(r, gSpaces)
}

func genLine(r *rand.Rand) string {
	switch r.IntN(12) {
	case 0:
		name := pick(r, gKeys)
		switch r.IntN(5) {
		case 0:
			name += ".x"
		case 1:
			name = `"` + jsonEscape(r, name+".x") + `"`
		case 2:
			name += `\.x`
		case 3:
			name = "__proto__." + name + ".y"
		}
		lead := ""
		if r.IntN(6) == 0 {
			lead = " "
		}
		return lead + "[" + name + "]" + pick(r, gSpaces) + pick(r, gSpaces)
	case 1:
		return pick(r, []string{"; c", "# c", "  ;c", "\u2005#c", ""})
	case 2:
		return genKey(r)
	}
	sep := pick(r, []string{"=", " = ", "=\u2005", "==", "\t=\t"})
	return genKey(r) + sep + pick(r, gVals) + pick(r, gSpaces)
}

func generate(r *rand.Rand) []byte {
	var b strings.Builder
	if r.IntN(10) == 0 {
		b.WriteString("\ufeff")
	}
	for i, n := 0, 1+r.IntN(7); i < n; i++ {
		b.WriteString(genLine(r))
		b.WriteString(pick(r, []string{"\n", "\n", "\n", "\r\n", "\r", "\n\n"}))
	}
	return []byte(b.String())
}
