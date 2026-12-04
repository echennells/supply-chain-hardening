package npmrc

// The npm differential (tests/npmini): what npm 10.9.9, 11.21.3 and 12.2.3
// themselves read from every file of the corpus, in testdata/npm. The tests
// here hold Merge's output to npm's reading, and the independent model of
// npmmodel_test.go to npm's reading, so that FuzzMerge can rely on the model.

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const regenerate = "regenerate the npm differential: tests/npmini/run.sh <scratch-dir> on a host with podman, then copy <scratch-dir>/resolve.json.gz to internal/npmrc/testdata/npm/"

type npmRead struct {
	Vals      map[string]string `json:"vals"`
	Flat      map[string]string `json:"flat"`
	FlatError string            `json:"flatError,omitempty"`
	Error     string            `json:"error"`
}

type npmEnvs struct {
	A npmRead  `json:"a"`
	B *npmRead `json:"b"`
}

type npmGolden struct {
	Npm []struct {
		Version string `json:"version"`
		Ini     string `json:"ini"`
		Config  string `json:"config"`
	} `json:"npm"`
	Inputs []struct {
		Name   string   `json:"name"`
		B64    string   `json:"b64"`
		Bodies []string `json:"bodies"`
	} `json:"inputs"`
	Outputs []struct {
		In      int      `json:"in"`
		Body    string   `json:"body"`
		SHA256  string   `json:"sha256"`
		Err     string   `json:"err"`
		Notes   []string `json:"notes"`
		Removed []string `json:"removed"`
	} `json:"outputs"`
	// Results: per file id ("block:<body>", "in:<n>", "out:<n>:<body>"), per
	// npm version, or "all" when the three read the file alike.
	Results map[string]map[string]npmEnvs `json:"results"`

	in     [][]byte
	bodies map[string][]byte
}

var (
	npmOnce sync.Once
	npmG    *npmGolden
	npmErr  error
)

func loadNpm(t testing.TB) *npmGolden {
	t.Helper()
	npmOnce.Do(func() {
		f, err := os.Open("testdata/npm/resolve.json.gz")
		if err != nil {
			npmErr = err
			return
		}
		defer f.Close()
		z, err := gzip.NewReader(f)
		if err != nil {
			npmErr = err
			return
		}
		b, err := io.ReadAll(z)
		if err != nil {
			npmErr = err
			return
		}
		var g npmGolden
		if err := json.Unmarshal(b, &g); err != nil {
			npmErr = err
			return
		}
		for _, in := range g.Inputs {
			d, err := base64.StdEncoding.DecodeString(in.B64)
			if err != nil {
				npmErr = err
				return
			}
			g.in = append(g.in, d)
		}
		npmG = &g
	})
	if npmErr != nil {
		t.Fatal(npmErr)
	}
	if npmG.bodies == nil {
		v2 := load(t)
		npmG.bodies = map[string][]byte{}
		for k, b := range v2.Bodies {
			npmG.bodies[k] = b.bytes(t)
		}
	}
	return npmG
}

func (g *npmGolden) read(id, version string) (npmEnvs, bool) {
	r := g.Results[id]
	if x, ok := r["all"]; ok {
		return x, true
	}
	x, ok := r[version]
	return x, ok
}

func npmMajor(version string) int {
	n, _ := strconv.Atoi(strings.SplitN(version, ".", 2)[0])
	return n
}

func (g *npmGolden) block(t testing.TB, body string) []byte {
	r, err := Merge(nil, false, g.bodies[body])
	if err != nil {
		t.Fatal(err)
	}
	return r.Content[:r.BlockLen]
}

// TestNpmGoldenIsCurrent: the outputs npm read are Merge's outputs now.
func TestNpmGoldenIsCurrent(t *testing.T) {
	g := loadNpm(t)
	if len(g.Npm) != 3 || len(g.Outputs) == 0 {
		t.Fatalf("npm differential: %d npm versions, %d outputs", len(g.Npm), len(g.Outputs))
	}
	bad := 0
	for _, o := range g.Outputs {
		r, err := Merge(g.in[o.In], true, g.bodies[o.Body])
		sum, e := "", ""
		if err != nil {
			e = err.Error()
		} else {
			h := sha256.Sum256(r.Content)
			sum = hex.EncodeToString(h[:])
		}
		if sum != o.SHA256 || e != o.Err || !reflect.DeepEqual(r.Notes, o.Notes) || !reflect.DeepEqual(r.Removed, o.Removed) {
			if bad++; bad <= 5 {
				t.Errorf("%s with %s: Merge's result is not the one npm read (%v)", g.Inputs[o.In].Name, o.Body, r.Notes)
			}
		}
	}
	if bad > 0 {
		t.Fatalf("%d of %d merges changed: %s", bad, len(g.Outputs), regenerate)
	}
}

// envA and envB are resolve.js's two environments: HOME only, and also every
// name the file references as ${NAME} set to "". A name JavaScript finds on
// Object.prototype (constructor, toString, ...) is "set" in a plain object.
func envA(name string) (string, bool) {
	if name == "HOME" {
		return "/tmp/npmini-home", true
	}
	if objectProto[name] {
		return "function", true
	}
	return "", false
}

var objectProto = map[string]bool{"constructor": true, "__defineGetter__": true, "__defineSetter__": true, "hasOwnProperty": true,
	"__lookupGetter__": true, "__lookupSetter__": true, "isPrototypeOf": true, "propertyIsEnumerable": true, "toString": true,
	"valueOf": true, "__proto__": true, "toLocaleString": true}

func envB(names map[string]bool) func(string) (string, bool) {
	return func(name string) (string, bool) {
		if names[name] {
			return "", true
		}
		return envA(name)
	}
}

// modelRead: the model's reading. Error is "throws" when ini's decode throws,
// which makes npm's Config.load() throw (#loadFile catches only readFile's
// errors), so npm does not run.
func modelRead(data []byte, major int, env func(string) (string, bool)) npmRead {
	vals, ok := npmUser(data, major, env)
	if !ok {
		return npmRead{Vals: map[string]string{}, Error: "throws"}
	}
	return npmRead{Vals: vals}
}

// npm12PrefixArray is the one way npm fails to load a file that the model
// does not model: npm 12 resolves prefix as a path, and an array
// (prefix[]=...) makes path.resolve throw. npm does not run then either.
const npm12PrefixArray = `The "paths[0]" argument must be of type string. Received an instance of Array`

// sameReading: the model's reading m agrees with npm's n.
func sameReading(m, n npmRead, version string) bool {
	if len(m.Vals) == 0 && len(n.Vals) == 0 {
		m.Vals, n.Vals = nil, nil
	}
	if !reflect.DeepEqual(m.Vals, n.Vals) {
		return false
	}
	switch {
	case m.Error != "":
		return n.Error != "" && !strings.HasPrefix(n.Error, "load:")
	case n.Error == "":
		return true
	}
	return npmMajor(version) == 12 && n.Error == npm12PrefixArray
}

// TestNpmModelMatchesNpm: the model reads every file of the corpus as each
// npm version does, in both environments.
func TestNpmModelMatchesNpm(t *testing.T) {
	g := loadNpm(t)
	type file struct {
		id   string
		data []byte
	}
	var files []file
	for name := range g.bodies {
		if _, ok := g.Results["block:"+name]; ok {
			files = append(files, file{"block:" + name, g.block(t, name)})
		}
	}
	for i, d := range g.in {
		files = append(files, file{fmt.Sprintf("in:%d", i), d})
	}
	for _, o := range g.Outputs {
		if o.Err == "" {
			r, _ := Merge(g.in[o.In], true, g.bodies[o.Body])
			files = append(files, file{fmt.Sprintf("out:%d:%s", o.In, o.Body), r.Content})
		}
	}
	if len(files) != len(g.Results) {
		t.Fatalf("%d files, %d results: %s", len(files), len(g.Results), regenerate)
	}
	checked, bad := 0, 0
	for _, f := range files {
		for _, v := range g.Npm {
			want, ok := g.read(f.id, v.Version)
			if !ok {
				t.Fatalf("%s: no result for npm %s", f.id, v.Version)
			}
			names := envNames(whatwgUTF8(f.data))
			got := npmEnvs{A: modelRead(f.data, npmMajor(v.Version), envA)}
			ok = sameReading(got.A, want.A, v.Version)
			if len(names) > 0 {
				b := modelRead(f.data, npmMajor(v.Version), envB(names))
				got.B = &b
				ok = ok && want.B != nil && sameReading(b, *want.B, v.Version)
			} else {
				ok = ok && want.B == nil
			}
			checked++
			if !ok {
				if bad++; bad <= 20 {
					gb, _ := json.Marshal(got)
					wb, _ := json.Marshal(want)
					t.Errorf("%s, npm %s: %q\nnpm   %s\nmodel %s", f.id, v.Version, f.data, wb, gb)
				}
			}
		}
	}
	if bad > 0 {
		t.Fatalf("the model disagrees with npm on %d of %d readings", bad, checked)
	}
	t.Logf("the model agrees with npm on all %d readings (%d files, npm %s, %s, %s)", checked, len(files), g.Npm[0].Version, g.Npm[1].Version, g.Npm[2].Version)
}

// TestMergeOutputsInNpm: npm, reading each of Merge's outputs, gets the
// block's value for every one of the block's keys (a stricter min-release-age
// kept with its note excepted), in both environments, and can load the file.
// Where flat.before differs from the block's (npm 11/12 flatten user "before"
// over min-release-age), an unsure note must name "before" (unless a stricter
// min-release-age shifted it with no own "before"). Flat ignoreExtension must
// also match the block (unless noted; npm 12 ignore-extension user overrides
// are DECISION FOR ERIC S3C1R2-5, and minReleaseAgeExclude is recorded for
// visibility, DECISION FOR ERIC S3C1R2-9). And no top-level key of an output
// may become one of the block's keys (or "before", unnoted) in another env.
func TestMergeOutputsInNpm(t *testing.T) {
	g := loadNpm(t)
	var bad []string
	silent := 0
	outs := 0
	mraExcludeDiffs := 0
	ignExtDiffs := 0
	for _, o := range g.Outputs {
		if o.Err != "" {
			continue
		}
		outs++
		id := fmt.Sprintf("out:%d:%s", o.In, o.Body)
		r, _ := Merge(g.in[o.In], true, g.bodies[o.Body])
		names := envNames(whatwgUTF8(r.Content))
		stricter := hasNote(Result{Notes: o.Notes}, "stricter min-release-age")
		beforeNoted := hasBeforeNote(o.Notes)
		var why []string
		for _, v := range g.Npm {
			blk, _ := g.read("block:"+o.Body, v.Version)
			got, _ := g.read(id, v.Version)
			in, _ := g.read(fmt.Sprintf("in:%d", o.In), v.Version)
			_, hasMRA := blk.A.Vals["min-release-age"]
			type envPair struct {
				read   *npmRead
				lookup func(string) (string, bool)
			}
			for _, ep := range []envPair{{&got.A, envA}, {got.B, envB(names)}} {
				env := ep.read
				if env == nil {
					continue
				}
				if env.Error != "" {
					// npm does not run: no setting of the block's is defeated.
					// That is Merge's doing only if npm runs with the input.
					if in.A.Error == "" && (in.B == nil || in.B.Error == "") {
						why = append(why, fmt.Sprintf("npm %s fails to load it (%s), and not the input", v.Version, env.Error))
					}
					continue
				}
				for _, k := range sortedKeys(blk.A.Vals) {
					if k == "min-release-age" && stricter {
						continue
					}
					if env.Vals[k] != blk.A.Vals[k] {
						why = append(why, fmt.Sprintf("npm %s reads %s=%s, the block has %s", v.Version, k, env.Vals[k], blk.A.Vals[k]))
					}
				}
				if env.FlatError != "" {
					// npm refuses to run (fail-closed). Moving a leading BOM to
					// byte 0 (v2 behavior) can turn a first-line \ufeff[sec] for
					// a non-block key into a real [sec] that npm fails to flatten;
					// verify the first line of the kept tail is actually that
					// unmasked [section] for a non-block key (S3C1R3-4).
					if in.A.Error == "" && in.A.FlatError == "" && (in.B == nil || (in.B.Error == "" && in.B.FlatError == "")) &&
						!bomUnmasksNonBlockSection(g.in[o.In], r.Content[r.BlockLen:], blk.A.Vals) {
						why = append(why, fmt.Sprintf("npm %s fails to flatten it (%s), and not the input", v.Version, env.FlatError))
					}
					continue
				}
				if hasMRA && env.Flat["before"] != blk.A.Flat["before"] {
					if !beforeNoted && !(stricter && !npmHasBefore(r.Content, npmMajor(v.Version), ep.lookup)) {
						why = append(why, fmt.Sprintf("npm %s flat.before=%s, the block has %s (no before note)", v.Version, env.Flat["before"], blk.A.Flat["before"]))
					}
				}
				if blk.A.Flat["ignoreExtension"] != "" && env.Flat["ignoreExtension"] != blk.A.Flat["ignoreExtension"] && !anyUnsure(o.Notes) {
					// S3C1R2-5 / S3C1R3-4: user ignore-extension overrides stay at v2
					// parity pending Eric's Checkpoint 2 decision; any other drift in
					// ignoreExtension (without own ignore-extension) still fails.
					if npmHasKey(r.Content, "ignore-extension", npmMajor(v.Version), ep.lookup) {
						ignExtDiffs++
					} else {
						why = append(why, fmt.Sprintf("npm %s flat.ignoreExtension=%s, the block has %s", v.Version, env.Flat["ignoreExtension"], blk.A.Flat["ignoreExtension"]))
					}
				}
				if env.Flat["minReleaseAgeExclude"] != blk.A.Flat["minReleaseAgeExclude"] {
					mraExcludeDiffs++
				}
			}
		}
		blk, _ := g.read("block:"+o.Body, g.Npm[len(g.Npm)-1].Version)
		_, hasMRA := blk.A.Vals["min-release-age"]
		for _, k := range topKeys(r.Content) {
			for _, m := range mayBecome(k) {
				if _, ok := blk.A.Vals[m]; ok {
					why = append(why, fmt.Sprintf("its key %q may become %s", k, m))
				}
			}
			if hasMRA && mayBecomeBefore(k) && !beforeNoted {
				why = append(why, fmt.Sprintf("its key %q may become before (no before note)", k))
			}
		}
		if len(why) > 0 {
			if !anyUnsure(o.Notes) {
				silent++
			}
			bad = append(bad, fmt.Sprintf("%s with %s (notes %q): %s", g.Inputs[o.In].Name, o.Body, o.Notes, strings.Join(dedup(why), "; ")))
		}
	}
	for i, b := range bad {
		if i < 40 || testing.Verbose() {
			t.Error(b)
		}
	}
	if len(bad) > 0 {
		t.Fatalf("%d of %d outputs leave npm with another value for a block key or unnoted flat.before (%d of them with no \"unsure\" note)", len(bad), outs, silent)
	}
	t.Logf("all %d outputs give the block's values (and noted flat.before) in npm %s, %s and %s (%d minReleaseAgeExclude, %d ignoreExtension diffs kept per v2 policy)", outs, g.Npm[0].Version, g.Npm[1].Version, g.Npm[2].Version, mraExcludeDiffs, ignExtDiffs)
}

func npmHasKey(text []byte, target string, major int, lookup func(string) (string, bool)) bool {
	out, bad := iniDecode(whatwgUTF8(text))
	if bad {
		return false
	}
	for _, k := range out.obj.order() {
		if envReplaceJS(k, lookup, major) == target {
			return true
		}
	}
	return false
}

// bomUnmasksNonBlockSection reports whether in starts with a UTF-8 BOM
// immediately followed by a [section] line that Merge kept at the start of
// kept, and ini decodes that line as a non-block top-level object (e.g.
// min-release-age or min-release-age-exclude, whose flatten() throws on {}).
func bomUnmasksNonBlockSection(in, kept []byte, blockVals map[string]string) bool {
	if !bytes.HasPrefix(in, []byte(bom+"[")) {
		return false
	}
	rest := in[len(bom):]
	end := bytes.IndexAny(rest, "\r\n")
	first := rest
	if end >= 0 {
		first = rest[:end]
	}
	if len(first) == 0 || !bytes.HasPrefix(kept, first) {
		return false
	}
	out, bad := iniDecode(whatwgUTF8(first))
	if bad || len(out.obj.order()) != 1 {
		return false
	}
	k := out.obj.order()[0]
	_, isBlock := blockVals[k]
	return !isBlock && out.get(k).kind == jObj
}

func hasBeforeNote(notes []string) bool {
	for _, n := range notes {
		if strings.HasPrefix(n, "unsure line ") && strings.Contains(n, "before") {
			return true
		}
	}
	return false
}

func anyUnsure(notes []string) bool {
	for _, n := range notes {
		if strings.HasPrefix(n, "unsure ") {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]string) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func dedup(l []string) []string {
	var out []string
	for _, x := range l {
		if !containsStr(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// TestMergeOutputsInModel: inModel holds for every input of the corpus with
// every body: what FuzzMerge checks, over the differential's inputs (which
// TestMergeOutputsInNpm holds to npm itself) and v2's.
func TestMergeOutputsInModel(t *testing.T) {
	g := loadNpm(t)
	bad, n := 0, 0
	for i, in := range g.in {
		for _, body := range g.Inputs[i].Bodies {
			r, err := Merge(in, true, g.bodies[body])
			if err != nil {
				continue
			}
			n++
			if why := inModel(in, g.bodies[body], r); len(why) > 0 {
				if bad++; bad <= 40 || testing.Verbose() {
					t.Errorf("%s with %s (notes %q): %s\nin %q", g.Inputs[i].Name, body, r.Notes, strings.Join(why, "; "), in)
				}
			}
		}
	}
	if bad > 0 {
		t.Fatalf("%d of %d merges break the invariant", bad, n)
	}
	t.Logf("%d merges hold the invariant", n)
}
