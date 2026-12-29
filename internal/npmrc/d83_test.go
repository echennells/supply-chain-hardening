package npmrc

import (
	"slices"
	"strings"
	"testing"
)

// Decision 83: a person's own block of every install script stays and wins,
// whatever sch's settings say now, so it is there when a later apply leaves
// the scripts to the project's approvals. If npm blocked them all and now does
// not, the apply says so.
func TestD83_OwnScriptBlock(t *testing.T) {
	const approves = "; Managed by ansible-supply-chain-security\nignore-scripts=false\nmin-release-age=2\n"
	const blocks = "; Managed by ansible-supply-chain-security\nignore-scripts=true\nmin-release-age=2\n"
	merge := func(in, settings string) Result {
		t.Helper()
		r, err := MergeWithOptions([]byte(in), in != "", []byte(settings), Options{RemoveBefore: true, KeepOwnScriptBlock: true})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	last := func(r Result) string { // npm takes the last line
		v := ""
		for l := range strings.Lines(string(r.Content)) {
			if k, x, ok := strings.Cut(l, "="); strings.Trim(strings.TrimSpace(k), `"`) == "ignore-scripts" {
				v = strings.Trim(strings.TrimSpace(x), `"`)
				if !ok {
					v = "true"
				}
			}
		}
		return v
	}
	for _, line := range []string{"ignore-scripts=true", "ignore-scripts = true", "ignore-scripts", `"ignore-scripts"="true"`, "ignore-scripts=1", "ignore-scripts=yes", "ignore-scripts=TRUE"} {
		in := "registry=https://r.example/\n" + line + "\n"
		for _, way := range [][]string{{approves, approves}, {blocks, approves}, {blocks, blocks, approves}, {approves, blocks, approves}} {
			r := Result{Content: []byte(in)}
			for _, s := range way {
				r = merge(string(r.Content), s)
			}
			if !strings.HasSuffix(string(r.Content), "\n"+line+"\n") || r.Copy || !slices.Contains(r.Notes, KeptScriptBlock) || slices.Contains(r.Notes, NowApproves) {
				t.Errorf("%s: %q %q", line, r.Notes, r.Content)
			}
			if again := merge(string(r.Content), approves); !again.Unchanged {
				t.Errorf("%s: the next apply changes it: %q", line, again.Content)
			}
		}
		if r := merge(in, blocks); len(r.Notes) > 0 || !strings.Contains(string(r.Content), line) {
			t.Errorf("%s, sch blocks them too: %q", line, r.Notes)
		}
	}
	edited := strings.Replace(string(merge("", blocks).Content), "min-release-age=2", "min-release-age=0", 1)
	if r := merge(edited+"ignore-scripts=true\n", approves); last(r) != "true" {
		t.Errorf("below a block that somebody edited: %q", r.Content)
	}
	for name, c := range map[string]struct {
		in   string
		note bool
	}{
		"an own false":           {"ignore-scripts=false\n", false},
		"an own 0":               {"ignore-scripts=0\n", false},
		"sch's earlier block":    {string(merge("", blocks).Content), true},
		"that block, edited":     {edited, true},
		"a file of an old sch":   {blocks, true},
		"sch's block as it is":   {string(merge("", approves).Content), false},
		"a file without a block": {"fund=true\n", false},
	} {
		if r := merge(c.in, approves); last(r) != "false" || slices.Contains(r.Notes, KeptScriptBlock) || slices.Contains(r.Notes, NowApproves) != c.note {
			t.Errorf("CONTROL, %s: %q %q", name, r.Notes, r.Content)
		}
	}
	if r, err := MergeWithOptions([]byte("ignore-scripts=true\n"), true, []byte(blocks), Options{}); err != nil || strings.Count(string(r.Content), "ignore-scripts") != 1 {
		t.Errorf("CONTROL, without the option, as v2: %q %v", r.Content, err)
	}

	// npm writes one line for the two and no comments, and the record knows
	// that the line is the person's too.
	for _, own := range []string{"", "ignore-scripts=true\n", "ignore-scripts=1\n"} {
		r := merge("fund=true\n"+own, blocks)
		wrote := Wrote([]byte(blocks), r.Content, r.BlockLen)
		folded := "ignore-scripts=true\nmin-release-age=2\nfund=true\n"
		rest, missing, _ := Unmarked([]byte(folded), []byte(approves), wrote)
		if len(missing) != 0 {
			t.Errorf("own %q: missing %q", own, missing)
		}
		if got := last(merge(string(rest), approves)); (got == "true") != (own != "") {
			t.Errorf("own %q: npm reads %q after its rewriting", own, got)
		}
	}
	for in, want := range map[string]bool{
		"ignore-scripts=true\n": true, "ignore-scripts=1\r\n": true, "fund=true\n": false, "": false, "ignore-scripts=false\n": false,
		string(merge("", blocks).Content): false, string(merge("ignore-scripts=true\n", blocks).Content): true,
		string(merge("ignore-scripts=true\n", approves).Content): true, blocks: false, "# mine\n" + blocks: false,
	} {
		if got, again := OwnBlock([]byte(in)); got != want || again {
			t.Errorf("OwnBlock(%q) = %v, %v", in, got, again)
		}
	}
	const all = "ignore-scripts=true\naudit=true\nsave-exact=true\nfund=false\nupdate-notifier=false\nmin-release-age=2\n"
	const rc = "registry=https://r.example/\nminimum-release-age=2880\nminimum-release-age-strict=true\nverify-store-integrity=true\nignore-scripts=true\n"
	if own, again := OwnBlock([]byte("; Managed by ansible-supply-chain-security; self-check sha256:0\n" + rc)); own || again {
		t.Errorf("sch's rc as it is: %v, %v", own, again)
	}
	for in, want := range map[string]bool{all: true, "registry=https://r.example/\r\n" + strings.ReplaceAll(all, "\n", "\r\n"): true, rc: true,
		strings.Replace(all, "audit=true", "audit=false", 1): true, "; mine\nignore-scripts=true\naudit=true\nfund=false\nsave-exact=true\n": false, "; Managed by Puppet, do not edit\nignore-scripts=true\n": false,
		"; Managed by chezmoi\nignore-scripts=true\n": false, string(merge("", blocks).Content) + all: false} {
		if own, again := OwnBlock([]byte(in)); again != want || own == want {
			t.Errorf("OwnBlock(%q) = %v, %v", in, own, again)
		}
	}
	rest, missing, _ := Unmarked([]byte("ignore-scripts=true\nmin-release-age=2\nfund=true\n"), []byte(approves), Lines([]byte(approves)))
	if len(missing) != 0 || string(rest) != "ignore-scripts=true\nfund=true\n" {
		t.Errorf("after npm config set: missing %q, rest %q", missing, rest)
	}
	if rest, missing, _ = Unmarked([]byte("ignore-scripts=true\nmin-release-age=2\n"), []byte(approves), Lines([]byte(blocks))); len(missing) != 0 || string(rest) != "" {
		t.Errorf("CONTROL, the line is sch's: missing %q, rest %q", missing, rest)
	}
}
