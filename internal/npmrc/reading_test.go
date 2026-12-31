package npmrc

import (
	"strings"
	"testing"
)

// What npm reads (MEASURED, npm 11.21.3).
func TestScriptSettingAsNpmReadsIt(t *testing.T) {
	for in, want := range map[string]bool{
		"ignore-scripts=FALSE": true, "ignore-scripts=NULL": true, "ignore-scripts=": true, "ignore-scripts": true, "ignore-scripts=no": true,
		"ignore-scripts=false": false, "ignore-scripts=null": false, "ignore-scripts=0": false,
		"IGNORE-SCRIPTS=true": false, "ignore_scripts=true": false, "ignoreScripts=true": false, "no-ignore-scripts=true": false,
		"ignore-scripts=true\nIGNORE-SCRIPTS=false": true, "ignore-scripts=true\nignoreScripts=false": true,
	} {
		if v, _ := EffectiveIgnoreScripts([]byte(in + "\n")); v != want {
			t.Errorf("%q: sch reads %v, npm %v", in, v, want)
		}
	}
}

// Of two lines npm takes the last one, so a person whose last line lets scripts run
// keeps no older line that stops them.
func TestLastScriptSettingCounts(t *testing.T) {
	block := []byte("; Managed by x\nignore-scripts=false\naudit=true\n")
	for in, blocks := range map[string]bool{
		"ignore-scripts=true\nignore-scripts=false\n":              false,
		"ignore-scripts=true\ncolor=false\nignore-scripts=0\n":     false,
		"ignore-scripts=false\nignore-scripts=true\n":              true,
		"ignore-scripts=true\nignore-scripts=no\n":                 true,
		"ignore-scripts=true\ncolor=false\nignore-scripts=FALSE\n": true,
	} {
		res, err := MergeWithOptions([]byte(in), true, block, Options{RemoveBefore: true, KeepOwnScriptBlock: true, WarnWildcardExclude: true})
		if err != nil {
			t.Fatal(err)
		}
		if after, _ := EffectiveIgnoreScripts(res.Content); after != blocks {
			t.Errorf("%q: blocks %v after apply, want %v: %q", in, after, blocks, strings.TrimSpace(string(res.Content)))
		}
	}
}
