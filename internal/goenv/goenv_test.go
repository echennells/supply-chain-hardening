package goenv

import (
	"bytes"
	"slices"
	"testing"
)

const ours = "# Managed by supply-chain-hardening\nGOTOOLCHAIN=local\nGOSUMDB=sum.golang.org\nGOPROXY=https://proxy.golang.org,direct\nGOPRIVATE=\n"

// Decision 39: the person's keys stay, byte for byte, and only the missing
// ones are added. CONTROL: a file that sets them all, sch's own included, is
// returned unchanged; a key go would not read as the key (MEASURED) does not
// count as set.
func TestMergeKeepsTheirsAddsMissing(t *testing.T) {
	for _, c := range []struct {
		name, in string
		added    []string
	}{
		{"grokbot: only GOPROXY", "GOPROXY=https://goproxy.example.test,direct\n", []string{"GOTOOLCHAIN", "GOSUMDB", "GOPRIVATE"}},
		{"weaker value kept", "GOSUMDB=off\nGOTOOLCHAIN=auto\n", []string{"GOPROXY", "GOPRIVATE"}},
		{"no final newline", "GOPROXY=x", []string{"GOTOOLCHAIN", "GOSUMDB", "GOPRIVATE"}},
		{"empty", "", []string{"GOTOOLCHAIN", "GOSUMDB", "GOPROXY", "GOPRIVATE"}},
		{"keys go ignores", "# GOSUMDB=off\n GOTOOLCHAIN=auto\nGOPROXY =x\ngoprivate=y\n", []string{"GOTOOLCHAIN", "GOSUMDB", "GOPROXY", "GOPRIVATE"}},
		{"CONTROL all set", "GOPRIVATE=corp\nGOPROXY=p\nGOSUMDB=s\nGOTOOLCHAIN=go1.30.0\n", nil},
		{"CONTROL sch's own", ours, nil},
	} {
		got, added := Merge([]byte(c.in), []byte(ours))
		if !slices.Equal(added, c.added) {
			t.Errorf("%s: added %v; want %v", c.name, added, c.added)
		}
		if !bytes.HasPrefix(got, []byte(c.in)) {
			t.Errorf("%s: the file's own bytes changed:\n%q", c.name, got)
		}
		if len(c.added) == 0 {
			if string(got) != c.in {
				t.Errorf("%s: changed a file that sets every key: %q", c.name, got)
			}
			continue
		}
		for _, k := range c.added {
			if !slices.Contains(Keys(got), k) {
				t.Errorf("%s: %s not set after the merge: %q", c.name, k, got)
			}
		}
		// Merging again adds nothing: the result sets every key.
		if again, more := Merge(got, []byte(ours)); len(more) > 0 || !bytes.Equal(again, got) {
			t.Errorf("%s: a second merge changed it: %v", c.name, more)
		}
	}
}

func TestKeyAsGoReadsIt(t *testing.T) {
	for in, want := range map[string]string{
		"GOPROXY=x": "GOPROXY", "GOPROXY=": "GOPROXY", "GOSUMDB=off\r": "GOSUMDB",
		"# GOPROXY=x": "", " GOPROXY=x": "", "goproxy=x": "", "GOPROXY": "", "=x": "", "": "",
		"GOPROXY =x": "GOPROXY ",
	} {
		if got := Key([]byte(in)); got != want {
			t.Errorf("Key(%q) = %q; want %q", in, got, want)
		}
	}
}
