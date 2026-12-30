package main

import (
	"bytes"
	"strings"
	"testing"
)

// There are no wrappers on Windows. Nothing may look as if there were.
func TestNoWrappersOnWindows(t *testing.T) {
	for _, args := range [][]string{{"--wrappers"}, {"--intel=sfw"}, {"--home-only", "--wrappers"}, {"--wrappers", "--intel=none"}} {
		var buf bytes.Buffer
		if f, ok := parseFlags("apply", args, &buf, true); ok || !strings.Contains(buf.String(), "not on Windows") {
			t.Errorf("%q: %v %+v %s", args, ok, f.wrappers, buf.String())
		}
	}
	var buf bytes.Buffer
	if f, ok := parseFlags("apply", []string{"--wrappers=false"}, &buf, true); !ok || f.wrappers {
		t.Errorf("--wrappers=false: %v %v %s", ok, f.wrappers, buf.String())
	}
	buf.Reset()
	if rc := cmdExec([]string{"--", "cmd"}, &buf); rc != 126 || !strings.Contains(buf.String(), "no wrappers on Windows") {
		t.Errorf("exec: %d %s", rc, buf.String())
	}
}
