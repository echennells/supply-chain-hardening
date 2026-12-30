//go:build linux || darwin

package main

import (
	"bytes"
	"os"
	"testing"
)

func TestPersonalWrapperFlags(t *testing.T) {
	user := os.Geteuid() != 0
	for _, tc := range []struct {
		args                      []string
		valid, enabled, automatic bool
	}{
		{nil, true, false, false},
		{[]string{"--agent-host"}, true, user, user},
		{[]string{"--agent-host", "--intel=none"}, user, user, user},
		{[]string{"--agent-host", "--wrappers=false"}, true, false, false},
		{[]string{"--wrappers=false", "--agent-host"}, true, false, false},
		{[]string{"--agent-host", "--wrappers"}, user, user, false},
		{[]string{"--home-only", "--wrappers"}, user, user, false},
		{[]string{"--agent-host", "--intel=sfw"}, user, user, false},
		{[]string{"--intel=sfw"}, user, user, false},
		{[]string{"--agent-host", "--intel=sfw", "--wrappers=false"}, false, false, false},
		{[]string{"--wrappers=false", "--intel=sfw"}, false, false, false},
		{[]string{"--intel=unknown"}, false, false, false},
		{[]string{"--wrappers", "--plan=-"}, false, false, false},
		{[]string{"--agent-host", "--home-only"}, false, false, false},
	} {
		for _, name := range []string{"apply", "preflight"} {
			var buf bytes.Buffer
			f, ok := parseFlags(name, tc.args, &buf, name == "apply")
			if f.opts.Wrappers || ok != tc.valid || ok && (f.wrappers != tc.enabled || f.autoWrappers != tc.automatic) {
				t.Errorf("%s %q: valid=%v wrappers=%v auto=%v root=%v: %s", name, tc.args, ok, f.wrappers, f.autoWrappers, f.opts.Wrappers, buf.String())
			}
		}
	}
}

func TestExecRequiresCommandAndOrdinaryAccount(t *testing.T) {
	for _, args := range [][]string{nil, {"cargo"}, {"--"}, {"--", ""}} {
		var buf bytes.Buffer
		if rc := cmdExec(args, &buf); rc != 2 || buf.Len() == 0 {
			t.Errorf("exec %q: %d %s", args, rc, buf.String())
		}
	}
	if os.Geteuid() == 0 {
		var buf bytes.Buffer
		if rc := cmdExec([]string{"--", "sch"}, &buf); rc != 126 || !bytes.Contains(buf.Bytes(), []byte("never as root")) {
			t.Errorf("exec as root: %d %s", rc, buf.String())
		}
	}
}
