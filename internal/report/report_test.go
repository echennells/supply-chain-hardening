package report

import (
	"bytes"
	"strings"
	"testing"
)

// I7: nothing but printable ASCII reaches a line; bidi overrides, zero-width
// and control characters are escaped, and a line stays one line.
func TestPrintIsOneLineOfASCII(t *testing.T) {
	var b bytes.Buffer
	Print(&b, []Result{
		{Op: "write_file", Dest: "/etc/evil\nname", Outcome: Refused, Detail: "x\u202egnp.exe", Reason: "r"},
		{Op: "write_file", Dest: "/home/u/.npmrc", Outcome: "created", Reason: "zero\u200bwidth \u2066isolate\u2069"},
		{Op: "write_file", Dest: "/etc/pip.conf", Outcome: "created", Reason: "plain reason"},
	})
	out := b.String()
	if strings.Count(out, "\n") != 3 {
		t.Fatalf("%q", out)
	}
	for i := 0; i < len(out); i++ {
		if (out[i] < 0x20 || out[i] > 0x7e) && out[i] != '\n' {
			t.Fatalf("byte %#x in output %q", out[i], out)
		}
	}
	for _, want := range []string{`"/etc/evil\nname"`, `\u202e`, `\u200b`, `\u2066`, "/etc/pip.conf (plain reason)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s in %q", want, out)
		}
	}
	if Printable("") || Printable("caf\u00e9") || !Printable("a b~") {
		t.Fatal("Printable")
	}
}
