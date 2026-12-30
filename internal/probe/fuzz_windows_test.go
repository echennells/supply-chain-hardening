package probe

import (
	"path/filepath"
	"strings"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// A value of the session counts as a full path only as the one that Windows gives a
// program for it.
func FuzzSession(f *testing.F) {
	for _, v := range []string{`C:\Users\ann`, "/c/Users/ann", `\c\Users`, "/", `\\server\share`, "//server/share", `/\x`, `\\?\C:\x`, `\??\C:\x`, "c:x", "", "x/y", "https://example.test/C:/x", "/../..", "/C:/x", "/ /x", "/c/x:y"} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v string) {
		got := fromSession(v)
		if unix.Native(got) == got { // no full path to sch
			if len(v) > 2 && unix.Drive(v[:1]) && v[1] == ':' && (v[2] == '\\' || v[2] == '/') {
				t.Errorf("%q is a full path, and got is %q", v, got)
			}
			return
		}
		want, err := filepath.Abs(v)
		if err != nil {
			t.Skip()
		}
		// Windows drops dots and spaces at the end of a step, and gives a device
		// another place. sch refuses such names where it opens them.
		for _, step := range strings.FieldsFunc(v, func(r rune) bool { return r == '/' || r == '\\' }) {
			if step != "." && step != ".." && strings.TrimRight(step, ". ") != step {
				t.Skip()
			}
		}
		if strings.HasPrefix(want, `\\`) {
			t.Skip()
		}
		if !strings.EqualFold(unix.Native(got), want) {
			t.Errorf("%q is %q to sch, and %q to Windows", v, unix.Native(got), want)
		}
	})
}
