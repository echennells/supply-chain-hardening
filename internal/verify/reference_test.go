//go:build linux || darwin

package verify

import (
	"slices"
	"strings"
	"testing"
)

func TestReferenceSessionMetadata(t *testing.T) {
	all := d631All(t)
	goOnly := d631Setup{applyRun: true, tools: map[string]map[string]string{"go": all.tools["go"]}}
	for _, s := range []d631Setup{goOnly, all} {
		base := d631Base(t, s, "go checksum verification", "go toolchain switching")
		for _, name := range []string{"GIT_PAGER", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GOMAXPROCS", "GOOS", "GOARCH", "GOLDEN_BUILD_ID", "GOOGLE_CLOUD_PROJECT", "GOPHER_EVENT", "BASH_VERSION", "PYTHONUNBUFFERED", "XDG_SEAT_PATH", "SSH_TTY", "GIT_EDITOR"} {
			rep, calls := d631Run(t, d631With(s, map[string]string{name: "private-setting"}))
			if !slices.Equal(d631GateOK(base), d631GateOK(rep)) || base.ExitCode(true, "any") != rep.ExitCode(true, "any") || !slices.Equal(base.Result.ToolsSeen, rep.Result.ToolsSeen) {
				t.Errorf("%s changed grades: %s", name, zfu3Row(rep, "env unvouched variables").Detail)
			}
			if strings.Contains(d54Text(t, rep), "private-setting") {
				t.Errorf("%s: printed a value", name)
			}
			for tool, env := range calls {
				if strings.Contains(strings.Join(env, "\n"), "private-setting") {
					t.Errorf("%s: %s received the value", name, tool)
				}
			}
		}
	}
	for _, name := range []string{"GIT_FUTURE", "GIT_AUTHOR_NAME_MORE", "GIT_PAGER_ALT", "BASH_FUTURE", "SSH_FUTURE", "XDG_FUTURE", "GO_FUTURE", "GOFUTURE", "GOTOOLCHAIN_FUTURE"} {
		rep, _ := d631Run(t, d631With(goOnly, map[string]string{name: "private-setting"}))
		if r := zfu3Row(rep, "go checksum verification"); r.Status != StatusWEAK || !invNames(r.Detail, name) {
			t.Errorf("%s lost its warning: %+v", name, r)
		}
	}
	rep, _ := d631Run(t, d631With(goOnly, map[string]string{"GOOGLE_CLOUD_PROJECT": "demo", "GIT_AUTHOR_NAME": "name", "GOTOOLCHAIN": "auto"}))
	if r := zfu3Row(rep, "go toolchain switching"); r.Status != StatusGAP {
		t.Fatalf("explicit toolchain change: %+v", r)
	}
}
