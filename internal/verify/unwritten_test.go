//go:build linux || darwin || windows

package verify

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// sch no longer writes Bundler's frozen setting or bun's frozenLockfile, so no
// row judges them: set, off or absent, in the file or in the session, the
// report is the same. CONTROL: the waits beside them in the same files are
// still judged.
func TestFrozenSettingsNotJudged(t *testing.T) {
	testfs.RequireRoot(t)
	tools := map[string]map[string]string{"bundle": d55Bundle["bundle"], "bun": {"--version": "1.4.5\n"}}
	report := func(bundle, bun string, env map[string]string) string {
		files := map[string]string{
			"/home/u/.bundle/config": "---\n" + bundle,
			"/home/u/.bunfig.toml":   "[install]\n" + bun + "ignoreScripts = true\n",
		}
		var out []string
		rep := d55Run(t, tools, env, files)
		for _, r := range rep.Rows {
			out = append(out, r.Protection+" | "+r.Status+" | "+r.Detail)
		}
		return strings.Join(out, "\n")
	}
	const wait, bunWait = "BUNDLE_COOLDOWN: \"2\"\n", "minimumReleaseAge = 172800\n"
	want := report(wait, bunWait, nil)
	if strings.Contains(strings.ToLower(want), "frozen") || strings.Contains(want, "lockfile pinning") {
		t.Errorf("a row judges a frozen setting:\n%s", want)
	}
	for _, v := range []string{"true", "false"} {
		if got := report(wait+"BUNDLE_FROZEN: \""+v+"\"\n", bunWait+"frozenLockfile = "+v+"\n", nil); got != want {
			t.Errorf("frozen %s in the files changes the report:\n%s\nwant\n%s", v, got, want)
		}
		if got := report(wait, bunWait, map[string]string{"BUNDLE_FROZEN": v}); got != want {
			t.Errorf("BUNDLE_FROZEN=%s changes the report:\n%s\nwant\n%s", v, got, want)
		}
	}
	for name, got := range map[string]string{
		"bundler publish-age gate": report("BUNDLE_COOLDOWN: \"0\"\n", bunWait, nil),
		"bun install age gate":     report(wait, "", nil),
	} {
		if !strings.Contains(got, name+" | GAP") || strings.Contains(want, name+" | GAP") {
			t.Errorf("%s: a missing wait is no longer a GAP:\n%s", name, got)
		}
	}
}
