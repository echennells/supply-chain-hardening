//go:build linux || darwin || windows

package verify

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// verify asks bundle with the session's GEM_HOME and GEM_PATH: RubyGems
// starts the newest Bundler that it finds in them. Before, the answer was
// the system's Bundler, 2.5.22 here, and the row a GAP although the Bundler
// that the shell runs refuses a young release.
func TestBundlerAskedWithGemHome(t *testing.T) {
	run := func(env, files map[string]string, workDir string) (Row, []string) {
		all := map[string]string{"/home/u/.bundle/config": d55BundleConfig}
		maps.Copy(all, files)
		s := d631Setup{tools: map[string]map[string]string{"bundle": nil}, env: env, files: all, workDir: workDir,
			answer: func(tool string, env []string, args string) (string, bool, bool) {
				if tool != "bundle" {
					return "", false, false
				}
				if slices.ContainsFunc(env, func(kv string) bool {
					return strings.HasPrefix(kv, "GEM_") && (strings.HasSuffix(kv, "/home/u/gems") || strings.Contains(kv, "/home/u/gems:"))
				}) {
					return "Bundler version 4.1.2\n", true, true
				}
				return "Bundler version 2.5.22\n", true, true
			}}
		rep, seen := d631Run(t, s)
		var gems []string
		for _, kv := range seen["bundle"] {
			if strings.HasPrefix(kv, "GEM_") {
				gems = append(gems, kv)
			}
		}
		return zfu3Row(rep, "bundler publish-age gate"), gems
	}
	if r, gems := run(nil, nil, ""); r.Status != StatusGAP || !strings.Contains(r.Detail, "2.5.22") || len(gems) > 0 {
		t.Errorf("CONTROL, no GEM_HOME: %+v, asked with %q", r, gems)
	}
	for _, env := range []map[string]string{
		{"GEM_HOME": "/home/u/gems"},
		{"GEM_PATH": "/home/u/gems:/usr/share/gems"},
		{"GEM_HOME": "/usr/share/gems", "GEM_PATH": "/home/u/gems:"},
	} {
		if r, gems := run(env, nil, ""); r.Status != StatusWEAK || !strings.Contains(r.Detail, "4.1.2") {
			t.Errorf("%v: %+v, asked with %q", env, r, gems)
		}
	}
	// Never with a project's folder (decision 66). Where that one holds a
	// Bundler, which the shell would run, no other copy is asked for it.
	mine := map[string]string{"/work/ws/.git": "x", "/work/ws/gems/specifications/rake-13.gemspec": ""}
	theirs := map[string]string{"/work/ws/.git": "x", "/work/ws/gems/specifications/bundler-2.0.0.gemspec": ""}
	for _, d := range []string{"/work/ws/gems", "gems", "./gems/"} {
		if r, gems := run(map[string]string{"GEM_HOME": d}, mine, ""); r.Status != StatusGAP || !strings.Contains(r.Detail, "2.5.22") || strings.Contains(strings.Join(gems, " "), "ws") {
			t.Errorf("GEM_HOME=%s, no Bundler in it: %+v, asked with %q", d, r, gems)
		}
		if r, gems := run(map[string]string{"GEM_HOME": d}, theirs, ""); r.Status != StatusGAP || !strings.Contains(r.Detail, "project directory") || len(gems) > 0 {
			t.Errorf("GEM_HOME=%s with a Bundler in it: %+v, asked with %q", d, r, gems)
		}
	}
	if r, gems := run(map[string]string{"GEM_HOME": "gems"}, nil, "-"); r.Status != StatusGAP || !strings.Contains(r.Detail, "project directory") || len(gems) > 0 {
		t.Errorf("a relative GEM_HOME, the working directory not known: %+v, asked with %q", r, gems)
	}
}
