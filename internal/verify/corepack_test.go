//go:build linux || darwin || windows

package verify

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Check the environment the shim actually receives, independently of the
// decision-58 grade for a redirect.
func TestVerifyCorepackHome(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	const off = "/dev/null/corepack"
	const normal = "/home/u/.cache/node/corepack"
	const custom = "/cache/zzv"
	const xdg = "/cache/xdg/node/corepack"
	const local = "/cache/local/node/corepack"
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"default", nil, normal},
		{"explicit", map[string]string{"COREPACK_HOME": custom, "XDG_CACHE_HOME": "/cache/xdg", "LOCALAPPDATA": "/cache/local"}, custom},
		{"user cache", map[string]string{"COREPACK_HOME": "/cache/user"}, "/cache/user"},
		{"xdg", map[string]string{"XDG_CACHE_HOME": "/cache/xdg", "LOCALAPPDATA": "/cache/local"}, xdg},
		{"local", map[string]string{"LOCALAPPDATA": "/cache/local"}, local},
		{"empty wins", map[string]string{"COREPACK_HOME": "", "XDG_CACHE_HOME": "/cache/xdg"}, off},
		{"relative", map[string]string{"COREPACK_HOME": "rel"}, off},
		{"unclean", map[string]string{"XDG_CACHE_HOME": "/cache/local/../xdg"}, off},
		{"missing", map[string]string{"COREPACK_HOME": "/cache/missing"}, off},
		{"project", map[string]string{"COREPACK_HOME": "/work/ws/cache"}, off},
		{"project link", map[string]string{"COREPACK_HOME": "/cache/alias"}, off},
		{"directory policy", map[string]string{"COREPACK_HOME": "/cache/shared"}, off},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shim := d60PnpmShim
			files, links := maps.Clone(shim.files), maps.Clone(shim.links)
			for _, dir := range []string{normal, custom, xdg, local, "/work/ws/cache"} {
				files[dir+"/lastKnownGood.json"] = "{}"
			}
			files["/work/ws/.git/config"] = ""
			links["/cache/alias"] = "/work/ws/cache"
			var root string
			pol := trust.User(testfs.UID)
			rep, seen := d631Run(t, d631Setup{policy: &pol, tools: shim.tools, files: files, links: links, env: tc.env, prep: func(tr *testfs.Tree) {
				root = tr.Root
				tr.Dir("/cache/user", testfs.UID, testfs.UID, 0o700)
				tr.Dir("/cache/shared", 0, 0, 0o777)
			}})
			want := tc.want
			if want != off {
				want = root + want
			}
			env := seen["pnpm.js"]
			for _, kv := range []string{"COREPACK_HOME=" + want, "COREPACK_ENABLE_NETWORK=0", "COREPACK_ENV_FILE=0", "COREPACK_ENABLE_DOWNLOAD_PROMPT=0", "COREPACK_ENABLE_AUTO_PIN=0"} {
				if !slices.Contains(env, kv) {
					t.Errorf("missing %q in shim environment %q", kv, env)
				}
			}
			for _, kv := range env {
				if strings.HasPrefix(kv, "XDG_CACHE_HOME=") || strings.HasPrefix(kv, "LOCALAPPDATA=") || strings.HasPrefix(kv, "COREPACK_HOME=") && kv != "COREPACK_HOME="+want {
					t.Errorf("unexpected child setting %q", kv)
				}
			}
			if tc.want == custom {
				if r := zfu3Row(rep, "pnpm age gate"); r.Status != StatusGAP || !strings.Contains(r.Detail, "COREPACK_HOME") {
					t.Errorf("redirect grade: %+v", r)
				}
				if strings.Contains(d54Text(t, rep), "zzv") {
					t.Error("report showed a cache value")
				}
			}
		})
	}
}
