//go:build linux || darwin || windows

package verify

import (
	"errors"
	"io"
	"io/fs"
	filepath "path"
	"strings"
	"unicode/utf8"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 60: a variable outside the families that picks a directory a
// tool reads settings, code or package metadata from is a redirect for the
// tools that read it. verify works out the directory the way the tool does,
// from the session's environment and from verify's reference environment
// (probe.BuildVerifyEnv: HOME, and XDG_CONFIG_HOME only when it is a clean
// absolute path), with no code run. Where the two are the same directory,
// nothing is flagged; otherwise the tool's gate rows are GAP and the
// variable that chose the directory is named on the redirect row, value
// omitted. Each rule is a codeSwitch with loc set (codeswitch.go); which
// tool reads which variable, at which version, is in envinventory.go.

// locFunc works out a directory as a tool does from env, with home as the
// home directory: the directory, and the variable that chose it ("" where
// the tool's default did).
type locFunc func(env map[string]string, home string) (dir, by string)

// verifyLocEnv is the reference for directory changes. For Corepack the
// reference stays the default cache, even when a probe can use another
// one. A successful query alone does not vouch for that release (decision 58);
// a home that only the system can write does (corepackSwitched).
func (c *runCtx) verifyLocEnv() map[string]string {
	e := map[string]string{}
	if c.opts.Home != "" {
		e["HOME"] = c.opts.Home
	}
	if x := probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]); x != "" {
		e["XDG_CONFIG_HOME"] = x
	}
	for _, name := range []string{"APPDATA", "LOCALAPPDATA"} {
		if d := windowsFolder(c.opts.Home, name); d != "" {
			e[name] = d
		}
	}
	return e
}

// absPath reports whether p is an absolute path, as filepath.IsAbs does on
// Linux and macOS (a string test; the tools' own rule).
func absPath(p string) bool { return strings.HasPrefix(p, "/") }

// sameLocDir reports whether a and b are the same absolute directory. A
// relative one is taken from where the tool runs, which verify does not
// know, so it is never the same.
func sameLocDir(a, b string) bool {
	return strings.HasPrefix(a, "/") && strings.HasPrefix(b, "/") && samePath(filepath.Clean(a), filepath.Clean(b))
}

// locNames returns the variable that makes the directory f works out in
// the session differ from the one it works out in verify's environment, or
// none. An XDG base directory variable set to its own default under HOME
// (xdgDefault) chose no directory: the one the tool then uses is as much
// the user's own as the tool's default, and a forged cache or file in
// either is the user-file class deferred with decisions 51 and 53. A
// session that spells out ~/.local/share is not one that picked a cache.
func (c *runCtx) locNames(f locFunc) []string {
	sd, by := f(c.env, c.opts.Home)
	vd, _ := f(c.verifyLocEnv(), c.opts.Home)
	if by == "" || sameLocDir(sd, vd) {
		return nil
	}
	if d := c.xdgDefault(by); d != "" && sameLocDir(c.env[by], d) {
		return nil
	}
	return []string{by}
}

// xdgDefault is the XDG Base Directory default of name under HOME, or ""
// for a variable that has none.
func (c *runCtx) xdgDefault(name string) string {
	if c.opts.Home == "" {
		return ""
	}
	switch name {
	case "XDG_CACHE_HOME":
		return filepath.Join(c.opts.Home, ".cache")
	case "XDG_DATA_HOME":
		return filepath.Join(c.opts.Home, ".local", "share")
	case "XDG_STATE_HOME":
		return filepath.Join(c.opts.Home, ".local", "state")
	case "XDG_CONFIG_HOME":
		return filepath.Join(c.opts.Home, ".config")
	}
	return ""
}

// envSet reports whether env has name, empty or not: for a tool that tests
// a variable with ?? (Node's nullish test), an empty value is a value.
func envSet(env map[string]string, name string) (string, bool) {
	v, ok := env[name]
	return v, ok
}

// corepackChildHome gives shims only the selected existing cache. A cache
// contains the package manager the shim runs, so check both the requested
// and resolved directories. An unusable selection must not fall through
// to a different release under HOME. /dev/null cannot contain a cache.
func (c *runCtx) corepackChildHome() string {
	dir, by := corepackHome(c.env, c.opts.Home)
	// Check before filepath.Join can hide a parent component.
	base := c.opts.Home
	if by != "" {
		base = c.env[by]
	}
	if probe.CleanAbsEnv(base) == "" || probe.CleanAbsEnv(dir) == "" || c.projectEntry(dir) {
		return corepackOff
	}
	h, err := c.opts.Resolver.OpenDir(dir, c.opts.Policy)
	if err != nil {
		return corepackOff
	}
	defer h.Close()
	if c.projectEntry(h.Path()) {
		return corepackOff
	}
	return h.HostPath()
}

// corepackSwitched reports whether the home the session picks can make the
// shim behind row run a release that verify did not ask. verify asks the
// shim with that same home (corepackChildHome). Where only the system can
// write what is in it for that tool, as in an image that sets COREPACK_HOME
// for every account, the release is as much the machine's own as the shim
// is. A home the user or another account can write stays a switch: a good
// answer does not vouch for what is in it.
func corepackSwitched(c *runCtx, row string) bool {
	if !corepackFound(c, row) {
		return false
	}
	tool, _, _ := strings.Cut(row, " ")
	system, done := c.corepackSystem[tool]
	if !done {
		system = c.corepackOfSystem(tool)
		if c.corepackSystem == nil {
			c.corepackSystem = map[string]bool{}
		}
		c.corepackSystem[tool] = system
	}
	return !system
}

// corepackOfSystem reports whether nobody but the system can write the home
// the session picks, the file that names each tool's release, and every
// release of tool, down to the last file. On Windows the answer is no: the
// rights of the current account do not show in a mode there.
func (c *runCtx) corepackOfSystem(tool string) bool {
	if goosWindows || c.corepackChildHome() == corepackOff {
		return false
	}
	r, pol := c.opts.Resolver, trust.Root().WithoutProcessPaths()
	home, _ := corepackHome(c.env, c.opts.Home)
	for _, d := range []string{home, filepath.Join(home, "v1")} {
		h, err := r.OpenDir(d, pol)
		if err != nil {
			return false
		}
		h.Close()
	}
	h, err := r.OpenFile(filepath.Join(home, "lastKnownGood.json"), pol)
	if err == nil {
		h.Close()
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	left := 50000 // pnpm 10 has about 1,000 files
	var all func(dir string, depth int) bool
	all = func(dir string, depth int) bool {
		h, err := r.OpenDir(dir, pol)
		if err != nil || depth > 40 {
			return false
		}
		defer h.Close()
		names, err := h.File().Readdirnames(left + 1)
		if left -= len(names); err != nil && err != io.EOF || left < 0 {
			return false
		}
		for _, name := range names {
			p := filepath.Join(dir, name)
			if f, err := r.OpenFile(p, pol); err == nil {
				f.Close()
			} else if !all(p, depth+1) {
				return false
			}
		}
		return true
	}
	return all(filepath.Join(home, "v1", tool), 0)
}

// corepackOff cannot contain a cache.
const corepackOff = "/dev/null/corepack"

// corepackHome is Corepack's home folder (Corepack 0.36.0,
// dist/lib/corepack.cjs getCorepackHomeFolder, CHECKED): COREPACK_HOME ??
// join(XDG_CACHE_HOME ?? LOCALAPPDATA ?? join(homedir(), ".cache"),
// "node/corepack"), on every platform but Windows. ?? takes an empty value
// as set, and join leaves a relative one relative. The release it runs for
// a yarn, pnpm, npm or npx shim is the one that folder's
// lastKnownGood.json and v1/ name (ZFU2f-1, -2: XDG_CACHE_HOME and
// LOCALAPPDATA chose yarn 4.9.4 and pnpm 10.0.0, MEASURED by review 6).
func corepackHome(env map[string]string, home string) (string, string) {
	if v, ok := envSet(env, "COREPACK_HOME"); ok {
		return v, "COREPACK_HOME"
	}
	for _, n := range []string{"XDG_CACHE_HOME", "LOCALAPPDATA"} {
		if v, ok := envSet(env, n); ok {
			return filepath.Join(v, "node", "corepack"), n
		}
	}
	if goosWindows {
		return filepath.Join(windowsFolder(home, "LOCALAPPDATA"), "node", "corepack"), ""
	}
	return filepath.Join(home, ".cache", "node", "corepack"), ""
}

// pyStrip is Python's str.strip() with no argument, which platformdirs
// applies to each XDG value (CHECKED, platformdirs 4.12.4 _xdg.py:158-166):
// it takes off every character str.isspace() holds (pySpace).
func pyStrip(s string) string {
	return strings.TrimFunc(s, pySpace)
}

// pySpace reports whether Python's str.isspace() holds for r: U+0009 to
// U+000D, U+001C to U+0020, U+0085, U+00A0, U+1680, U+2000 to U+200A,
// U+2028, U+2029, U+202F, U+205F and U+3000 (MEASURED, Python 3.14.4, every
// code point; Go's unicode.IsSpace lacks U+001C to U+001F).
func pySpace(r rune) bool {
	switch {
	case r >= 0x09 && r <= 0x0d, r >= 0x1c && r <= 0x20, r >= 0x2000 && r <= 0x200a:
		return true
	}
	switch r {
	case 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return false
}

// configDirsHold reports whether a directory in dirs, the XDG_CONFIG_DIRS
// entries a tool reads (pipConfigDirs, uvConfigDirs), other than the
// default /etc/xdg (which the tool reads in verify's environment too), may
// hold elem (pip/pip.conf, uv/uv.toml): only then does the list point the
// tool at a file verify does not read. Desktop sessions set it (Ubuntu:
// /etc/xdg/xdg-ubuntu:/etc/xdg), so its presence alone does not count. A
// relative entry is taken from where the tool runs, and counts (mayExist).
func (c *runCtx) configDirsHold(dirs []string, elem ...string) bool {
	for _, d := range dirs {
		if sameLocDir(d, "/etc/xdg") {
			continue
		}
		if c.mayExist(d, elem...) {
			return true
		}
	}
	return false
}

// pipConfigDirs are the XDG_CONFIG_DIRS entries the pip found reads on
// Linux (CHECKED). pip 26 (platformdirs 4.12.4, _xdg_dir_list): each entry
// stripped (pyStrip), and only the absolute ones, else the default.
// pip 24.3.1 and 25.3 (platformdirs unix.py): the list as it is, split at
// each colon, when it is not blank once stripped, so a padded, empty or
// relative entry is a directory of its own. A pip that gave no version
// counts for both.
func (c *runCtx) pipConfigDirs() []string {
	raw := c.env["XDG_CONFIG_DIRS"]
	var dirs []string
	if c.pipVer == nil || !c.pipVer.Less(policy.MustVersion("26.0")) {
		for _, d := range strings.Split(raw, ":") {
			if d = pyStrip(d); absPath(d) {
				dirs = append(dirs, d)
			}
		}
	}
	if (c.pipVer == nil || c.pipVer.Less(policy.MustVersion("26.0"))) && pyStrip(raw) != "" {
		dirs = append(dirs, strings.Split(raw, ":")...)
	}
	return dirs
}

// uvConfigDirs are the XDG_CONFIG_DIRS entries uv 0.13.15 reads (CHECKED,
// uv-dirs lib.rs locate_system_config_xdg): empty or non-UTF-8 values
// use the default. Otherwise use the value as it is, split at
// each colon, empty entries skipped; no entry is stripped, and a relative
// one is taken from where uv runs.
func uvConfigDirs(raw string) []string {
	if raw == "" || !utf8.ValidString(raw) {
		return []string{"/etc/xdg"}
	}
	var dirs []string
	for _, d := range strings.Split(raw, ":") {
		if d != "" {
			dirs = append(dirs, d)
		}
	}
	return dirs
}

// npmCacheDir is npm's cache directory where nothing sets it: ~/.npm on
// every platform but Windows (@npmcli/config definitions.js, cache). For
// Windows, this and the functions below say what the tools did there (MEASURED
// 2026-12-29 with each variable naming a folder of its own).
func npmCacheDir(env map[string]string, home string) (string, string) {
	if goosWindows {
		return localFolder(env, home, "npm-cache")
	}
	return filepath.Join(home, ".npm"), ""
}

// pnpmCacheDir is pnpm's cache directory where no cache-dir is set (pnpm
// 10.34.10, 11.29.1 and 12.29.0, getCacheDir): XDG_CACHE_HOME/pnpm when it
// is not empty (a relative one is taken as it is), else
// ~/Library/Caches/pnpm on macOS and ~/.cache/pnpm elsewhere.
func pnpmCacheDir(env map[string]string, home string) (string, string) {
	if v := env["XDG_CACHE_HOME"]; v != "" {
		return filepath.Join(v, "pnpm"), "XDG_CACHE_HOME"
	}
	if goosWindows {
		return localFolder(env, home, "pnpm-cache")
	}
	if goosDarwin {
		return filepath.Join(home, "Library", "Caches", "pnpm"), ""
	}
	return filepath.Join(home, ".cache", "pnpm"), ""
}

// yarnGlobalFolder is yarn 4's global folder where no globalFolder is set
// (yarn 4.19.0, getDefaultGlobalFolder): XDG_DATA_HOME/yarn/berry when it
// is not empty (resolved from the working directory when relative), else
// ~/.yarn/berry, on macOS too.
func yarnGlobalFolder(env map[string]string, home string) (string, string) {
	if goosWindows {
		return localFolder(env, home, "Yarn", "Berry")
	}
	if v := env["XDG_DATA_HOME"]; v != "" {
		return filepath.Join(v, "yarn", "berry"), "XDG_DATA_HOME"
	}
	return filepath.Join(home, ".yarn", "berry"), ""
}

// pnpmHomeDir is pnpm 12's home (pnpm 12.29.0, config/src/dirs.rs, CHECKED):
// PNPM_HOME when not empty, else XDG_DATA_HOME/pnpm when not empty (a
// relative value as it is), else ~/Library/pnpm on macOS and
// ~/.local/share/pnpm elsewhere.
func pnpmHomeDir(env map[string]string, home string) (string, string) {
	if v := env["PNPM_HOME"]; v != "" {
		return v, "PNPM_HOME"
	}
	if v := env["XDG_DATA_HOME"]; v != "" {
		return filepath.Join(v, "pnpm"), "XDG_DATA_HOME"
	}
	if goosWindows {
		return localFolder(env, home, "pnpm")
	}
	if goosDarwin {
		return filepath.Join(home, "Library", "pnpm"), ""
	}
	return filepath.Join(home, ".local", "share", "pnpm"), ""
}

// pnpmStateDir is pnpm 12's state directory (config/src/dirs.rs, CHECKED):
// XDG_STATE_HOME/pnpm when that is absolute (any other value is ignored),
// else ~/.local/state/pnpm, on macOS too.
func pnpmStateDir(env map[string]string, home string) (string, string) {
	if v := env["XDG_STATE_HOME"]; absPath(v) {
		return filepath.Join(v, "pnpm"), "XDG_STATE_HOME"
	}
	if goosWindows {
		return localFolder(env, home, "pnpm-state")
	}
	return filepath.Join(home, ".local", "state", "pnpm"), ""
}

// pnpmConfigDir is pnpm 12's config directory (config/src/dirs.rs,
// CHECKED): PNPM_CONFIG_HOME as it is when not empty, else
// XDG_CONFIG_HOME/pnpm when not empty, else ~/Library/Preferences/pnpm on
// macOS and ~/.config/pnpm elsewhere. XDG_CONFIG_HOME has its own switch
// (codeswitch.go): verify's environment carries a clean one.
func pnpmConfigDir(env map[string]string, home string) (string, string) {
	if v := env["PNPM_CONFIG_HOME"]; v != "" {
		return v, "PNPM_CONFIG_HOME"
	}
	if v := env["XDG_CONFIG_HOME"]; v != "" {
		return filepath.Join(v, "pnpm"), ""
	}
	if goosWindows {
		return localFolder(env, home, "pnpm", "config")
	}
	if goosDarwin {
		return filepath.Join(home, "Library", "Preferences", "pnpm"), ""
	}
	return filepath.Join(home, ".config", "pnpm"), ""
}

// pipCacheDir is pip's cache directory where no cache-dir is set (pip
// 24.3.1 to 26.3.1, CHECKED): XDG_CACHE_HOME/pip, on Linux when the trimmed
// value is not empty (24 and 25 take a relative one from the working
// directory, 26 only an absolute one) and on macOS when it is absolute
// (26.3.1; older pip keeps ~/Library/Caches/pip, the safe side here), else
// ~/.cache/pip or ~/Library/Caches/pip.
//
// ZFU2h-2: each pip's own platformdirs. 24.3.1 and 25.3 (4.2.2, 4.5.0) take
// the value as it is unless Python's strip() leaves it blank; 26.3.1
// (4.12.4) strips it and needs it absolute. The value is kept as it is
// here, so a padded one counts as a move for every pip (pip 26 over-flagged,
// on the safe side); decision 63.1 vouches only for the clean default.
func pipCacheDir(env map[string]string, home string) (string, string) {
	if goosWindows { // pip asks Windows, not the session
		return filepath.Join(windowsFolder(home, "LOCALAPPDATA"), "pip", "Cache"), ""
	}
	if v := env["XDG_CACHE_HOME"]; pyStrip(v) != "" && (!goosDarwin || absPath(pyStrip(v))) {
		return filepath.Join(v, "pip"), "XDG_CACHE_HOME"
	}
	if goosDarwin {
		return filepath.Join(home, "Library", "Caches", "pip"), ""
	}
	return filepath.Join(home, ".cache", "pip"), ""
}

// uvCacheDir is uv's cache directory where no cache-dir is set (uv 0.13.15,
// CHECKED): an absolute XDG_CACHE_HOME/uv, else ~/.cache/uv, on macOS too
// (a legacy ~/Library/Caches/uv that exists comes first, whatever the
// session sets, so it is the same for verify).
func uvCacheDir(env map[string]string, home string) (string, string) {
	if goosWindows {
		return localFolder(env, home, "uv", "cache")
	}
	if v := env["XDG_CACHE_HOME"]; absPath(v) {
		return filepath.Join(v, "uv"), "XDG_CACHE_HOME"
	}
	return filepath.Join(home, ".cache", "uv"), ""
}

// poetryCacheDir is Poetry's cache directory where no cache-dir is set
// (Poetry 2.5.3 with platformdirs 4.14.10, CHECKED): an absolute
// XDG_CACHE_HOME/pypoetry, else ~/.cache/pypoetry or
// ~/Library/Caches/pypoetry.
func poetryCacheDir(env map[string]string, home string) (string, string) {
	if goosWindows { // as pip
		return filepath.Join(windowsFolder(home, "LOCALAPPDATA"), "pypoetry", "Cache"), ""
	}
	if v := env["XDG_CACHE_HOME"]; absPath(v) {
		return filepath.Join(v, "pypoetry"), "XDG_CACHE_HOME"
	}
	if goosDarwin {
		return filepath.Join(home, "Library", "Caches", "pypoetry"), ""
	}
	return filepath.Join(home, ".cache", "pypoetry"), ""
}

// bunCacheDir is bun's install cache where neither BUN_INSTALL_CACHE_DIR
// nor a bunfig cache.dir is set (bun 1.4.5, CHECKED): BUN_INSTALL/install/
// cache, else XDG_CACHE_HOME/.bun/install/cache (".bun", not "bun"), else
// ~/.bun/install/cache, on macOS too; an empty value is unset.
func bunCacheDir(env map[string]string, home string) (string, string) {
	if v := env["BUN_INSTALL"]; v != "" {
		return filepath.Join(v, "install", "cache"), "BUN_INSTALL"
	}
	if v := env["XDG_CACHE_HOME"]; v != "" {
		return filepath.Join(v, ".bun", "install", "cache"), "XDG_CACHE_HOME"
	}
	return filepath.Join(home, ".bun", "install", "cache"), ""
}

// composerCacheDir is Composer's cache on Linux where neither
// COMPOSER_CACHE_DIR nor COMPOSER_HOME is set (Composer 2.11.4, Factory,
// CHECKED): XDG_CACHE_HOME/composer when not empty, else
// ~/.cache/composer. macOS takes ~/Library/Caches/composer first and never
// reads XDG_CACHE_HOME.
func composerCacheDir(env map[string]string, home string) (string, string) {
	if goosWindows {
		return localFolder(env, home, "Composer")
	}
	if goosDarwin {
		return filepath.Join(home, "Library", "Caches", "composer"), ""
	}
	if v := env["XDG_CACHE_HOME"]; v != "" {
		return filepath.Join(v, "composer"), "XDG_CACHE_HOME"
	}
	return filepath.Join(home, ".cache", "composer"), ""
}

// dataDirsHold is configDirsHold for XDG_DATA_DIRS on macOS (pip 26.3.1,
// platformdirs 4.12.4 _xdg_dir_list): each entry stripped (pyStrip), and
// only the absolute ones count. verify reads the default itself.
func (c *runCtx) dataDirsHold(elem ...string) bool {
	for _, d := range strings.Split(c.env["XDG_DATA_DIRS"], ":") {
		if d = pyStrip(d); absPath(d) && !sameLocDir(d, filepath.Dir(root.PipConfigDir)) && c.mayExist(d, elem...) {
			return true
		}
	}
	return false
}

// cacheSwitchOff reports whether a spelling of name the session sets names
// a directory other than the one def works out in verify's environment (the
// tool's own default).
func (c *runCtx) cacheSwitchOff(name string, def locFunc) bool {
	own, _ := def(c.verifyLocEnv(), c.opts.Home)
	for _, k := range envSpellingsWhere(c.env, name, func(v string) bool { return v != "" }) {
		if !sameLocDir(c.env[k], own) {
			return true
		}
	}
	return false
}

// goEnvFile is go's own default GOENV in verify's environment (go 1.25.14,
// cfg.go, CHECKED): os.UserConfigDir()/go/env, which is
// ~/Library/Application Support on macOS (ZFU2g-5) and XDG_CONFIG_HOME, or
// ~/.config, elsewhere; "" where there is no home.
func (c *runCtx) goEnvFile() string {
	if goosWindows {
		if c.places.Go == "" {
			return ""
		}
		return filepath.Join(c.places.Go, "env")
	}
	if goosDarwin {
		if c.opts.Home == "" {
			return ""
		}
		return filepath.Join(c.opts.Home, "Library", "Application Support", "go", "env")
	}
	if c.xdg == "" {
		return ""
	}
	return filepath.Join(c.xdg, "go", "env")
}

// goModCache is go's module cache (go 1.25.14, cfg.go, CHECKED):
// GOMODCACHE when not empty, else the first GOPATH entry's pkg/mod, else
// ~/go/pkg/mod. go refuses a relative one; it counts all the same.
func goModCache(env map[string]string, home string) (string, string) {
	if v := env["GOMODCACHE"]; v != "" {
		return v, "GOMODCACHE"
	}
	if v := env["GOPATH"]; v != "" {
		first, _, _ := strings.Cut(v, ":")
		return filepath.Join(first, "pkg", "mod"), "GOPATH"
	}
	return filepath.Join(home, "go", "pkg", "mod"), ""
}

// goBuildCache is go's build cache (go 1.25.14, cache/default.go and
// os.UserCacheDir, CHECKED): GOCACHE when not empty ("off" makes go refuse
// to build, so nothing is taken from anywhere), else
// XDG_CACHE_HOME/go-build on Linux when not empty, else ~/.cache/go-build,
// or ~/Library/Caches/go-build on macOS.
func goBuildCache(env map[string]string, home string) (string, string) {
	if v := env["GOCACHE"]; v != "" {
		if v == "off" {
			return "", ""
		}
		return v, "GOCACHE"
	}
	if goosWindows {
		return localFolder(env, home, "go-build")
	}
	if goosDarwin {
		return filepath.Join(home, "Library", "Caches", "go-build"), ""
	}
	if v := env["XDG_CACHE_HOME"]; v != "" {
		return filepath.Join(v, "go-build"), "XDG_CACHE_HOME"
	}
	return filepath.Join(home, ".cache", "go-build"), ""
}

// uvDataDir is uv's data directory (uv 0.13.15, uv-dirs and etcetera 0.11.0,
// CHECKED): an absolute XDG_DATA_HOME/uv, else ~/.local/share/uv, on macOS
// too (a legacy ~/Library/Application Support/uv that exists comes first,
// whatever the session sets).
func uvDataDir(env map[string]string, home string) (string, string) {
	if goosWindows {
		return appFolder(env, home, "uv")
	}
	if v := env["XDG_DATA_HOME"]; absPath(v) {
		return filepath.Join(v, "uv"), "XDG_DATA_HOME"
	}
	return filepath.Join(home, ".local", "share", "uv"), ""
}

// poetryDataDir is Poetry's data directory (Poetry 2.5.3, platformdirs
// 4.14.10, CHECKED, _xdg.py:197-199): XDG_DATA_HOME as it is, not stripped
// (ZFU2h-2: that is pip 26's 4.12.4), when absolute, then pypoetry, else
// ~/.local/share/pypoetry, or ~/Library/Application Support/pypoetry on
// macOS.
func poetryDataDir(env map[string]string, home string) (string, string) {
	if goosWindows { // as pip
		return filepath.Join(windowsFolder(home, "APPDATA"), "pypoetry"), ""
	}
	if v := env["XDG_DATA_HOME"]; absPath(v) {
		return filepath.Join(v, "pypoetry"), "XDG_DATA_HOME"
	}
	if goosDarwin {
		return filepath.Join(home, "Library", "Application Support", "pypoetry"), ""
	}
	return filepath.Join(home, ".local", "share", "pypoetry"), ""
}

// foundIn reports whether the tool verify found (its path on PATH) is in
// dir joined with elem, an absolute directory.
func (c *runCtx) foundIn(tool, dir string, elem ...string) bool {
	p := c.checkedTools[tool]
	return p != "" && sameLocDir(filepath.Dir(p), filepath.Join(append([]string{dir}, elem...)...))
}
