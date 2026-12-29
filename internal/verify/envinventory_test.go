//go:build linux || darwin || windows

package verify

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// invSetup is a stub of one tool at one version, with the files that make
// its rows what sch apply leaves.
type invSetup struct {
	ver          string // "" for any version the entry names
	tools        map[string]map[string]string
	files, links map[string]string
	env          map[string]string // the session's own, before the entry's (PATH to a shim)
}

// invVersion is tools with tool's answer to args replaced (another release).
func invVersion(tools map[string]map[string]string, tool, args, out string) map[string]map[string]string {
	c := maps.Clone(tools)
	c[tool] = maps.Clone(tools[tool])
	c[tool][args] = out
	return c
}

// invShim is a setup whose tool (tools' only key) verify finds in dir, a
// version manager's shim directory, before /usr/bin.
func invShim(dir string, tools map[string]map[string]string, files map[string]string) invSetup {
	f := maps.Clone(files)
	if f == nil {
		f = map[string]string{}
	}
	for name := range tools {
		f[dir+"/"+name] = "#!/bin/sh\n"
	}
	return invSetup{tools: tools, files: f, env: map[string]string{"PATH": dir + ":/usr/bin"}}
}

// invSetups gives, for each inventory, the stubs its entries are run
// against: an entry runs against each setup whose version it names.
func invSetups(t *testing.T) map[string][]invSetup {
	cut := fixedNow.Add(-55 * 3600e9).UTC().Format("2006-01-02T15:04:05Z")
	cargo := invSetup{tools: map[string]map[string]string{"cargo": {"--version": "cargo 1.100.1\n"}},
		files: map[string]string{"/home/u/.cargo/cooldown.toml": "[registry]\nglobal-min-publish-age = \"3 days\"\n"}}
	bundle := invSetup{tools: d55Bundle, files: map[string]string{"/home/u/.bundle/config": d55BundleConfig}}
	return map[string][]invSetup{
		"npm":  {{ver: "11.21.3", tools: d59NpmPrefix}, {ver: "10.9.9", tools: invVersion(d59NpmPrefix, "npm", "--version", "10.9.9\n")}},
		"pnpm": {{ver: "10.34.10", tools: d59Pnpm("10.34.10")}, {ver: "11.29.1", tools: d59Pnpm("11.29.1")}, {ver: "12.29.0", tools: d59Pnpm("12.29.0")}},
		"yarn": {{ver: "4.19.0", tools: zfu3Yarn}, {ver: "1.22.22", tools: map[string]map[string]string{"yarn": {"--version": "1.22.22\n"}}}},
		"corepack": {{tools: d60PnpmShim.tools, files: d60PnpmShim.files, links: d60PnpmShim.links},
			{tools: d60YarnShim.tools, files: d60YarnShim.files, links: d60YarnShim.links}},
		"bun": {{tools: map[string]map[string]string{"bun": {"--version": "1.4.5\n"}},
			files: map[string]string{"/home/u/.bunfig.toml": "[install]\nignoreScripts = true\nminimumReleaseAge = 172800\n"}}},
		"go":             {{tools: map[string]map[string]string{"go": {"env GOTOOLCHAIN": "local", d60GoEnvArgs: d60GoEnvOut}}}},
		"cargo":          {cargo},
		"cargo-cooldown": {cargo},
		"rustup":         {cargo},
		// A pip.conf under the path value: pip 26.3.1 on macOS reads one in
		// XDG_DATA_HOME and each XDG_DATA_DIRS entry, and verify flags only
		// a directory that may hold one.
		"pip": {{ver: "26.3.1", tools: zfu3Pip(t), files: map[string]string{"/work/zzv-inv/pip/pip.conf": "[global]\n"}},
			{ver: "25.3", tools: invVersion(zfu3Pip(t), "python3", "-m pip --version", "pip 25.3 from /usr/lib/python3/dist-packages/pip (python 3.12)\n"),
				files: map[string]string{"/work/zzv-inv/pip/pip.conf": "[global]\n"}},
			{ver: "24.3.1", tools: invVersion(zfu3Pip(t), "python3", "-m pip --version", "pip 24.3.1 from /usr/lib/python3/dist-packages/pip (python 3.12)\n"),
				files: map[string]string{"/work/zzv-inv/pip/pip.conf": "[global]\n"}}},
		// uv: the gate in the user uv.toml, and in /etc/uv/uv.toml only
		// (which UV_NO_SYSTEM_CONFIG drops where no user one can exist).
		"uv": {{tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}},
			files: map[string]string{"/home/u/.config/uv/uv.toml": "no-build = true\nexclude-newer = \"" + cut + "\"\nindex-strategy = \"first-index\"\n"}},
			{tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}},
				files: map[string]string{"/etc/uv/uv.toml": "no-build = true\nexclude-newer = \"" + cut + "\"\nindex-strategy = \"first-index\"\n"}}},
		"poetry": {{tools: map[string]map[string]string{"poetry": {"--no-plugins --version": "Poetry (version 2.5.3)\n"}},
			files: map[string]string{testPoetryDir() + "/config.toml": "[solver]\nmin-release-age = 2\n"}}},
		"composer": {{tools: map[string]map[string]string{"composer": nil}, files: map[string]string{"/home/u/.composer/config.json": `{"config":{"policy":{"cooldown":{"period":172800,"block":true}}}}`}}},
		"bundler":  {bundle},
		"rubygems": {bundle},
		"ruby":     {bundle},
		// Decision 64: the version managers, each with a tool verify finds
		// in its shim directory.
		"pyenv":  {invShim("/home/u/.pyenv/shims", zfu3Pip(t), nil)},
		"nodenv": {invShim("/home/u/.nodenv/shims", d59NpmPrefix, nil)},
		"rbenv":  {invShim("/home/u/.rbenv/shims", d55Bundle, bundle.files)},
		"asdf":   {invShim("/home/u/.asdf/shims", d59NpmPrefix, nil)},
		"mise":   {invShim("/home/u/.local/share/mise/shims", d59NpmPrefix, nil)},
		"volta":  {invShim("/home/u/.volta/bin", d59NpmPrefix, nil)},
		"goenv":  {invShim("/home/u/.goenv/shims", map[string]map[string]string{"go": {"env GOTOOLCHAIN": "local", d60GoEnvArgs: d60GoEnvOut}}, nil)},
		"proto":  {invShim("/home/u/.proto/shims", d59NpmPrefix, nil)},
	}
}

var (
	invNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// A name rule: a name with <...> for the part that varies (npm's
	// URL-scoped keys carry / and :).
	invPatternRe = regexp.MustCompile(`^(?:[A-Za-z_]|<[^<>]+>)(?:[A-Za-z0-9_/:]|<[^<>]+>)*$`)
	invHoleRe    = regexp.MustCompile(`<[^<>]+>`)
)

// invTry is the name TestD60_InventoryAgrees sets for an entry: the name
// itself; for a name rule, the rule with each <...> as QQKEY (qqkey where
// the rule's own letters are lower case); for a file reference, QQ_REF,
// which no file references. ok is false for anything else. (Names are
// printed; values, which carry zzv, never are.)
func invTry(e invEntry) (string, bool) {
	switch {
	case e.class == invFileRef:
		return "QQ_REF", true
	case invNameRe.MatchString(e.name):
		return e.name, true
	case strings.Contains(e.name, "<") && invPatternRe.MatchString(e.name):
		hole := "QQKEY"
		if rest := invHoleRe.ReplaceAllString(e.name, ""); rest != strings.ToUpper(rest) {
			hole = "qqkey"
		}
		return invHoleRe.ReplaceAllString(e.name, hole), true
	}
	return "", false
}

// invListed reports whether inv lists name, by itself or by a name rule
// (in any case: npm's and pnpm's rules fold it).
func invListed(inv toolInventory, name string) bool {
	for _, e := range inv.entries {
		if e.name == name {
			return true
		}
		if strings.Contains(e.name, "<") && invPatternRe.MatchString(e.name) {
			re := "(?i)^" + invHoleRe.ReplaceAllString(regexp.QuoteMeta(e.name), ".+") + "$"
			if ok, _ := regexp.MatchString(re, name); ok {
				return true
			}
		}
	}
	return false
}

// invSwitchTools are the inventories that must list a code switch's
// spellings and the variables its location rule reads: the tools whose
// rows it can turn off, or Corepack for a switch only a Corepack shim
// reads.
func invSwitchTools(sw codeSwitch) []string {
	switch sw.name {
	case "COREPACK_HOME", "COREPACK_ENV_FILE":
		return []string{"corepack"}
	case "VIRTUAL_ENV", "CONDA_PREFIX":
		return []string{"uv", "poetry"}
	}
	byRow := map[string]string{"yarn ": "yarn", "pnpm ": "pnpm", "npm ": "npm", "pip ": "pip", "uv ": "uv", "poetry ": "poetry",
		"go ": "go", "bun ": "bun", "bundler ": "bundler", "composer ": "composer", "cargo ": "cargo"}
	var tools []string
	for _, r := range sw.rows {
		for p, t := range byRow {
			if strings.HasPrefix(r, p) && !slices.Contains(tools, t) {
				tools = append(tools, t)
			}
		}
	}
	return tools
}

// invNames reports whether detail names name as a whole word.
func invNames(detail, name string) bool {
	word := func(b byte) bool {
		return b == '_' || b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
	}
	for i := 0; ; {
		j := strings.Index(detail[i:], name)
		if j < 0 {
			return false
		}
		j += i
		e := j + len(name)
		if (j == 0 || !word(detail[j-1])) && (e == len(detail) || !word(detail[e])) {
			return true
		}
		i = j + 1
	}
}

// The outcomes TestD60_InventoryAgrees tells apart, strongest first.
const (
	invSawGap      = "GAP"     // a GAP row newly named it
	invSawHook     = "NAMED-R" // the redirect row named it
	invSawSelector = "NAMED-S" // the version-manager row named it
	invSawFamily   = "NAMED-F" // the unreviewed-variables row named it
	// Decision 63.1: the unvouched row named it, and gate rows that were OK
	// are WEAK naming it as unvouched.
	invSawUnvouched = "NAMED-U"
	invSawChanged   = "CHANGED" // a row changed and none named it
	invSawNone      = "NONE"
)

var invSawRank = []string{invSawGap, invSawHook, invSawSelector, invSawFamily, invSawUnvouched, invSawChanged, invSawNone}

func invWant(c invClass) string {
	switch c {
	case invSwitch, invRedirect:
		return invSawGap
	case invHook:
		return invSawHook
	case invSelector:
		return invSawSelector
	case invFamily:
		return invSawFamily
	}
	return invSawNone
}

// invObserve sets name to val in the session of s and says what verify did,
// against base, the report of a clean session.
func invObserve(t *testing.T, s invSetup, base Report, name, val string) string {
	env := maps.Clone(s.env)
	if env == nil {
		env = map[string]string{}
	}
	env[name] = val
	rep := d58Run(t, s.tools, env, s.files, s.links)
	if strings.Contains(d54Text(t, rep), "zzv") && !invShown[name] {
		t.Errorf("%s: a value is printed", name)
	}
	// Each run adds a single variable. A URL-scoped name must be
	// counted on the same rows that used to print it verbatim.
	if strings.Contains(name, "_//") {
		const omitted = "1 name omitted"
		if strings.Contains(d54Text(t, base), "name omitted") || strings.Contains(d54Text(t, rep), name) {
			t.Errorf("ambiguous control or disclosed registry name")
		}
		name = omitted
	}
	was := map[string]Row{}
	for _, r := range base.Rows {
		was[r.Protection] = r
	}
	saw := invSawNone
	rank := func(s string) int { return slices.Index(invSawRank, s) }
	better := func(s string) {
		if rank(s) < rank(saw) {
			saw = s
		}
	}
	seen := map[string]bool{}
	for _, r := range rep.Rows {
		seen[r.Protection] = true
		switch r.Protection {
		case "env config-redirect vars":
			if invNames(r.Detail, name) {
				better(invSawHook)
			}
			continue
		case d59Unrev:
			if invNames(r.Detail, name) {
				better(invSawFamily)
			}
			continue
		case "env version-manager selectors":
			if invNames(r.Detail, name) && r.Status != StatusOK {
				better(invSawSelector)
			}
			continue
		case "env other variables":
			// An informational row does not change any gate (decision 69).
			if r.Status != StatusNA || r.Evidence != EvidenceByDesign {
				t.Errorf("unexpected status for session information: %+v", r)
			}
			continue
		case "env unvouched variables":
			if invNames(r.Detail, name) {
				better(invSawUnvouched)
			}
			continue
		}
		prev, ok := was[r.Protection]
		switch {
		case prev.Status == StatusOK && pre631(r) != r && invNames(r.Detail, name):
			// An OK gate row WEAK only for the unvouched name: what the
			// name's own row says (named, or the unvouched row) counts.
		// A switch may add its own reason to an existing tool GAP.
		case r.Status == StatusGAP && invNames(r.Detail, name) && (prev.Status != StatusGAP || !invNames(prev.Detail, name)):
			better(invSawGap)
		case !ok || prev.Status != r.Status:
			better(invSawChanged)
		}
	}
	for p := range was {
		if !seen[p] && p != "env config-redirect vars" && p != d59Unrev && p != "env version-manager selectors" && p != "env unvouched variables" {
			better(invSawChanged)
		}
	}
	return saw
}

// invShown are the names whose value verify prints by design: with the
// zshenv layer (macOS), the env layer row names a $SHELL that is not zsh
// (zshShells).
var invShown = map[string]bool{"SHELL": goosDarwin}

// invValues are the values an entry is tried with when it gives none: a
// path, a relative one, and the two ends of a switch.
var invValues = []string{"/work/zzv-inv", "zzv-inv", "0", "1"}

// Decisions 60 and 64: the inventory agrees with the code. It is a source
// reading, not a proof that no name is missing (review 7, ZFU2g-8: three
// were); what this checks is that each entry is one name, a name rule
// (<...>) or a file reference, and has a class, a source and a reason; that
// no name is listed twice for the same versions; that each name the code
// acts on (the redirect row's list, every code switch's spellings and the
// variables its location rule reads, each version manager's selectors) is
// in the inventory of the tool it acts for; and that each entry, none
// skipped, does in verify what its class says, against a stub of its tool
// at each version it names, at its own value or else at each of invValues
// (the strongest outcome counts): a switch or a redirect turns a gate row
// GAP naming it, a hook is named on the redirect row, a selector on the
// version-manager row, a family name on the unreviewed-variables row, a
// followed name (at a clean absolute value) is named nowhere, and anything
// else changes no row (decision 64: no class is silent about a name that
// can change what runs). A name rule is tried as invTry makes it, a file
// reference as a name no file references. CONTROL: on 890fd24 the version-manager entries, the split names and
// the reclassified ones fail (round 2E-zshenv-followup2-8 notes).
func TestD60_InventoryDefinitions(t *testing.T) {
	setups := invSetups(t)
	invs := map[string]toolInventory{}
	listed := map[string]bool{}
	for _, inv := range envInventory {
		invs[inv.tool] = inv
		if _, ok := setups[inv.tool]; !ok {
			t.Errorf("%s: no setup", inv.tool)
		}
		if inv.versions == "" || len(inv.entries) == 0 {
			t.Errorf("%s: no versions or no entries", inv.tool)
		}
		dup := map[string]bool{}
		for _, e := range inv.entries {
			k := e.name + "\x00" + e.ver
			if dup[k] {
				t.Errorf("%s: %s (%s) listed twice", inv.tool, e.name, e.ver)
			}
			dup[k] = true
			listed[e.name] = true
			if e.class < invAllow || e.class > invFileRef || e.src == "" || e.why == "" {
				t.Errorf("%s: %s: class %d, src %q, why %q", inv.tool, e.name, e.class, e.src, e.why)
			}
			if _, ok := invTry(e); !ok {
				t.Errorf("%s: %q is neither a name, a name rule nor a file reference", inv.tool, e.name)
			}
		}
	}
	for _, n := range redirectEnvVars {
		if !listed[n] {
			t.Errorf("%s is on the redirect row's list and in no inventory", n)
		}
	}
	for _, sw := range codeSwitches {
		tools := invSwitchTools(sw)
		if len(tools) == 0 {
			t.Errorf("%s: a code switch for no tool's rows", sw.name)
		}
		for _, n := range append(append([]string{sw.name}, sw.also...), sw.vars...) {
			for _, tool := range tools {
				if !invListed(invs[tool], n) {
					t.Errorf("%s is a code switch's spelling or variable for %s and not in its inventory", n, tool)
				}
			}
		}
	}
	for _, m := range versionManagers {
		names := append(slices.Clone(m.selectors), slices.Collect(maps.Keys(m.homeOnly))...)
		if m.pattern != nil {
			names = append(names, strings.ToUpper(m.name)+"_QQKEY_VERSION")
		}
		for _, n := range names {
			if !invListed(invs[m.name], n) {
				t.Errorf("%s is a %s selector and not in its inventory", n, m.name)
			}
		}
	}
}

// This part also needs system files and root-owned XDG defaults.
func TestD60_InventoryAgrees(t *testing.T) {
	// MEASURED there in ten parts on 2026-12-29: the outcome differs from the list
	// for Corepack, which has another shim, for APPDATA and LOCALAPPDATA, which the
	// tools read there, and for XDG_CACHE_HOME and XDG_DATA_HOME, which uv, pip,
	// Poetry, Composer, Go and Yarn do not.
	testfs.NotOnWindows(t, "takes 25 minutes there, and the list is of what the tools read on Linux and macOS")
	testfs.RequireRoot(t)
	setups := invSetups(t)
	// One job per entry and version: the setups of its tool at a version the
	// entry names (uv has two at one version), at each value; the strongest
	// outcome counts.
	type setupRun struct {
		s    invSetup
		base Report
	}
	type job struct {
		tool, ver string
		e         invEntry
		runs      []setupRun
	}
	var jobs []job
	for _, inv := range envInventory {
		var runs []setupRun
		for _, s := range setups[inv.tool] {
			runs = append(runs, setupRun{s, d58Run(t, s.tools, s.env, s.files, s.links)})
		}
		for _, e := range inv.entries {
			byVer := map[string]*job{}
			var vers []string
			for _, r := range runs {
				if r.s.ver != "" && e.ver != "" && !strings.Contains(e.ver, r.s.ver) {
					continue
				}
				if byVer[r.s.ver] == nil {
					byVer[r.s.ver] = &job{tool: inv.tool, ver: r.s.ver, e: e}
					vers = append(vers, r.s.ver)
				}
				byVer[r.s.ver].runs = append(byVer[r.s.ver].runs, r)
			}
			if len(vers) == 0 {
				t.Errorf("%s: %s (%s): no setup has its version", inv.tool, e.name, e.ver)
			}
			for _, v := range vers {
				jobs = append(jobs, *byVer[v])
			}
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	ch := make(chan job)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				name, _ := invTry(j.e)
				vals := invValues
				switch {
				case j.e.val != "":
					vals = []string{j.e.val}
				case j.e.class == invFollowed:
					// Followed as the tool follows it: a clean absolute
					// value is no switch (a relative XDG_CONFIG_HOME is,
					// as its own entry's reason says). A file row names
					// the path it read (ZFU2f-9), so no zzv here.
					vals = []string{"/work/qq-followed"}
				}
				saw := invSawNone
				for _, r := range j.runs {
					for _, v := range vals {
						if o := invObserve(t, r.s, r.base, name, v); slices.Index(invSawRank, o) < slices.Index(invSawRank, saw) {
							saw = o
						}
					}
				}
				want := invWant(j.e.class)
				if strings.HasPrefix(j.e.why, "macOS only:") && !goosDarwin || strings.HasPrefix(j.e.why, "Linux only:") && goosDarwin {
					want = invSawNone
				}
				if v := vouchFor(name); want == invSawNone && saw == invSawUnvouched && (v == nil || v.ok != nil) {
					// Decision 63.1: harmless to this tool, but not vouched
					// for (another program may read it), or vouched only at
					// values other than the ones set here (d631_test.go
					// tests those).
					want = invSawUnvouched
				}
				if j.e.class == invFollowed && saw == invSawChanged {
					saw = invSawNone // it moves what verify reads, naming nothing
				}
				if saw != want {
					mu.Lock()
					t.Errorf("INV\t%s\t%s\t%s\twant %s\tgot %s", j.tool, j.e.name, j.ver, want, saw)
					mu.Unlock()
				}
			}
		}()
	}
	for _, j := range jobs {
		ch <- j
	}
	close(ch)
	wg.Wait()
}
