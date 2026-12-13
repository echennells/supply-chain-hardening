//go:build linux || darwin

package verify

import (
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// invSetup is a stub of one tool at one version, with the files that make
// its rows what sch apply leaves.
type invSetup struct {
	ver          string // "" for any version the entry names
	tools        map[string]map[string]string
	files, links map[string]string
}

// invSetups gives, for each inventory, the stubs its entries are run
// against: an entry runs against each setup whose version it names.
func invSetups(t *testing.T) map[string][]invSetup {
	cut := fixedNow.Add(-55 * 3600e9).UTC().Format("2006-01-02T15:04:05Z")
	cargo := invSetup{tools: map[string]map[string]string{"cargo": {"--version": "cargo 1.100.1\n"}},
		files: map[string]string{"/home/u/.cargo/cooldown.toml": "[registry]\nglobal-min-publish-age = \"3 days\"\n"}}
	bundle := invSetup{tools: d55Bundle, files: map[string]string{"/home/u/.bundle/config": d55BundleConfig}}
	return map[string][]invSetup{
		"npm":  {{ver: "11.21.3", tools: d59NpmPrefix}},
		"pnpm": {{ver: "10.34.10", tools: d59Pnpm("10.34.10")}, {ver: "11.29.1", tools: d59Pnpm("11.29.1")}, {ver: "12.29.0", tools: d59Pnpm("12.29.0")}},
		"yarn": {{ver: "4.19.0", tools: zfu3Yarn}, {ver: "1.22.22", tools: map[string]map[string]string{"yarn": {"--version": "1.22.22\n"}}}},
		"corepack": {{tools: d60PnpmShim.tools, files: d60PnpmShim.files, links: d60PnpmShim.links},
			{tools: d60YarnShim.tools, files: d60YarnShim.files, links: d60YarnShim.links}},
		"bun": {{tools: map[string]map[string]string{"bun": {"--version": "1.4.5\n"}},
			files: map[string]string{"/home/u/.bunfig.toml": "[install]\nignoreScripts = true\nminimumReleaseAge = 172800\n"}}},
		"go":             {{tools: map[string]map[string]string{"go": {d60GoEnvArgs: d60GoEnvOut}}}},
		"cargo":          {cargo},
		"cargo-cooldown": {cargo},
		"rustup":         {cargo},
		// A pip.conf under the path value: pip 26.3.1 on macOS reads one in
		// XDG_DATA_HOME and each XDG_DATA_DIRS entry, and verify flags only
		// a directory that may hold one.
		"pip": {{ver: "26.3.1", tools: zfu3Pip(t), files: map[string]string{"/work/zzv-inv/pip/pip.conf": "[global]\n"}}},
		"uv": {{tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}},
			files: map[string]string{"/home/u/.config/uv/uv.toml": "no-build = true\nexclude-newer = \"" + cut + "\"\nindex-strategy = \"first-index\"\n"}}},
		"poetry": {{tools: map[string]map[string]string{"poetry": {"--no-plugins --version": "Poetry (version 2.5.3)\n"}},
			files: map[string]string{"/home/u/.config/pypoetry/config.toml": "[solver]\nmin-release-age = 2\n"}}},
		"composer": {{tools: map[string]map[string]string{"composer": {
			"--no-ansi --no-plugins --version":              "Composer version 2.11.4 2026-12-01\n",
			"--no-ansi --no-plugins config --global --list": "[audit.block-insecure] true\n[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n[policy.cooldown.block] true\n",
		}}, files: map[string]string{"/home/u/.composer/config.json": `{"config":{"policy":{"cooldown":{"period":172800,"block":true}}}}`}}},
		"bundler":  {bundle},
		"rubygems": {bundle},
		"ruby":     {bundle},
	}
}

var invNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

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

// The outcomes TestD60_InventoryTotal tells apart, strongest first.
const (
	invSawGap     = "GAP"     // a gate row turned GAP naming it
	invSawHook    = "NAMED-R" // the redirect row named it
	invSawFamily  = "NAMED-F" // the unreviewed-variables row named it
	invSawChanged = "CHANGED" // a row changed and none named it
	invSawNone    = "NONE"
)

func invWant(c invClass) string {
	switch c {
	case invSwitch, invRedirect:
		return invSawGap
	case invHook:
		return invSawHook
	case invFamily:
		return invSawFamily
	}
	return invSawNone
}

// invObserve sets name to val in the session of s and says what verify did,
// against base, the report of a clean session.
func invObserve(t *testing.T, s invSetup, base Report, name, val string) string {
	rep := d58Run(t, s.tools, map[string]string{name: val}, s.files, s.links)
	if strings.Contains(d54Text(t, rep), "zzv") && !invShown[name] {
		t.Errorf("%s: a value is printed", name)
	}
	was := map[string]string{}
	for _, r := range base.Rows {
		was[r.Protection] = r.Status
	}
	saw := invSawNone
	rank := func(s string) int {
		return slices.Index([]string{invSawGap, invSawHook, invSawFamily, invSawChanged, invSawNone}, s)
	}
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
		}
		st, ok := was[r.Protection]
		switch {
		case r.Status == StatusGAP && st != StatusGAP && invNames(r.Detail, name):
			better(invSawGap)
		case !ok || st != r.Status:
			better(invSawChanged)
		}
	}
	for p := range was {
		if !seen[p] && p != "env config-redirect vars" && p != d59Unrev {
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

// Decision 60: the inventory is total for the names it lists. Each entry
// has a class, a source and a reason; no name is listed twice for the same
// versions; each name the code acts on (the redirect row's list, every code
// switch's spellings) is listed; and each named entry does in verify what
// its class says, against a stub of its tool at each version it names,
// at its own value or else at each of invValues (the strongest outcome
// counts): a switch or a redirect turns a gate row GAP naming it, a hook is
// named on the redirect row, a family name on the unreviewed-variables row,
// and anything else changes no row. CONTROL: on ad6f60f there is no
// inventory.
func TestD60_InventoryTotal(t *testing.T) {
	setups := invSetups(t)
	listed := map[string]bool{}
	for _, inv := range envInventory {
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
			if e.class < invAllow || e.class > invFollowed || e.src == "" || e.why == "" {
				t.Errorf("%s: %s: class %d, src %q, why %q", inv.tool, e.name, e.class, e.src, e.why)
			}
		}
	}
	for _, n := range redirectEnvVars {
		if !listed[n] {
			t.Errorf("%s is on the redirect row's list and in no inventory", n)
		}
	}
	for _, sw := range codeSwitches {
		for _, n := range append(append([]string{sw.name}, sw.also...), sw.vars...) {
			if !listed[n] {
				t.Errorf("%s is a code switch's spelling and in no inventory", n)
			}
		}
	}

	type job struct {
		tool string
		e    invEntry
		s    invSetup
		base Report
	}
	var jobs []job
	for _, inv := range envInventory {
		for _, s := range setups[inv.tool] {
			base := d58Run(t, s.tools, nil, s.files, s.links)
			for _, e := range inv.entries {
				if !invNameRe.MatchString(e.name) || e.class == invFollowed {
					continue
				}
				if s.ver != "" && e.ver != "" && !strings.Contains(e.ver, s.ver) {
					continue
				}
				jobs = append(jobs, job{inv.tool, e, s, base})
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
				vals := invValues
				if j.e.val != "" {
					vals = []string{j.e.val}
				}
				saw := invSawNone
				for _, v := range vals {
					if o := invObserve(t, j.s, j.base, j.e.name, v); slices.Index([]string{invSawGap, invSawHook, invSawFamily, invSawChanged, invSawNone}, o) <
						slices.Index([]string{invSawGap, invSawHook, invSawFamily, invSawChanged, invSawNone}, saw) {
						saw = o
					}
				}
				want := invWant(j.e.class)
				if strings.HasPrefix(j.e.why, "macOS only:") && !goosDarwin || strings.HasPrefix(j.e.why, "Linux only:") && goosDarwin {
					want = invSawNone
				}
				if saw != want {
					mu.Lock()
					t.Errorf("INV\t%s\t%s\t%s\twant %s\tgot %s", j.tool, j.e.name, j.s.ver, want, saw)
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
