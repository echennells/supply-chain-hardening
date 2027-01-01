//go:build linux || darwin || windows

package verify

// Review 2E-zshenv-2, verify's half: ZSH2-2 (decision 43: only protective
// settings count), ZSH2-3 (verify reads /etc/zshenv as far as root takes
// it), ZSH2-4 (what an earlier apply's block leaves in force) and ZSH2-5 (the
// nix-darwin words on a link only).

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// fullLayer renders the env layer with every variable it can hold: the
// profile.d script, /etc/zshenv holding only sch's block, and the block's
// variables with their values.
func fullLayer(t *testing.T) (profile, zshenv string, vars []envfile.Var) {
	t.Helper()
	return layerWith(t, func(*render.Settings) {})
}

// layerWith is fullLayer with the settings changed by set first.
func layerWith(t *testing.T, set func(*render.Settings)) (profile, zshenv string, vars []envfile.Var) {
	t.Helper()
	s := render.Defaults()
	yes := true
	s.AgentHost, s.PythonSafePath = true, &yes // UV_EXCLUDE_NEWER and PYTHONSAFEPATH
	s.GoFlagsMod = "readonly"
	s.Decisions.CargoWait, s.Decisions.NpmIgnoreExtension = true, true
	set(&s)
	files, err := render.Render(s, render.Facts{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	var blk []byte
	for _, f := range files {
		switch f.Name {
		case render.ProfileEnv:
			profile = string(f.Data)
		case render.ZshenvBlock:
			blk = f.Data
		}
	}
	z, err := envfile.Zshenv.Apply(nil, false, blk)
	if err != nil {
		t.Fatal(err)
	}
	if vars, err = envfile.ZshenvVars(blk); err != nil {
		t.Fatal(err)
	}
	return profile, string(z), vars
}

// Every variable the env layer can hold is a preference or protective, in
// one list only, and neither list names one it cannot hold: a new variable
// fails here until it is classified (an unclassified one counts as
// protective meanwhile).
func TestZSH2_2EveryVariableIsClassified(t *testing.T) {
	_, _, vars := fullLayer(t)
	var names []string
	for _, v := range vars {
		names = append(names, v.Name)
		if envPreferences[v.Name] == slices.Contains(envProtective, v.Name) {
			t.Errorf("%s: preference %v, protective %v", v.Name, envPreferences[v.Name], slices.Contains(envProtective, v.Name))
		}
	}
	for n := range envPreferences {
		if !slices.Contains(names, n) {
			t.Errorf("preference %s is not a variable of the env layer", n)
		}
	}
	for _, n := range envProtective {
		if !slices.Contains(names, n) {
			t.Errorf("protective %s is not a variable of the env layer", n)
		}
	}
	if len(names) != len(envPreferences)+len(envProtective) {
		t.Errorf("%d variables, %d classified", len(names), len(envPreferences)+len(envProtective))
	}
	if envPreference("SOME_NEW_VARIABLE") {
		t.Error("an unknown name is a preference")
	}
	var prefs []string
	for n := range envPreferences {
		prefs = append(prefs, n)
	}
	slices.Sort(prefs)
	if want := slices.Sorted(slices.Values(zsh22Preferences)); !slices.Equal(prefs, want) {
		t.Errorf("the preferences %q, the review's %q", prefs, want)
	}
}

const zsh22Mark = "zsh22-value-never-printed"

// zsh22Preferences is decision 43's classification as this round settled
// it (notes: 2e-zshenv-followup-round-1.md), less NPM_CONFIG_SAVE_EXACT,
// which decision 47 makes protective, held here apart from envclass.go: the
// behaviour test expects a preference's note for these and WEAK for every
// other variable, so a protective variable moved to the preferences fails
// it, whatever envclass.go says.
var zsh22Preferences = []string{
	"NPM_CONFIG_AUDIT", "NPM_CONFIG_FUND", "NPM_CONFIG_UPDATE_NOTIFIER",
	"PIP_DISABLE_PIP_VERSION_CHECK", "PYTHONDONTWRITEBYTECODE", "UV_LINK_MODE",
}

// Decision 43 (ZSH2-2): with the whole env layer in force but one variable
// (another value, or unset), on both platforms: a protective one makes the
// row WEAK naming it; a preference leaves it OK, with a note naming it that
// says it does not count. Every variable is tried, so moving any protective
// one to the preferences fails here. No value is printed in any row.
// CONTROL: on 3807685 every preference case was WEAK (review 2E-zshenv-2
// MEASURED UV_LINK_MODE=hardlink WEAK on macos-15).
func TestZSH2_2OnlyProtectiveSettingsCount(t *testing.T) {
	testfs.NotOnWindows(t, "sch prints no line for a shell of Unix on Windows")
	testfs.RequireRoot(t)
	profile, zshenv, vars := fullLayer(t)
	want := map[string]string{}
	for _, v := range vars {
		want[v.Name] = v.Value
	}
	for _, zsh := range []bool{false, true} {
		withZshenvLayer(t, zsh)
		files := map[string]string{"/etc/profile.d/supply-chain-hardening.sh": profile}
		if zsh {
			files = map[string]string{"/etc/zshenv": zshenv}
		}
		run := func(env map[string]string) (Row, Report) {
			env["PATH"], env["SHELL"] = "/usr/bin", "/bin/zsh"
			rep := envLayerRunFiles(t, files, env)
			raw, _ := json.Marshal(rep)
			if strings.Contains(string(raw), zsh22Mark) {
				t.Fatalf("zsh %v: a value is printed:\n%s", zsh, raw)
			}
			return findRow(t, rep, "env layer propagation"), rep
		}
		// session is the env layer's values, but name's, which is another
		// value or unset.
		session := func(name string, unset bool) map[string]string {
			env := map[string]string{}
			for k, v := range want {
				env[k] = v
			}
			switch {
			case name == "":
			case unset:
				delete(env, name)
			case name == "PYTHONSAFEPATH":
				// Decision 45: any value but an empty one is as strict
				// as the layer's (TestD45_StricterProtectiveValueIsANote).
				env[name] = ""
			default:
				env[name] = zsh22Mark
			}
			return env
		}
		all, _ := run(session("", false))
		if all.Status != StatusOK || strings.Contains(all.Detail, "note:") || !strings.HasPrefix(all.Detail, "all ") {
			t.Fatalf("zsh %v: the whole layer: %+v", zsh, all)
		}
		for _, v := range vars {
			for _, unset := range []bool{false, true} {
				row, _ := run(session(v.Name, unset))
				pref := slices.Contains(zsh22Preferences, v.Name)
				switch {
				case pref && unset:
					if row.Status != StatusOK || !strings.Contains(row.Detail, "note: of the env layer's preference variables, 1 not set ("+v.Name+")") ||
						!strings.Contains(row.Detail, "does not count against the host (decision 43)") {
						t.Fatalf("zsh %v: preference %s unset: %+v", zsh, v.Name, row)
					}
				case pref:
					if row.Status != StatusOK || !strings.Contains(row.Detail, "note: of the env layer's preference variables, 1 with this session's own value ("+v.Name+")") ||
						!strings.Contains(row.Detail, "does not count against the host (decision 43)") {
						t.Fatalf("zsh %v: preference %s with its own value: %+v", zsh, v.Name, row)
					}
				case unset:
					if row.Status != StatusWEAK || !strings.Contains(row.Detail, "(missing: "+v.Name+")") || strings.Contains(row.Detail, "note:") {
						t.Fatalf("zsh %v: protective %s unset: %+v", zsh, v.Name, row)
					}
				default:
					if row.Status != StatusWEAK || !strings.Contains(row.Detail, "1 set to a value other than the env layer's ("+v.Name+")") || strings.Contains(row.Detail, "note:") {
						t.Fatalf("zsh %v: protective %s with another value: %+v", zsh, v.Name, row)
					}
				}
			}
		}
		// Both at once: WEAK for the protective one, the note for the
		// preferences, an empty value being another value.
		env := session("GOSUMDB", false)
		env["UV_LINK_MODE"], env["NPM_CONFIG_FUND"], env["PYTHONDONTWRITEBYTECODE"] = "hardlink", "true", ""
		delete(env, "PIP_DISABLE_PIP_VERSION_CHECK")
		row, _ := run(env)
		if row.Status != StatusWEAK || !strings.Contains(row.Detail, "(GOSUMDB)") ||
			!strings.Contains(row.Detail, "3 with this session's own value (NPM_CONFIG_FUND, PYTHONDONTWRITEBYTECODE, UV_LINK_MODE) and 1 not set (PIP_DISABLE_PIP_VERSION_CHECK)") {
			t.Fatalf("zsh %v: both: %+v", zsh, row)
		}
	}
}

// zsh2Record is root's record.json asking for the env layer, naming
// /etc/zshenv as a file root wrote when wrote.
func zsh2Record(wrote bool) string {
	files := "{}"
	if wrote {
		files = `{"/etc/zshenv":{"sha256":"` + strings.Repeat("ab", 32) + `","prior":"absent"}}`
	}
	return `{"schema":"sch.root-record/v1","intent":{"applied_at":"2026-12-08T00:00:00Z","release_age_hours":48,"env_layer":true,"home_only":false},"files":` + files + `}`
}

// zsh2Run runs verify over a tree holding root's record and what plant
// makes, as euid, with the session env.
func zsh2Run(t *testing.T, euid int, wrote bool, env map[string]string, plant func(*testfs.Tree)) Report {
	t.Helper()
	tr := testfs.New(t)
	tr.Dirs("/etc", "/etc/profile.d", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/work/ws", "/home", "/home/u", root.RecordDir)
	tr.File(root.RecordDir+"/"+root.RecordName, zsh2Record(wrote), 0, 0, 0o644)
	plant(tr)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	env["PATH"], env["SHELL"] = "/usr/bin", "/bin/zsh"
	return Run(Options{blockSource: true,
		Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: euid,
		Home: "/home/u", JVMHome: "/home/u", WorkDir: "/work/ws", Hostname: "h", Now: fixedNow, Env: env,
		RunToolFn: func(string, []string, ...string) (string, bool) { return "", false },
	})
}

// ZSH2-3: root takes a /etc/zshenv up to 16 MiB and writes its block in it;
// verify read it only up to 256 KiB, so a 300 KiB file with sch's block was a
// GAP in both rows. Now verify reads as far as root takes, and a larger file
// is a gap that says so, as root leaves it alone (decision 36). CONTROL: on
// 3807685 the 300 KiB file was GAP "larger than sch verify reads (256 KiB)"
// in both rows (the review MEASURED it on macos-15).
func TestZSH2_3VerifyReadsAsFarAsRootTakes(t *testing.T) {
	testfs.NotOnWindows(t, "sch prints no line for a shell of Unix on Windows")
	testfs.RequireRoot(t)
	withZshenvLayer(t, true)
	env := func() map[string]string {
		return map[string]string{"NPM_CONFIG_IGNORE_SCRIPTS": "true", "GOTOOLCHAIN": "local"}
	}
	pad := func(n int) string { return strings.Repeat("# a host comment, padding the file out\n", n/39+1) }
	big := func(tr *testfs.Tree) { tr.File("/etc/zshenv", zshenvWithBlock+pad(300<<10), 0, 0, 0o644) }
	if row := findRow(t, zsh2Run(t, 1000, true, env(), big), "env layer propagation"); row.Status != StatusOK {
		t.Fatalf("300 KiB, the propagation row: %+v", row)
	}
	if row := findRow(t, zsh2Run(t, 0, true, env(), big), "env layer zshenv block"); row.Status != StatusWEAK || !strings.Contains(row.Detail, "actively sets GOTOOLCHAIN=local") {
		t.Fatalf("300 KiB, the block row: %+v", row)
	}
	// Why a large file is not taken is told as of a small one.
	bigCR := func(tr *testfs.Tree) { tr.File("/etc/zshenv", zshenvWithBlock+pad(300<<10)+"# a\r\n", 0, 0, 0o644) }
	if row := findRow(t, zsh2Run(t, 1000, false, env(), bigCR), "env layer propagation"); row.Status != StatusGAP || !strings.Contains(row.Detail, "control character") || strings.Contains(row.Detail, "larger") {
		t.Fatalf("300 KiB with a CR: %+v", row)
	}
	huge := func(tr *testfs.Tree) { tr.File("/etc/zshenv", zshenvWithBlock+pad(root.MaxZshenvBytes), 0, 0, 0o644) }
	for _, euid := range []int{1000, 0} {
		name := "env layer propagation"
		if euid == 0 {
			name = "env layer zshenv block"
		}
		row := findRow(t, zsh2Run(t, euid, false, env(), huge), name)
		if row.Status != StatusGAP || !strings.Contains(row.Detail, "/etc/zshenv is larger than sch takes (16 MiB), which sch does not take as it is, so sch apply leaves the env layer out (decision 36)") {
			t.Fatalf("euid %d, over 16 MiB: %+v", euid, row)
		}
	}
}

// ZSH2-4: the host changed a /etc/zshenv sch wrote, in a way sch does not
// take. The block an earlier apply wrote is still in force (MEASURED by the
// review: a new zsh gets its values); both rows now say so, the root row no
// longer says the value is missing, and neither says that --env-layer=false
// goes without it (MEASURED on macos-15: 215150e's rows still said that). CONTROL: on 3807685 the root row said "exists but is
// missing expected active hardening (NPM_CONFIG_IGNORE_SCRIPTS=true in sch's
// block)" and the propagation row "sch apply leaves the env layer out".
func TestZSH2_4VerifySaysAnEarlierBlockStays(t *testing.T) {
	testfs.NotOnWindows(t, "sch prints no line for a shell of Unix on Windows")
	testfs.RequireRoot(t)
	withZshenvLayer(t, true)
	cr := func(tr *testfs.Tree) { tr.File("/etc/zshenv", zshenvWithBlock+"# a\r\n", 0, 0, 0o644) }
	link := func(tr *testfs.Tree) {
		tr.File("/etc/zz-static-zshenv", zshenvWithBlock, 0, 0, 0o644)
		tr.Link("/etc/zshenv", "zz-static-zshenv", 0, 0)
	}
	intact := "sch's block from an earlier apply is still in it, with that apply's values, and in force for every zsh that reads the file; while the file is so, sch apply neither updates it nor, with --env-layer=false, takes it out"
	kept := "an earlier apply wrote sch's block in it (root's record names the file): what of that block the change kept is still in force"
	for _, tc := range []struct {
		name  string
		plant func(*testfs.Tree)
		want  string
	}{{"a CR", cr, intact}, {"a link to a copy", link, kept}} {
		for _, euid := range []int{1000, 0} {
			name := "env layer propagation"
			if euid == 0 {
				name = "env layer zshenv block"
			}
			env := map[string]string{"NPM_CONFIG_IGNORE_SCRIPTS": "true", "GOTOOLCHAIN": "local"}
			row := findRow(t, zsh2Run(t, euid, true, env, tc.plant), name)
			if row.Status != StatusGAP || !strings.Contains(row.Detail, tc.want) || strings.Contains(row.Detail, "missing expected active hardening") ||
				strings.Contains(row.Detail, "to go without it") || !strings.Contains(row.Detail, "so sch apply writes no new block in it (decision 36)") {
				t.Fatalf("%s, euid %d: %+v", tc.name, euid, row)
			}
			// CONTROL: a file root's record does not name says nothing of
			// an earlier block.
			row = findRow(t, zsh2Run(t, euid, false, env, tc.plant), name)
			if row.Status != StatusGAP || strings.Contains(row.Detail, "earlier apply") || !strings.Contains(row.Detail, "apply with --env-layer=false to go without it") {
				t.Fatalf("%s, euid %d, no record of it: %+v", tc.name, euid, row)
			}
		}
	}
}

// ZSH2-4: a file this account may not read says so, and nothing of an
// earlier block it cannot see, record or not.
func TestZSH2_4UnreadableSaysNothingOfAnEarlierBlock(t *testing.T) {
	for _, wrote := range []bool{false, true} {
		z := zshenvSeen{readErr: &safefs.Error{Path: "/etc/zshenv", Reason: "cannot be opened", Err: unix.EACCES}, mode: 0o600, wrote: wrote}
		why, again := z.why()
		if again || !strings.Contains(why, "this account cannot read /etc/zshenv (mode 0600)") || strings.Contains(why, "earlier apply") {
			t.Fatalf("wrote %v: %q (again %v)", wrote, why, again)
		}
	}
	// CONTROL: a link sch's record names does.
	z := zshenvSeen{ent: safefs.Entry{Kind: safefs.Symlink}, wrote: true}
	if why, _ := z.why(); !strings.Contains(why, "an earlier apply wrote sch's block in it") || strings.Contains(why, "to go without it") {
		t.Fatalf("CONTROL: a link: %q", why)
	}
}

// ZSH2-5: "(nix-darwin makes ... there)" is said of a link only, not of a
// FIFO or a directory. CONTROL: on 3807685 a FIFO read "is a special file
// (nix-darwin makes a link there)".
func TestZSH2_5NixDarwinOnlyForALink(t *testing.T) {
	testfs.NotOnWindows(t, "sch prints no line for a shell of Unix on Windows")
	testfs.RequireRoot(t)
	withZshenvLayer(t, true)
	got := map[string]string{}
	for name, plant := range map[string]func(*testfs.Tree){
		"link":      func(tr *testfs.Tree) { tr.Link("/etc/zshenv", "nowhere", 0, 0) },
		"fifo":      func(tr *testfs.Tree) { tr.FIFO("/etc/zshenv", 0, 0, 0o644) },
		"directory": func(tr *testfs.Tree) { tr.Dir("/etc/zshenv", 0, 0, 0o755) },
	} {
		got[name] = findRow(t, zsh2Run(t, 1000, false, map[string]string{}, plant), "env layer propagation").Detail
	}
	if !strings.HasPrefix(got["link"], "/etc/zshenv is a symbolic link (nix-darwin makes one there), which sch does not take") {
		t.Fatalf("link: %q", got["link"])
	}
	for _, n := range []string{"fifo", "directory"} {
		if strings.Contains(got[n], "nix-darwin") || !strings.Contains(got[n], ", which sch does not take as it is") {
			t.Fatalf("%s: %q", n, got[n])
		}
	}
}
