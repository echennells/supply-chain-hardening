package wrapper

import (
	"encoding/json"
	"errors"
	"io"
	filepath "path"
	"regexp"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// place is what a call finds around it: the folder it was made in, the
// session, and the account's home. The project's files decide only which of
// our own flags fit. A file that cannot be read counts as missing, and then the
// tool gets the flags as if there were none.
type place struct {
	r          *trust.Resolver
	work, home string
	env        map[string]string
	npmrcDays  int          // the wait in ~/.npmrc, as Deno reads it
	say        func(string) // one line for the person
}

const maxProjectFile = 1 << 20

func (p place) look(path string) (trust.Peeked, bool) {
	if p.r == nil || !strings.HasPrefix(path, "/") {
		return trust.Peeked{}, false
	}
	got, err := p.r.Peek(path, maxProjectFile)
	return got, err == nil && got.Info.IsRegular()
}

func below(dir, name string) string {
	if strings.HasPrefix(name, "/") {
		return filepath.Clean(name)
	}
	return filepath.Join(dir, name)
}

var (
	cargoWorkspace = regexp.MustCompile(`(?m)^[ \t]*\[[ \t]*workspace[ \t]*[\].]`)
	cargoTable     = regexp.MustCompile(`(?m)^[ \t]*\[[ \t]*workspace[ \t]*\]`)
	cargoNextTable = regexp.MustCompile(`(?m)^[ \t]*\[`)
	cargoComment   = regexp.MustCompile(`(?m)(^|[ \t,\[])#.*$`)
	cargoPointer   = regexp.MustCompile(`(?m)^[ \t]*workspace[ \t]*=[ \t]*["']([^"'\n]+)["']`)
	cargoNames     = regexp.MustCompile(`"([^"\n]*)"|'([^'\n]*)'`)
	cargoLists     = map[string]*regexp.Regexp{
		"exclude": regexp.MustCompile(`(?ms)^[ \t]*exclude[ \t]*=[ \t]*\[(.*?)\]`),
		"members": regexp.MustCompile(`(?ms)^[ \t]*members[ \t]*=[ \t]*\[(.*?)\]`),
	}
)

// cargoTakes reports whether the workspace in dir takes in the package in own.
// Cargo asks only whether "exclude" names a folder above it that "members"
// does not name too.
func cargoTakes(toml []byte, dir, own string) bool {
	at := cargoTable.FindIndex(toml)
	if dir == own || at == nil {
		return true
	}
	table := toml[at[1]:]
	if end := cargoNextTable.FindIndex(table); end != nil {
		table = table[:end[0]]
	}
	table = cargoComment.ReplaceAll(table, []byte("$1"))
	names := func(list string) bool {
		m := cargoLists[list].FindSubmatch(table)
		if m == nil {
			return false
		}
		return slices.ContainsFunc(cargoNames.FindAllSubmatch(m[1], -1), func(n [][]byte) bool {
			return strings.HasPrefix(own+"/", below(dir, string(n[1])+string(n[2]))+"/")
		})
	}
	return !names("exclude") || names("members")
}

// cargoLock reports whether this call has a Cargo.lock to keep to, and whether
// a Cargo.toml it belongs to is newer. Cargo has one lock file for a package:
// beside the Cargo.toml of its workspace, or else beside its own. One further
// up that belongs to another project does not count.
func (p place) cargoLock(args []string) (found, stale bool) {
	if !strings.HasPrefix(p.work, "/") {
		return false, false
	}
	dir, manifest := p.work, ""
	for i, a := range args {
		if a == "--" {
			break
		}
		if v, ok := strings.CutPrefix(a, "--manifest-path="); ok {
			manifest = v
		} else if i+1 < len(args) && a == "--manifest-path" {
			manifest = args[i+1]
		} else if i+1 < len(args) && a == "-C" {
			dir = below(dir, args[i+1])
		}
	}
	if manifest != "" {
		dir = filepath.Dir(below(dir, manifest))
	}
	lockIn := func(dir string, newest int64) (bool, bool) {
		lock, ok := p.look(filepath.Join(dir, "Cargo.lock"))
		return ok, ok && newest > lock.Modified
	}
	own, changed := "", int64(0)
	for {
		if toml, ok := p.look(filepath.Join(dir, "Cargo.toml")); ok {
			if own == "" {
				own, changed = dir, toml.Modified
				if m := cargoPointer.FindSubmatch(toml.Head); m != nil {
					return lockIn(below(dir, string(m[1])), changed)
				}
			}
			if cargoWorkspace.Match(toml.Head) && cargoTakes(toml.Head, dir, own) {
				return lockIn(dir, max(changed, toml.Modified))
			}
		}
		if dir == "/" {
			break
		}
		dir = filepath.Dir(dir)
	}
	if own == "" {
		return false, false
	}
	return lockIn(own, changed)
}

// Every built-in command and alias of Composer 2.1.14 to 2.11.2, each with the
// command it stands for. Keep it equal to the list in action/harden.sh.
var composerBuiltins = func() map[string]string {
	m := map[string]string{}
	for _, n := range strings.Fields("_complete about archive audit browse bump cc check-platform-reqs clear-cache clearcache completion config create-project depends diagnose dump-autoload dumpautoload exec fund global help home i info init install licenses list outdated policy prohibits r reinstall remove repo repository require rm run run-script search self-update selfupdate show status suggests u uninstall update upgrade validate why why-not") {
		m[n] = n
	}
	for alias, n := range map[string]string{"i": "install", "u": "update", "upgrade": "update", "r": "require", "rm": "remove", "uninstall": "remove",
		"dumpautoload": "dump-autoload", "selfupdate": "self-update", "cc": "clear-cache", "clearcache": "clear-cache", "info": "show", "why": "depends",
		"why-not": "prohibits", "run": "run-script", "home": "browse", "repo": "repository"} {
		m[alias] = n
	}
	return m
}()

// composerBuiltin is the built-in command for which cmd stands, as Composer's
// console finds it: by its name, or by the start of the name of one command.
// several says that more than one starts like that, which Composer refuses.
func composerBuiltin(cmd string) (name string, several bool) {
	if n, ok := composerBuiltins[cmd]; ok {
		return n, false
	}
	if cmd == "" {
		return "", false
	}
	for n, stands := range composerBuiltins {
		if strings.HasPrefix(n, strings.ToLower(cmd)) {
			if name != "" && name != stands {
				return "", true
			}
			name = stands
		}
	}
	return name, false
}

// composerProject is the project's composer.json, by its keys. PHP tells upper
// from lower case in a key, and so do these maps: a struct of Go would not.
func (p place) composerProject(args []string) map[string]json.RawMessage {
	dir, given := p.work, false
	for i, a := range args {
		if a == "--" {
			break
		}
		if v, ok := strings.CutPrefix(a, "--working-dir="); ok {
			dir, given = below(dir, v), true
		} else if i+1 < len(args) && (a == "-d" || a == "--working-dir") {
			dir, given = below(dir, args[i+1]), true
		} else if v, ok := strings.CutPrefix(a, "-d"); ok && v != "" {
			dir, given = below(dir, v), true
		}
	}
	name := p.env["COMPOSER"]
	if name == "" {
		name = "composer.json"
	}
	file, ok := p.look(below(dir, name))
	for !ok && !given && !strings.HasPrefix(name, "/") && strings.HasPrefix(dir, "/") && dir != "/" {
		if dir = filepath.Dir(dir); dir == p.home {
			break
		}
		file, ok = p.look(below(dir, name))
	}
	return keysOf(file.Head)
}

// keysOf are the keys of a JSON object, none for anything else.
func keysOf(raw []byte) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

// composerWantsPlugins reports a project that allows Composer some plugin.
func composerWantsPlugins(project map[string]json.RawMessage) bool {
	allowed := keysOf(project["config"])["allow-plugins"]
	if string(allowed) == "true" {
		return true
	}
	for _, v := range keysOf(allowed) {
		if string(v) == "true" {
			return true
		}
	}
	return false
}

// composerScript reports how the project's composer.json defines cmd: "script"
// for a key of "scripts", "alias" for one of its "scripts-aliases".
func composerScript(project map[string]json.RawMessage, cmd string) string {
	scripts := keysOf(project["scripts"])
	if _, ok := scripts[cmd]; ok {
		return "script"
	}
	for script, raw := range keysOf(project["scripts-aliases"]) {
		var names []string
		if json.Unmarshal(raw, &names) != nil {
			var one string
			if json.Unmarshal(raw, &one) != nil {
				continue
			}
			names = []string{one}
		}
		if _, ok := scripts[script]; ok && slices.Contains(names, cmd) {
			return "alias"
		}
	}
	return ""
}

// npmrcDays is the wait that the person's own ~/.npmrc asks of Deno. The flag
// replaces that file, so a longer one has to be in the flag.
func npmrcDays(r *trust.Resolver, pol trust.Policy, home string) int {
	h, err := r.OpenFile(filepath.Join(home, ".npmrc"), pol)
	if err != nil {
		return 0
	}
	defer h.Close()
	data, err := io.ReadAll(io.LimitReader(h.File(), maxProjectFile))
	if err != nil {
		return 0
	}
	days, ok := npmrc.DenoWaitDays(data)
	if !ok {
		return 0
	}
	return days
}

// What Deno and Composer take depends on their version, which sch asks at apply
// and keeps in the policy. Without a version Composer counts as a current one,
// and Deno as an old one: a flag that it does not know stops every command.
var (
	denoAge     = policy.MustVersion("2.5.5") // --minimum-dependency-age for run and other common commands
	denoAll     = policy.MustVersion("2.8.3") // that flag for all below, and --ignore-scripts for x
	composerAll = policy.MustVersion("2.2.0") // --no-scripts for every command
	bunxFlag    = policy.MustVersion("1.1.44")
)

func before(version string, first policy.Version) bool {
	v, err := policy.ParseVersion(version)
	return err == nil && v.Less(first)
}

func oldDeno(version string, first policy.Version) bool {
	return version == "" || before(version, first)
}

// Fits reports whether a policy made for one version of a tool gives another
// one the same flags.
func Fits(name, made string, now policy.Version) bool {
	for _, first := range map[string][]policy.Version{"deno": {denoAge, denoAll}, "composer": {composerAll}}[name] {
		if old := before(made, first) || name == "deno" && made == ""; old != now.Less(first) {
			return false
		}
	}
	return true
}

// BunxTakesFlag: older ones drop --no-install without a word, and fetch.
func BunxTakesFlag(v policy.Version) bool { return v != nil && !v.Less(bunxFlag) }

var errComposerName = errors.New("the project defines this name, and it is also one of Composer's own or the start of one. " +
	"Run the project's script with composer run-script NAME, or give Composer's command its full name")

// bunTool says why Bun is about to stop: with our flag it does not fetch a
// tool, and its own message does not name sch. Bun takes the tool from
// node_modules/.bin of this folder or one above, or from PATH. The command of
// a package can have another name (tsc of typescript), so its folder counts too.
// With a version in the name Bun looks in none of these places (MEASURED, Bun
// 1.1.44 to 1.5.0).
func (p place) bunTool(args []string) {
	name, version := "", false
	for i := 0; i < len(args) && name == ""; i++ {
		switch a := args[i]; {
		case a == "-p" || a == "--package":
			i++ // the package; the command follows
		case a == "--no-install" || a == "--help" || a == "-h":
			return
		case !strings.HasPrefix(a, "-"):
			name, version = a, strings.LastIndex(a, "@") > 0
		}
	}
	if name == "" || !version && p.hasBunTool(name) {
		return
	}
	p.say("this wrapper adds --no-install, which tells Bun not to fetch a tool. If Bun stops because of the flag, add the tool to the project with bun add --dev NAME, and then call it without a version")
}

func (p place) hasBunTool(name string) bool {
	if !strings.HasPrefix(p.work, "/") {
		return true // nothing is known, so nothing is said
	}
	dir := p.work
	for range 32 {
		for _, f := range []string{".bin/" + filepath.Base(name), name + "/package.json"} {
			if _, ok := p.look(filepath.Join(dir, "node_modules", f)); ok {
				return true
			}
		}
		if dir == "/" {
			break
		}
		dir = filepath.Dir(dir)
	}
	return slices.ContainsFunc(strings.Split(p.env["PATH"], ":"), func(dir string) bool {
		_, ok := p.look(filepath.Join(dir, filepath.Base(name)))
		return ok
	})
}
