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

var cargoWorkspace = regexp.MustCompile(`(?m)^[ \t]*\[[ \t]*workspace[ \t]*[\].]`)

// cargoLock reports whether this call has a Cargo.lock to keep to, and whether
// a Cargo.toml on the way is newer. Cargo looks for both upwards from the
// working directory. A project with a workspace of its own ends the search.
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
	var newest int64
	for {
		toml, hasToml := p.look(filepath.Join(dir, "Cargo.toml"))
		if hasToml {
			newest = max(newest, toml.Modified)
		}
		if lock, ok := p.look(filepath.Join(dir, "Cargo.lock")); ok {
			return true, newest > lock.Modified
		}
		if dir == "/" || hasToml && cargoWorkspace.Match(toml.Head) {
			return false, false
		}
		dir = filepath.Dir(dir)
	}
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

// composerScript reports how the project's composer.json defines cmd: "script"
// for a key of "scripts", "alias" for one of its "scripts-aliases".
func (p place) composerScript(args []string, cmd string) string {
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
	var root struct {
		Scripts map[string]json.RawMessage
		Aliases map[string]json.RawMessage `json:"scripts-aliases"`
	}
	// One part of another form leaves the others readable.
	_ = json.Unmarshal(file.Head, &root)
	if _, ok := root.Scripts[cmd]; ok {
		return "script"
	}
	for script, raw := range root.Aliases {
		var names []string
		if json.Unmarshal(raw, &names) != nil {
			var one string
			if json.Unmarshal(raw, &one) != nil {
				continue
			}
			names = []string{one}
		}
		if _, ok := root.Scripts[script]; ok && slices.Contains(names, cmd) {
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
