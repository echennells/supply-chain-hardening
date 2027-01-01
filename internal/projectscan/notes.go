//go:build linux || darwin || windows

package projectscan

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Note tells the person what sch itself can stop in this project, so that they
// know where to look when an install seems broken. It is no finding: it changes
// neither the exit status nor the completeness of the scan.
type Note struct {
	Rule     string   `json:"rule"`
	Path     string   `json:"path"`
	Packages []string `json:"packages,omitempty"`
	More     int      `json:"more_packages,omitempty"` // further ones, not named
	Detail   string   `json:"detail"`
}

const (
	maxNotes     = 12
	maxLock      = 16 << 20
	maxNoteBytes = 48 << 20
	maxNames     = 6
	maxRenamed   = 100000 // packages under another name in one lock file
)

// Names are shown only in the form that the registries give out.
var packageName = regexp.MustCompile(`^(?:@[a-z0-9][a-z0-9._-]{0,40}/|[a-z0-9][a-z0-9._-]{0,40}/)?[a-z0-9][a-z0-9._-]{0,60}$`)

func (s *scanner) note(rule, name, detail string, packages []string, total int) {
	if len(s.Notes) == maxNotes {
		s.Notes = append(s.Notes, Note{Rule: "limit", Path: ".", Detail: "There are more of these notes. Scan a smaller folder to see them."})
	}
	if len(s.Notes) > maxNotes {
		return
	}
	slices.Sort(packages)
	packages = packages[:min(len(packages), maxNames)]
	s.Notes = append(s.Notes, Note{Rule: rule, Path: label(name), Packages: packages, More: total - len(packages), Detail: detail})
}

// notes reads the files on disk that say what sch can stop. They get a budget
// of their own, and one that cannot be read gives no note: the other rules
// decide about coverage. Only of a lock file is this the one place that reads it.
func (s *scanner) notes(dirfd int, base, name string) {
	limit := int64(maxFile)
	switch base {
	case "package.json":
		if strings.Contains(name, "/") {
			return // packages of a workspace: npm runs their scripts only with the top one's install
		}
	case "package-lock.json", "npm-shrinkwrap.json":
		limit = maxLock
	case "composer.json", ".npmrc":
	default:
		return
	}
	file, err := openAt(dirfd, base, false)
	if err != nil {
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	if info.Size() > limit || info.Size() > int64(maxNoteBytes-s.noteBytes) {
		if limit == maxLock && s.Extended {
			s.unread(name, "Lock file exceeds the scan limit.")
		}
		return
	}
	s.noteBytes += int(info.Size())
	in := io.LimitReader(file, info.Size())
	switch base {
	case "package.json":
		s.ownScripts(name, in)
	case "composer.json":
		s.composerNotes(name, in)
	case ".npmrc":
		// The project decides itself then, so what sch sets is no help to explain.
		if data, err := io.ReadAll(in); err == nil && bytes.Contains(bytes.ToLower(data), []byte("ignore-scripts")) {
			if s.keep(name) {
				s.ownNpmrc[path.Dir(name)] = true
			}
		}
	default:
		lock := readLock(in)
		names, total := lock.names, lock.total
		if s.Extended && !lock.clear {
			s.unread(name, "Cannot unambiguously read the lock file.")
		}
		if s.Extended && lock.odd != "" {
			s.add(Review, "lock-source", name, 0, lock.odd)
		}
		if total > 0 {
			s.note("install-scripts", name, "These packages have an install script. With the settings of sch, npm 11 and older run none of them, and npm 12 runs those that the project approves. "+
				"If one of the packages does not work after an install, see \"Install scripts and source builds\" in docs/v3/README.md of sch.", names, total)
		}
	}
}

// oddSource tells whether an entry takes its package from a place, or under a
// name, that npm does not write by itself. Somebody can change a lock file by
// hand, and hardly anybody reads one in a review.
func oddSource(real, resolved, integrity string, old bool) string {
	lower := strings.ToLower(resolved)
	if strings.HasPrefix(lower, "http://") {
		return "The lock file takes a package over a connection without encryption: "
	}
	if !strings.HasPrefix(lower, "https://") {
		return "" // a folder, a file of the project or a Git repository
	}
	address, _, _ := strings.Cut(lower, "#")
	address, _, _ = strings.Cut(address, "?")
	address = strings.NewReplacer("%40", "@", "%2f", "/", "%2e", ".", "\\", "/").Replace(address)
	parts, name := strings.Split(address, "/"), strings.ToLower(real)
	if slices.Contains(parts[2:], "..") {
		return "The address of a package in the lock file leads to another place than it seems to: "
	}
	// A registry has /NAME/-/FILE. Others, such as GitHub and JSR, have the name
	// somewhere else in the path.
	before, _, registry := strings.Cut(address, "/-/")
	if !registry {
		before = address
	}
	named := false
	for i, part := range strings.Split(before, "/") {
		if i > 2 && strings.HasPrefix(parts[i-1], "@") {
			part = parts[i-1] + "/" + part
		}
		named = part == name || named && !registry
	}
	switch {
	case !named && registry:
		return "The lock file takes the files of one package from the address of another: "
	case !named:
		return "The lock file takes a package from an address that is not one of a registry: "
	case integrity == "" && !old:
		return "The lock file has no checksum for a package from a registry: "
	}
	return ""
}

type lockFile struct {
	names []string // packages with an install script
	total int
	odd   string // the first entry that npm does not write by itself
	clear bool   // the file was read to its end, and nobody can read it in another way
}

// readLock reads a package-lock.json as a stream. Optional packages with an
// install script, such as fsevents, are left out of the names: an install goes
// on without them.
func readLock(file io.Reader) (l lockFile) {
	in := bufio.NewReader(file)
	if mark, _, err := in.ReadRune(); err == nil && mark != '\ufeff' {
		_ = in.UnreadRune()
	}
	dec := json.NewDecoder(in)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return l
	}
	report := func(odd, name string) {
		if l.odd == "" && odd != "" {
			l.odd = odd + label(name[:min(len(name), 200)]) + ". Compare it with the registry before you install."
		}
	}
	found := false
	var older json.RawMessage // the packages in a file of npm 6
	seen := map[string]bool{}
	// A package under another name is usual if something asks for it that way.
	type rename struct{ name, real string }
	var renamed []rename
	asked := map[rename]bool{}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return l
		}
		if key != "packages" {
			var skip json.RawMessage
			if dec.Decode(&skip) != nil {
				return l
			}
			if key == "dependencies" {
				older = skip
			}
			continue
		}
		if t, err := dec.Token(); err != nil || t != json.Delim('{') || found {
			return l
		}
		found = true
		for dec.More() {
			at, err := dec.Token()
			where, ok := at.(string)
			var raw json.RawMessage
			if err != nil || !ok || dec.Decode(&raw) != nil {
				return l
			}
			p, ok := objectFields(raw, "__proto__", "name", "resolved", "integrity", "hasInstallScript", "optional", "dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
			if !ok {
				return l
			}
			text := func(key string) (v string) {
				_ = json.Unmarshal(p[key], &v)
				return v
			}
			for _, list := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
				if !bytes.Contains(p[list], []byte("npm:")) {
					continue
				}
				jsonValues(p[list], func(keys []string, value json.Token) {
					if as, ok := value.(string); ok && len(keys) == 1 && strings.HasPrefix(as, "npm:") && len(asked) < maxRenamed {
						asked[rename{keys[0], aliasOf(as)}] = true
					}
				})
			}
			if len(asked) == maxRenamed || len(renamed) == maxRenamed {
				return l
			}
			i := strings.LastIndex(where, "node_modules/")
			if i < 0 {
				continue
			}
			name, real := where[i+len("node_modules/"):], text("name")
			if real == "" {
				real = name
			}
			report(oddSource(real, text("resolved"), text("integrity"), false), name)
			if real != name && text("resolved") != "" {
				renamed = append(renamed, rename{name, real})
			}
			if !truthy(p["hasInstallScript"]) || truthy(p["optional"]) || seen[name] {
				continue
			}
			seen[name] = true
			l.total++
			if packageName.MatchString(name) {
				l.names = append(l.names, name)
			}
		}
		if _, err := dec.Token(); err != nil {
			return l
		}
	}
	if _, err := dec.Token(); err != nil {
		return l
	}
	for _, r := range renamed {
		if !asked[r] {
			report("The lock file installs another package ("+label(r.real[:min(len(r.real), 200)])+") under a name that nothing in this file explains. An override in package.json can be the reason: ", r.name)
		}
	}
	l.clear = true
	if !found {
		// npm 6 wrote a tree of packages, each with its version before its address.
		real := map[int]string{}
		l.clear = len(older) == 0 || jsonValues(older, func(keys []string, value json.Token) {
			text, ok := value.(string)
			n := len(keys)
			if !ok || n < 2 || n%2 != 0 {
				return
			}
			switch keys[n-1] {
			case "version":
				real[n] = ""
				if strings.HasPrefix(text, "npm:") {
					real[n] = aliasOf(text)
				}
			case "resolved":
				name := keys[n-2]
				if real[n] != "" {
					name = real[n]
				}
				report(oddSource(name, text, "", true), keys[n-2])
			}
		})
	}
	return l
}

// aliasOf is the package that npm:NAME@VERSION asks for.
func aliasOf(as string) string {
	as = strings.TrimPrefix(as, "npm:")
	if at := strings.LastIndex(as, "@"); at > 0 {
		as = as[:at]
	}
	return as
}

// truthy is what JavaScript takes for true.
func truthy(raw []byte) bool {
	switch string(raw) {
	case "", "null", "false", "0", `""`:
		return false
	}
	return true
}

func (s *scanner) ownScripts(name string, in io.Reader) {
	data, err := io.ReadAll(in)
	pkg, ok := readManifest(data)
	if err != nil || !ok {
		return
	}
	var own []string
	for _, event := range []string{"preinstall", "install", "postinstall", "prepare"} {
		if strings.TrimSpace(scriptCommand(pkg.Scripts[event])) != "" {
			own = append(own, event)
		}
	}
	if len(own) > 0 {
		s.note("own-scripts", name, "The project has scripts of its own that start with an install ("+strings.Join(own, ", ")+"). With the settings of sch, npm 11 and older leave them out. "+
			"If something is missing after an install, read the script and start it by its name: npm run "+own[0], nil, 0)
	}
}

// Composer starts these by itself.
var composerEvents = []string{"pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "pre-autoload-dump", "post-autoload-dump",
	"pre-package-install", "post-package-install", "pre-package-update", "post-package-update"}

func (s *scanner) composerNotes(name string, in io.Reader) {
	data, err := io.ReadAll(in)
	doc, ok := object(data)
	if err != nil || !ok {
		return
	}
	config, _ := doc.child("config")
	allowed := string(config["allow-plugins"]) == "true"
	list, _ := object(config["allow-plugins"])
	var names []string
	total := 0
	for plugin, raw := range list {
		if string(raw) == "true" {
			allowed = true
			total++
			if packageName.MatchString(plugin) {
				names = append(names, plugin)
			}
		}
	}
	if allowed {
		s.note("composer-plugins", name, "The project allows plugins of Composer. On a machine that was set up with --agent-host, the Composer wrapper of sch leaves plugins out. "+
			"Files that they write can then be missing, such as vendor/autoload_runtime.php of Symfony. See docs/v3/wrappers.md of sch.", names, total)
	}
	scripts, _ := doc.child("scripts")
	var own []string
	for _, event := range composerEvents {
		if raw := scripts[event]; !absent(raw) {
			own = append(own, event)
		}
	}
	if len(own) > 0 {
		s.note("composer-scripts", name, "The project has scripts that Composer starts by itself ("+strings.Join(own, ", ")+"). After a full sch apply, Composer 2.8.6 and newer leave them out. "+
			"If something is missing after an install, read the script, and then let it run once: COMPOSER_SKIP_SCRIPTS= composer install", nil, 0)
	}
}
