//go:build linux || darwin || windows

package verify

import (
	"context"
	filepath "path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/sources"
)

// ProjectSource is a line in a project's file that makes a tool take packages
// from a place that the person's own settings do not name. No row, count or
// exit code depends on it.
type ProjectSource struct {
	Path  string   `json:"path"`
	Line  int      `json:"line"` // 0: the whole file
	Tools []string `json:"tools"`
	Kind  string   `json:"kind"`           // source, reroute, other-settings or unread
	Host  string   `json:"host,omitempty"` // for a source: an ordinary host name, nothing else of the address

	name string // for people, as ProjectFile's
	what string
}

// A project can have any number of files, of any size. sch reads this much of
// one, and this much of all of them, and names this many lines.
const (
	maxProjectFile  = 512 << 10
	maxProjectFiles = 4 << 20
	maxProjectLines = 1000
	maxOwnFile      = 1 << 20
	maxProjectTime  = 3 * time.Second // to find the files and to read them
)

// readWithin gives up on a reader that takes too long or fails, so that no file
// of a project can keep the rest of the report from the person.
func readWithin(ctx context.Context, read func() ([]sources.Place, error)) ([]sources.Place, error) {
	if ctx.Err() != nil {
		return nil, probe.ErrNotRead
	}
	type result struct {
		places []sources.Place
		err    error
	}
	done := make(chan result, 1)
	go func() {
		r := result{err: probe.ErrNotRead}
		defer func() {
			_ = recover()
			done <- r
		}()
		r.places, r.err = read()
	}()
	select {
	case r := <-done:
		return r.places, r.err
	case <-ctx.Done():
		return nil, probe.ErrNotRead
	}
}

// readProject finds the files of a project that can change the person's
// defaults, and reads those that say where packages come from.
func (c *runCtx) readProject(ctx context.Context) ([]probe.ProjectFile, []ProjectSource) {
	ctx, cancel := context.WithTimeout(ctx, maxProjectTime)
	defer cancel()
	files := c.projects.SettingsFiles(ctx)
	out := c.projectSources(ctx, slices.Concat(files, c.projects.RecipeFiles(ctx)))
	if ctx.Err() != nil || len(out) >= maxProjectLines {
		wd := c.projects.WorkDir
		out = append(out, ProjectSource{Path: sanitizeText(wd), Tools: []string{}, Kind: "unread", name: "this project", what: "sch could not look at all of it"})
	}
	switch {
	case files != nil:
	case len(out) == 0:
		return nil, nil
	default:
		files = []probe.ProjectFile{}
	}
	return files, out
}

func (c *runCtx) projectSources(ctx context.Context, files []probe.ProjectFile) []ProjectSource {
	out := []ProjectSource{}
	type entry struct{ path, what string }
	have := map[entry]bool{}
	left := maxProjectFiles
	known := map[sources.Set]*sources.Known{}
	for _, f := range files {
		if !sources.Knows(f.Path) {
			continue
		}
		add := func(line int, kind, host, what string) {
			s := ProjectSource{Path: sanitizeText(f.Path), Line: line, Tools: f.Tools, Kind: kind, Host: host, name: f.Name, what: what}
			if e := (entry{s.Path, what}); !have[e] && len(out) < maxProjectLines { // once is enough
				have[e] = true
				out = append(out, s)
			}
		}
		if ctx.Err() != nil || len(out) >= maxProjectLines { // readProject says so
			break
		}
		data, err := probe.Content(c.opts.Resolver, f.Path, min(left, maxProjectFile))
		left -= len(data)
		var places []sources.Place
		if err == nil {
			places, err = readWithin(ctx, func() ([]sources.Place, error) { return sources.Read(f.Path, data) })
		}
		set := sources.SetOf(f.Path)
		for _, p := range places {
			if ctx.Err() != nil {
				break
			}
			switch p.Kind {
			case sources.Reroute:
				add(p.Line, string(p.Kind), "", "a proxy or certificates: another server can answer for the usual one")
				continue
			case sources.Other:
				add(p.Line, string(p.Kind), "", "makes "+strings.Join(f.Tools, ", ")+" read other settings than yours")
				continue
			}
			if known[set] == nil {
				known[set] = c.ownSources(set)
			}
			v := known[set].Judge(p.Address)
			if !v.Foreign {
				continue
			}
			what := v.Host
			switch {
			case v.Filled:
				what = "an address that a variable fills in"
			case v.Host == "":
				what = "an address that is not an ordinary one"
			}
			if v.Beside {
				what += ", another address there than usual"
			}
			if v.Open {
				what += ", without encryption"
			}
			add(p.Line, string(p.Kind), v.Host, what)
		}
		if err != nil {
			add(0, "unread", "", "sch could not read all of it")
		}
	}
	return out
}

// The variables in which a person can name a source, by the tools that share
// them.
var sourceVariables = map[sources.Set]*regexp.Regexp{
	sources.JavaScript: regexp.MustCompile(`(?i)^(?:npm_config_|pnpm_config_|yarn_|bun_config_|corepack_)`),
	sources.Python:     regexp.MustCompile(`^(?:PIP_|UV_|POETRY_REPOSITORIES_)`),
	sources.Ruby:       regexp.MustCompile(`^BUNDLE_`),
	sources.PHP:        regexp.MustCompile(`^COMPOSER_`),
	sources.Rust:       regexp.MustCompile(`^CARGO_`),
	sources.DotNet:     regexp.MustCompile(`^(?:NUGET_|RestoreSources$)`),
	sources.Maven:      regexp.MustCompile(`^MAVEN_`),
	sources.Gradle:     regexp.MustCompile(`^(?:GRADLE_|ORG_GRADLE_)`),
}

// ownSources collects every address in the person's own settings for a set of
// tools. It reads each place that a version of a tool may look in: one too many
// only means that a note is missing. A file that this account cannot read is
// one its tools cannot read either.
func (c *runCtx) ownSources(set sources.Set) *sources.Known {
	k := sources.NewKnown(set)
	// npm hands a project's settings to the scripts it runs as variables.
	passed := set == sources.JavaScript && (c.env["npm_lifecycle_event"] != "" || c.env["npm_command"] != "")
	for name, value := range c.env {
		if sourceVariables[set].MatchString(name) && !passed {
			k.Add(value)
			if set == sources.Ruby {
				addBundlerKey(k, name)
			}
			if name == "COMPOSER_AUTH" {
				addLogins(k, []byte(value))
			}
		}
	}
	for _, f := range c.ownSettingsFiles(set) {
		if f == "" || !strings.HasPrefix(f, "/") {
			continue
		}
		data, err := probe.Content(c.opts.Resolver, f, maxOwnFile)
		if err != nil {
			continue
		}
		k.Add(string(data))
		switch {
		case set == sources.Ruby:
			for _, line := range strings.Split(string(data), "\n") {
				if name, _, ok := strings.Cut(line, ": "); ok && strings.HasPrefix(name, "BUNDLE_") {
					addBundlerKey(k, name)
				}
			}
		case filepath.Base(f) == "auth.json":
			addLogins(k, data)
		}
	}
	return k
}

func addLogins(k *sources.Known, data []byte) {
	for _, host := range sources.ComposerLogins(data) {
		k.AddHost(host)
	}
}

var bundlerHost = regexp.MustCompile(`^[a-z0-9-]+(?:\.[a-z0-9-]+)+$`)

// addBundlerKey takes up the host of a login, as in BUNDLE_GEMS__ACME__EXAMPLE.
func addBundlerKey(k *sources.Known, name string) {
	s := strings.ToLower(strings.TrimPrefix(name, "BUNDLE_"))
	s = strings.ReplaceAll(strings.ReplaceAll(s, "___", "-"), "__", ".")
	if bundlerHost.MatchString(s) {
		k.AddHost(s)
	}
}

func (c *runCtx) ownSettingsFiles(set sources.Set) []string {
	home, xdg := c.opts.Home, c.xdg
	if c.projects.Contains(xdg) {
		xdg = filepath.Join(home, ".config")
	}
	at := func(dir string, names ...string) (out []string) {
		if dir != "" {
			for _, n := range names {
				out = append(out, filepath.Join(dir, n))
			}
		}
		return out
	}
	// A file in a project is not the person's own, whatever variable names it.
	env := func(name string) string {
		path := probe.CleanAbsEnv(c.env[name])
		if path == "" || c.projects.Contains(path) || c.projects.Contains(filepath.Dir(path)) {
			return ""
		}
		return path
	}
	folder := func(dir string, add func([]string)) {
		if p, err := c.opts.Resolver.Peek(dir, 64); err == nil && p.Info.IsDir() {
			add(at(dir, p.Names...))
		}
	}
	mac := filepath.Join(home, "Library")
	jvm := c.opts.JVMHome
	if jvm == "" {
		jvm = home
	}
	var out []string
	add := func(files []string) { out = append(out, files...) }
	if goosWindows {
		add(c.ownFilesOnWindows(set))
	}
	switch set {
	case sources.JavaScript:
		add(at(home, ".npmrc", ".yarnrc.yml", ".yarnrc", ".bunfig.toml"))
		add(at("/etc", "npmrc"))
		add(at("/usr", "etc/npmrc", "local/etc/npmrc"))
		add(at("/opt/homebrew", "etc/npmrc"))
		for _, name := range []string{"npm_config_userconfig", "NPM_CONFIG_USERCONFIG", "npm_config_globalconfig", "NPM_CONFIG_GLOBALCONFIG"} {
			add([]string{env(name)})
		}
		for _, name := range []string{"npm_config_prefix", "NPM_CONFIG_PREFIX", "PREFIX"} {
			add(at(env(name), "etc/npmrc"))
		}
		for _, dir := range c.notProject(probe.SafePathDirs(c.env["PATH"])) { // npm's own prefix is above the folder of node
			if _, exec, err := c.opts.Resolver.Look(filepath.Join(dir, "node")); err == nil && exec {
				add(at(filepath.Dir(dir), "etc/npmrc"))
			}
		}
		for _, dir := range []string{filepath.Join(xdg, "pnpm"), filepath.Join(mac, "Preferences/pnpm")} {
			add(at(dir, "rc", "config.yaml", "auth.ini"))
		}
		add(at(xdg, ".bunfig.toml"))
	case sources.Python:
		add([]string{env("UV_CONFIG_FILE"), env("PIP_CONFIG_FILE")})
		add(at(xdg, "uv/uv.toml", "pip/pip.conf", "pypoetry/config.toml"))
		add(at(home, ".pip/pip.conf", ".config/pip/pip.conf"))
		add(at(mac, "Application Support/pip/pip.conf", "Application Support/pypoetry/config.toml"))
		add(at("/etc", "uv/uv.toml", "xdg/uv/uv.toml", "pip.conf", "xdg/pip/pip.conf"))
		add(at("/Library", "Application Support/pip/pip.conf"))
		add(at(env("POETRY_CONFIG_DIR"), "config.toml"))
		add(at(env("VIRTUAL_ENV"), pipConf))
		add(at(env("CONDA_PREFIX"), pipConf))
	case sources.Ruby:
		add(at(home, ".bundle/config", ".gemrc"))
		add(at("/etc", "gemrc"))
		add(at(env("BUNDLE_USER_HOME"), "config"))
		add(at(env("BUNDLE_APP_CONFIG"), "config"))
		add([]string{env("BUNDLE_USER_CONFIG"), env("BUNDLE_CONFIG")})
	case sources.PHP:
		for _, dir := range []string{filepath.Join(xdg, "composer"), filepath.Join(home, ".config/composer"), filepath.Join(home, ".composer"), env("COMPOSER_HOME")} {
			add(at(dir, "config.json", "auth.json"))
		}
	case sources.Rust:
		for _, dir := range []string{filepath.Join(home, ".cargo"), env("CARGO_HOME")} {
			add(at(dir, "config.toml", "config"))
		}
	case sources.DotNet:
		add(at(home, ".nuget/NuGet/NuGet.Config", ".config/NuGet/NuGet.Config"))
		folder(filepath.Join(home, ".nuget/NuGet/config"), add)
		folder(filepath.Join(home, ".config/NuGet/config"), add)
		add(at(env("DOTNET_CLI_HOME"), ".nuget/NuGet/NuGet.Config"))
		folder("/etc/opt/NuGet/Config", add)
		folder("/Library/Application Support/NuGet/Config", add)
	case sources.Maven:
		add(at(jvm, ".m2/settings.xml"))
		add(at("/etc", "maven/settings.xml"))
		for _, name := range []string{"MAVEN_HOME", "M2_HOME"} {
			add(at(env(name), "conf/settings.xml"))
		}
	case sources.Gradle:
		dir := env("GRADLE_USER_HOME")
		if dir == "" {
			dir = filepath.Join(jvm, ".gradle")
		}
		add(at(dir, "init.gradle", "init.gradle.kts", "gradle.properties"))
		folder(filepath.Join(dir, "init.d"), add)
	}
	return out
}
