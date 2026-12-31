// Package sources reads the settings files of a project and says from where
// they make the package managers take packages. The functions work on bytes and
// touch neither files nor the network.
//
// It finds what stands in a file as an address. It does not run a file that is
// a program (a Gemfile, build.gradle), and it does not look at single packages
// that have an address of their own.
package sources

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
)

// Kind says what a line does.
type Kind string

const (
	Source  Kind = "source"         // it names a place that packages come from
	Reroute Kind = "reroute"        // a proxy or certificates: another machine can answer as the source
	Other   Kind = "other-settings" // the tool then reads other settings than the person's
)

// Place is such a line. Address is what stands there, for a Source.
type Place struct {
	Line    int
	Kind    Kind
	Address string
}

// Set names the tools that share their sources, and with them the person's
// own settings files.
type Set string

const (
	JavaScript Set = "javascript"
	Python     Set = "python"
	Ruby       Set = "ruby"
	PHP        Set = "php"
	Rust       Set = "rust"
	DotNet     Set = "dotnet"
	Maven      Set = "maven"
	Gradle     Set = "gradle"
)

type reader struct {
	set  Set
	read func(*found, []byte) error
}

// found collects the places of one file for every reader, so that no file can
// make one of them collect without an end.
type found struct{ places []Place }

type tooMany struct{}

func (f *found) add(p ...Place) {
	if len(f.places)+len(p) > maxFound {
		panic(tooMany{}) // to Read
	}
	f.places = append(f.places, p...)
}

// readers are by the end of the path. A file that is not here says nothing about
// sources, or says it in a program.
var readers = map[string]reader{
	".npmrc":                   {JavaScript, npmRC},
	"pnpm-workspace.yaml":      {JavaScript, workspace},
	".yarnrc.yml":              {JavaScript, yarnRC},
	".yarnrc":                  {JavaScript, yarnClassicRC},
	"bunfig.toml":              {JavaScript, bunfig},
	".env":                     {JavaScript, dotEnv},
	".env.local":               {JavaScript, dotEnv},
	".env.production":          {JavaScript, dotEnv},
	".env.production.local":    {JavaScript, dotEnv},
	".corepack.env":            {JavaScript, dotEnv},
	"uv.toml":                  {Python, uvConfig},
	"pyproject.toml":           {Python, pyproject},
	"requirements.txt":         {Python, requirements},
	".bundle/config":           {Ruby, bundleConfig},
	"Gemfile":                  {Ruby, gemfile},
	"gems.rb":                  {Ruby, gemfile},
	"composer.json":            {PHP, composer},
	".cargo/config.toml":       {Rust, cargoConfig},
	".cargo/config":            {Rust, cargoConfig},
	"nuget.config":             {DotNet, nuget},
	"Directory.Build.props":    {DotNet, msbuild},
	"Directory.Build.targets":  {DotNet, msbuild},
	"Directory.Packages.props": {DotNet, msbuild},
	"pom.xml":                  {Maven, pom},
	".mvn/maven.config":        {Maven, mavenConfig},
	".mvn/jvm.config":          {Maven, jvmConfig},
	"build.gradle":             {Gradle, gradle},
	"build.gradle.kts":         {Gradle, gradle},
	"settings.gradle":          {Gradle, gradle},
	"settings.gradle.kts":      {Gradle, gradle},
	"gradle.properties":        {Gradle, gradleProperties},
}

func readerOf(file string) (reader, bool) {
	name := path.Base(file)
	if r, ok := readers[path.Base(path.Dir(file))+"/"+name]; ok {
		return r, true
	}
	if lower(name) == "nuget.config" {
		name = "nuget.config"
	}
	r, ok := readers[name]
	return r, ok
}

// Knows reports whether Read reads files of this name.
func Knows(file string) bool { _, ok := readerOf(file); return ok }

// SetOf is the set of tools that a file is for.
func SetOf(file string) Set { r, _ := readerOf(file); return r.set }

// More than this stands in no file that a person writes for these tools.
const (
	maxPlaces  = 200
	maxFound   = 5 * maxPlaces // with the same ones again
	maxAddress = 2048
)

var errMore = bad(0, "more than sch reads")

// Read returns what a file of that name says about sources, in file order. An
// error is a file that it cannot read, so that there may be more in it.
func Read(file string, data []byte) ([]Place, error) {
	r, ok := readerOf(file)
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	switch {
	case !ok || len(bytes.TrimSpace(data)) == 0:
		return nil, nil
	case bytes.IndexByte(data, 0) >= 0:
		return nil, bad(0, "an encoding that sch does not read")
	}
	all, err := collect(r, data)
	slices.SortStableFunc(all, func(a, b Place) int { return a.Line - b.Line })
	var out []Place
	for _, p := range slices.Compact(all) {
		if len(out) == maxPlaces || len(p.Address) > maxAddress {
			err = errMore
			continue
		}
		out = append(out, p)
	}
	return out, err
}

func collect(r reader, data []byte) (out []Place, err error) {
	var f found
	defer func() {
		switch e := recover().(type) {
		case nil:
		case tooMany:
			err = errMore
		default:
			panic(e)
		}
		out = f.places
	}()
	return nil, r.read(&f, data)
}

// lazy is a pattern that is made when it is first used. Every start of sch would
// pay for one that is made at once, and most starts read no project.
func lazy(pattern string) func() *regexp.Regexp {
	return sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(pattern) })
}

// off: a switch that is not on. Only true counts as on.
func off(value string) bool { return value != "true" }

var noDashes = strings.NewReplacer("-", "", "_", "")

// setting judges a setting that npm, pnpm, Yarn and Bun have under names that
// differ only in dashes and capitals.
func setting(line int, key, value string) (Place, bool) {
	key = lower(noDashes.Replace(key))
	is := false
	switch key {
	case "userconfig", "globalconfig", "npmrcauthfile":
		return Place{Line: line, Kind: Other}, true
	case "strictssl", "enablestrictssl":
		is = off(value)
	case "proxy", "httpproxy", "httpsproxy", "ca", "cafile", "cafilepath", "httpscafilepath":
		is = value != "" && value != "null" && value != "false"
	}
	return Place{Line: line, Kind: Reroute}, is
}

var registryKey = lazy(`^(?:@[^:/]+:)?registry$`)

// npm ends its top level at a [section], and pnpm 12 does not.
var iniSection = lazy(`(?m)^[ \t]*\[[^\]\n]*\][ \t\r]*$`)

func npmRC(f *found, data []byte) (err error) {
	for _, s := range npmrc.Settings(iniSection().ReplaceAll(data, nil)) {
		if strings.Contains(s.Key, "$") {
			err = bad(s.Line, "a name that a variable fills in")
		}
		if registryKey().MatchString(s.Key) {
			f.add(Place{s.Line, Source, s.Value})
		} else if p, ok := setting(s.Line, s.Key[strings.LastIndexByte(s.Key, ':')+1:], s.Value); ok {
			f.add(p)
		}
	}
	return err
}

// yamlFile reads a file with one group of keys.
func yamlFile(data []byte) (*node, error) {
	if err := plainText(data); err != nil {
		return nil, err
	}
	s, line := strings.ReplaceAll(string(data), "\r\n", "\n"), 1
	if strings.Contains(s, "\r") {
		return nil, bad(0, "it has line ends that sch does not read")
	}
	if rest, ok := strings.CutPrefix(s, "---\n"); ok {
		s, line = rest, 2
	}
	root, err := readYAML(s, line)
	if err == nil && root.kind != object && root.kind != null {
		err = bad(root.line, "it is not a group of keys")
	}
	return root, err
}

// addresses are all texts in n.
func (f *found) addresses(n *node) {
	n.each(func(v *node) {
		if v.kind == text {
			f.add(Place{v.line, Source, v.str})
		}
	})
}

// yamlSettings reads the settings in a group of keys. A value under one of
// the names in sources is an address, or a group of them.
func (f *found) yamlSettings(n *node, sources ...string) (err error) {
	for i, key := range n.keys {
		v, isSource := n.vals[i], slices.Contains(sources, key)
		value := v.str
		if v.kind == seq || v.kind == object || v.kind == block {
			value = "x"
		}
		p, ok := setting(v.line, key, value)
		if strings.Contains(key, "$") {
			err = bad(v.line, "a name that a variable fills in")
		}
		if isSource {
			f.addresses(v)
			v.each(func(in *node) {
				if in.kind == block {
					err = bad(in.line, "a text over several lines")
				}
			})
		} else if ok {
			f.add(p)
		}
	}
	return err
}

func workspace(f *found, data []byte) error {
	root, err := yamlFile(data)
	if err != nil {
		return err
	}
	return f.yamlSettings(root, "registry", "registries", "namedRegistries")
}

func yarnRC(f *found, data []byte) error {
	root, err := yamlFile(data)
	if err != nil {
		return err
	}
	root.each(func(n *node) { // so a group is not looked through from outside too
		if v := n.get("npmRegistryServer"); v != nil && v.kind == text {
			f.add(Place{v.line, Source, v.str})
		} else if v != nil {
			err = bad(v.line, "not a text")
		}
		if e := f.yamlSettings(n); e != nil {
			err = e
		}
	})
	return err
}

var classicSetting = lazy(`^("[^"\\]+"|[^\s":]+):? +("[^"\\]*"|[^\s"]+)$`)

func yarnClassicRC(f *found, data []byte) (err error) {
	if err := plainText(data); err != nil {
		return err
	}
	for i, l := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if l == "" || l[0] == '#' {
			continue
		}
		m := classicSetting().FindStringSubmatch(l)
		if m == nil {
			if strings.Contains(lower(l), "regist") || strings.Contains(l, `\`) {
				err = bad(i+1, "a line that sch does not read")
			}
			continue
		}
		key, value := strings.TrimLeft(strings.Trim(m[1], `"`), "-"), strings.Trim(m[2], `"`)
		last := key[strings.LastIndexAny(key, ".:")+1:]
		if last == "registry" {
			f.add(Place{i + 1, Source, value})
		} else if p, ok := setting(i+1, last, value); ok {
			f.add(p)
		}
	}
	return err
}

func bunfig(f *found, data []byte) error {
	root, err := readTOML(data)
	if err != nil {
		return err
	}
	install := child(root, "install")
	address := func(v *node) {
		if v != nil && v.kind == object {
			v = child(v, "url")
		}
		if v != nil && v.kind == text {
			f.add(Place{v.line, Source, v.str})
		}
	}
	address(child(install, "registry"))
	if scopes := child(install, "scopes"); scopes != nil {
		for _, v := range scopes.vals {
			address(v)
		}
	}
	for _, key := range []string{"ca", "cafile"} {
		if v := child(install, key); v != nil {
			f.add(Place{Line: v.line, Kind: Reroute})
		}
	}
	return nil
}

// lines finds what the last group of a pattern holds, or, in a pattern without
// one, that it is there.
func (f *found) lines(data []byte, pattern *regexp.Regexp, k Kind) {
	at, line := 0, 1
	for _, m := range pattern.FindAllSubmatchIndex(data, -1) {
		from, p := m[0], Place{Kind: k}
		if n := len(m); n > 2 {
			from, p.Address = m[n-2], string(data[m[n-2]:m[n-1]])
		}
		line += bytes.Count(data[at:from], []byte("\n"))
		at, p.Line = from, line
		f.add(p)
	}
}

// unix gives every line the same end.
func unix(data []byte) []byte {
	return bytes.ReplaceAll(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")), []byte("\r"), []byte("\n"))
}

// Bun takes these from .env files, and Corepack its own from .corepack.env. The
// files hold passwords too, so nothing else in them is looked at.
var envRegistry = lazy(`(?im)^[ \t]*(?:export[ \t]+)?(?:BUN_CONFIG_REGISTRY|NPM_CONFIG_REGISTRY|COREPACK_NPM_REGISTRY)[ \t]*[=:][ \t]*["'\x60]?([^"'\x60\s]+)`)

func dotEnv(f *found, data []byte) error {
	f.lines(unix(data), envRegistry(), Source)
	return nil
}

func uvConfig(f *found, data []byte) error {
	root, err := readTOML(data)
	f.uvTable(root)
	return err
}

func (f *found) uvTable(n *node) {
	for _, t := range []*node{n, child(n, "pip")} {
		for _, key := range []string{"index-url", "extra-index-url", "find-links", "python-install-mirror", "pypy-install-mirror"} {
			f.addresses(child(t, key))
		}
	}
	for _, key := range []string{"http-proxy", "https-proxy", "allow-insecure-host"} {
		if v := child(n, key); v != nil {
			f.add(Place{Line: v.line, Kind: Reroute})
		}
	}
	f.urls(child(n, "index"))
}

// urls are the addresses in a list of tables.
func (f *found) urls(n *node) {
	if n != nil {
		for _, v := range n.vals {
			f.addresses(child(v, "url"))
		}
	}
}

func pyproject(f *found, data []byte) error {
	root, err := readTOML(data)
	if err != nil {
		return err
	}
	tool := child(root, "tool")
	f.uvTable(child(tool, "uv"))
	f.urls(child(child(tool, "poetry"), "source"))
	return nil
}

var (
	pipLineEnd = lazy("\r\n|[\r\v\f\x1c-\x1e\u0085\u2028\u2029]")
	pipComment = lazy(`(?:^|\s+)#.*$`)
	pipSources = []string{"index-url", "pypi-url", "extra-index-url", "find-links"}
)

// requirements reads options as pip does: several on a line, shortened names, a
// line that a backslash continues.
func requirements(f *found, data []byte) error {
	var line strings.Builder
	first := 0
	for i, l := range append(strings.Split(pipLineEnd().ReplaceAllString(string(data), "\n"), "\n"), "") {
		if first == 0 {
			first = i + 1
		}
		if strings.HasSuffix(l, `\`) && pipComment().FindStringIndex(l) == nil {
			line.WriteString(strings.Trim(l, `\`))
			continue
		}
		line.WriteString(l)
		f.pipOptions(first, words(pipComment().ReplaceAllString(line.String(), "")))
		line.Reset()
		first = 0
	}
	return nil
}

func (f *found) pipOptions(line int, args []string) {
	for i, arg := range args {
		value, long, isSource := "", false, false
		if name, ok := strings.CutPrefix(arg, "--"); ok {
			name, value, long = strings.Cut(name, "=")
			isSource = name != "" && slices.ContainsFunc(pipSources, func(s string) bool { return strings.HasPrefix(s, name) })
			if len(name) > 1 && strings.HasPrefix("trusted-host", name) {
				f.add(Place{Line: line, Kind: Reroute})
			}
		} else if strings.HasPrefix(arg, "-i") || strings.HasPrefix(arg, "-f") {
			value, isSource = strings.TrimPrefix(arg[2:], "="), true
			long = value != ""
		}
		if !long && i+1 < len(args) {
			value = args[i+1]
		}
		if isSource {
			f.add(Place{line, Source, value})
		}
	}
}

// words splits a line as a shell does.
func words(s string) (out []string) {
	var word strings.Builder
	in, quote := false, byte(0)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quote == 0 && (c == ' ' || c == '\t'):
			if in {
				out = append(out, word.String())
				word.Reset()
			}
			in = false
			continue
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote != 0 && c == quote:
			quote = 0
		case quote != '\'' && c == '\\' && i+1 < len(s):
			i++
			word.WriteByte(s[i])
		default:
			word.WriteByte(c)
		}
		in = true
	}
	if in {
		out = append(out, word.String())
	}
	return out
}

var (
	bundleMirror = lazy(`(?mi)^[^#\n]*MIRROR\S*:[ \t]+["']?([^"'\s]+)`)
	bundleSSL    = lazy(`(?mi)^[ "']*BUNDLE_SSL_[A-Z_]+["']?:`)
	rubyNote     = lazy(`(?m)(?:^|[ \t])#(?:[^{\n].*)?$`)
	rubyNotes    = lazy(`(?ms)^=begin\b.*?^=end\b`)
	// What follows is the source: as a text, or as code.
	gemSource = lazy(`(?m)(?:(?:^|[;{]|\b(?:do|then|else))[ \t]*source(?:[ \t]*\([ \t]*|[ \t]+)|(?:^|[,(])[ \t]*(?::source|["']source["'])[ \t]*=>[ \t]*|(?:^|[,( \t])source:[ \t]*)\n?[ \t]*`)
)

func bundleConfig(f *found, data []byte) error {
	data = unix(data)
	f.lines(data, bundleMirror(), Source)
	f.lines(data, bundleSSL(), Reroute)
	return nil
}

// gemfile finds the text after source, or the addresses in the code there.
func gemfile(f *found, data []byte) error {
	s := string(rubyNotes().ReplaceAllFunc(unix(data), func(m []byte) []byte { return bytes.Repeat([]byte("\n"), bytes.Count(m, []byte("\n"))) }))
	s = rubyNote().ReplaceAllString(s, "")
	at, line := 0, 1 // all before at has been read, up to this line
	for _, m := range gemSource().FindAllStringIndex(s, -1) {
		i := m[1]
		if i < at {
			continue
		}
		line += strings.Count(s[at:i], "\n")
		at = i
		here := line
		is := false
		for first := true; i < len(s) && s[i] != '\n' && s[i] != ';'; i++ {
			if s[i] != '"' && s[i] != '\'' {
				if first && (s[i] == '=' || s[i] == '.') { // a variable of that name
					is = true
					break
				}
				first = false
				continue
			}
			from, to := quoted(s, i, "#{", 0)
			if to < 0 {
				return bad(here, "a quote that does not end")
			}
			if first || remote().MatchString(s[from:to]) {
				f.add(Place{here, Source, s[from:to]})
				is = true
			}
			i = to
			if first {
				break
			}
		}
		if !is {
			f.add(Place{here, Source, "#{}"})
		}
		line += strings.Count(s[at:i], "\n")
		at = i
	}
	return nil
}

// The kinds of Composer repository that are a folder, or a single package with an
// address of its own.
var composerSingle = lazy(`^(?:path|artifact|package|vcs|git|github|gitlab|bitbucket|git-bitbucket|hg|svn|fossil|perforce)$`)

func composer(f *found, data []byte) error {
	root, err := readJSON(data)
	if err != nil {
		return err
	}
	if n := root.get("repositories"); n != nil {
		for _, r := range n.vals {
			if t := r.get("type"); t != nil && composerSingle().MatchString(t.str) {
				continue
			}
			if u := r.get("url"); u != nil && u.kind == text {
				p := Place{u.line, Source, u.str}
				if composerHost().MatchString(p.Address) {
					p.Address = "http://" + p.Address
				}
				f.add(p)
			}
		}
	}
	config := root.get("config")
	for _, key := range []string{"cafile", "capath", "disable-tls"} {
		if v := config.get(key); v != nil && v.str != "" && v.str != "false" {
			f.add(Place{Line: v.line, Kind: Reroute})
		}
	}
	return nil
}

// Composer takes an address without its beginning as http.
var composerHost = lazy(`^[\w-]+(?:\.[\w-]+)+(?::[0-9]+)?(?:/|$)`)

func cargoConfig(f *found, data []byte) error {
	root, err := readTOML(data)
	if err != nil {
		return err
	}
	for _, at := range [][]string{{"source", "registry"}, {"source", "git"}, {"registries", "index"}} {
		if n := child(root, at[0]); n != nil {
			for _, v := range n.vals {
				f.addresses(child(v, at[1]))
			}
		}
	}
	f.addresses(child(child(root, "registry"), "index"))
	for _, key := range []string{"proxy", "cainfo", "proxy-cainfo"} {
		if v := child(child(root, "http"), key); v != nil {
			f.add(Place{Line: v.line, Kind: Reroute})
		}
	}
	return nil
}

// element is a start tag, or the whole text directly in an element of an XML
// file.
type element struct {
	path []string // the names of the elements around it, and its own
	attr map[string]string
	text string // for a text; attr is nil
	line int
}

func (e element) in(names ...string) bool {
	return len(e.path) >= len(names) && slices.Equal(e.path[len(e.path)-len(names):], names)
}

// readXML calls do for every start tag and for every text, at the end of its
// element. Names are without their prefix. NuGet and MSBuild do not tell
// capitals from small letters: fold gives them all as small ones.
func readXML(data []byte, fold bool, do func(element)) error {
	d := xml.NewDecoder(bytes.NewReader(data))
	again := false
	d.CharsetReader = func(charset string, in io.Reader) (io.Reader, error) {
		if again { // each one would make the rest of the file longer
			return nil, bad(0, "more than one encoding")
		}
		again = true
		switch lower(charset) {
		case "us-ascii", "ascii", "iso-8859-1", "iso-8859-15", "latin1", "windows-1252", "cp1252":
			all, err := io.ReadAll(in)
			var b strings.Builder // an address has only the signs that all of these share
			for _, c := range all {
				b.WriteRune(rune(c))
			}
			return strings.NewReader(b.String()), err
		}
		return nil, bad(0, "an encoding that sch does not read")
	}
	type inside struct {
		text []byte
		line int
	}
	var at []string
	var texts []inside
	for {
		line, _ := d.InputPos()
		t, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return bad(line, "it is not complete XML")
		}
		switch t := t.(type) {
		case xml.StartElement:
			if len(at) == maxDepth {
				return bad(line, "more than sch reads")
			}
			name := t.Name.Local
			if fold {
				name = lower(name)
			}
			at, texts = append(at, name), append(texts, inside{})
			attr := map[string]string{}
			for _, a := range t.Attr {
				attr[lower(a.Name.Local)] = a.Value
			}
			do(element{path: at, attr: attr, line: line})
		case xml.EndElement:
			in := texts[len(texts)-1]
			if body := strings.TrimSpace(string(in.text)); body != "" {
				do(element{path: at, text: body, line: in.line})
			}
			at, texts = at[:len(at)-1], texts[:len(texts)-1]
		case xml.CharData:
			if len(texts) == 0 {
				continue
			}
			in := &texts[len(texts)-1]
			if rest := bytes.TrimLeft(t, " \t\r\n"); len(in.text) == 0 {
				in.line = line + bytes.Count(t[:len(t)-len(rest)], []byte("\n"))
				in.text = append(in.text, rest...)
			} else {
				in.text = append(in.text, t...)
			}
		}
	}
}

// properties are the texts that a file gives a name. A name can have several,
// and which of them counts depends on the machine.
type properties struct {
	texts map[string][]string
	steps int // of fill, for the whole file
}

const (
	maxTexts = 4 // of one name, and with 16 for one address
	maxFill  = 16
	// unclear stands for a name with more. It is no name itself, and looks like
	// no folder.
	unclear = "${}"
)

func (n *properties) add(name, text string) {
	if n.texts == nil {
		n.texts = map[string][]string{}
	}
	have := n.texts[name]
	switch {
	case slices.Contains(have, text), len(have) > 0 && have[0] == unclear:
	case len(have) == maxTexts || len(text) > maxAddress:
		n.texts[name] = []string{unclear}
	default:
		n.texts[name] = append(have, text)
	}
}

// fill gives every text that s can stand for, and false if that is too much.
// pattern finds a name; one that n does not have stays as it is.
func (n *properties) fill(s string, pattern *regexp.Regexp) (out []string, ok bool) {
	for todo := []string{s}; len(todo) > 0; {
		s, todo = todo[0], todo[1:]
		if n.steps++; n.steps > 10*maxPlaces || len(s) > maxAddress {
			return nil, false
		}
		var name string
		var texts []string
		for _, m := range pattern.FindAllStringSubmatchIndex(s, -1) {
			if texts = n.texts[s[m[2]:m[3]]]; texts != nil {
				name = s[m[0]:m[1]]
				break
			}
		}
		if texts == nil {
			out = append(out, s)
		}
		times := strings.Count(s, name)
		for _, text := range texts { // the name has the same one everywhere
			if len(out)+len(todo) == maxFill || len(s)+times*(len(text)-len(name)) > maxAddress {
				return nil, false
			}
			todo = append(todo, strings.ReplaceAll(s, name, text))
		}
	}
	return out, true
}

// places are the addresses in raw with their names filled in. split takes one
// that is a list apart.
func (n *properties) places(f *found, raw []Place, pattern *regexp.Regexp, split func(Place) []Place) (err error) {
	for _, p := range raw {
		all, ok := n.fill(p.Address, pattern)
		if !ok {
			err = errMore
			all = []string{pattern.ReplaceAllLiteralString(p.Address, unclear)}
		}
		for _, s := range all {
			f.add(split(Place{p.Line, p.Kind, s})...)
		}
	}
	return err
}

var (
	mavenName   = lazy(`\$\{([^${}]+)\}`)
	msbuildName = lazy(`\$\(([\w.-]+)\)`)
)

func pom(f *found, data []byte) error {
	var named properties
	var raw found
	err := readXML(data, false, func(e element) {
		switch {
		case e.attr != nil:
		case e.in("repositories", "repository", "url"), e.in("pluginRepositories", "pluginRepository", "url"):
			raw.add(Place{e.line, Source, e.text})
		case len(e.path) > 1 && e.path[len(e.path)-2] == "properties":
			named.add(e.path[len(e.path)-1], e.text)
		}
	})
	return errors.Join(err, named.places(f, raw.places, mavenName(), func(p Place) []Place { return []Place{p} }))
}

func nuget(f *found, data []byte) error {
	type source struct {
		key string
		Place
	}
	var all []source
	disabled := map[string]bool{}
	err := readXML(data, true, func(e element) {
		key, value := e.attr["key"], strings.TrimSpace(e.attr["value"])
		switch {
		case e.attr == nil:
		case e.in("packagesources", "add"):
			all = append(all, source{key, Place{e.line, Source, value}})
		case e.in("disabledpackagesources", "add"):
			disabled[key] = lower(value) == "true"
		case e.in("disabledpackagesources", "clear"):
			clear(disabled)
		case e.in("config", "add") && lower(key) == "http_proxy":
			f.add(Place{Line: e.line, Kind: Reroute})
		}
	})
	for _, s := range all {
		if !disabled[s.key] {
			f.add(s.Place)
		}
	}
	return err
}

// sourceList takes an MSBuild list apart, and leaves out the list itself, with
// which most of them begin.
func sourceList(p Place) (out []Place) {
	for _, s := range strings.SplitN(p.Address, ";", 2*maxFound) {
		body := strings.TrimSpace(s)
		switch lower(body) {
		case "", "$(restoresources)", "$(restoreadditionalprojectsources)":
		default:
			out = append(out, Place{p.Line + strings.Count(s[:strings.Index(s, body)], "\n"), p.Kind, body})
		}
		p.Line += strings.Count(s, "\n")
	}
	return out
}

func msbuild(f *found, data []byte) error {
	var named properties
	var raw found
	small := func(s string) string { return msbuildName().ReplaceAllStringFunc(s, lower) } // names, and not addresses
	err := readXML(data, true, func(e element) {
		switch name := e.path[len(e.path)-1]; {
		case e.attr != nil:
		case name == "restoresources", name == "restoreadditionalprojectsources":
			raw.add(sourceList(Place{e.line, Source, small(e.text)})...)
		case name == "restoreconfigfile":
			f.add(Place{Line: e.line, Kind: Other})
		case len(e.path) > 1 && e.path[len(e.path)-2] == "propertygroup":
			named.add(name, small(e.text))
		}
	})
	return errors.Join(err, named.places(f, raw.places, msbuildName(), func(p Place) []Place {
		all := sourceList(p)
		for i := range all {
			all[i].Line = p.Line
		}
		return all
	}))
}

var (
	// These flags can stand before -s in one word, as in -Bs.
	mavenShort = lazy(`^-(?:gs|[BCceNoqUVXhv]*s)`)
	javaHome   = lazy(`(?m)(?:-D|^[ \t]*systemProp\.)(?:user\.home|maven\.(?:home|conf|(?:user|global|installation|project)\.(?:conf|settings)))[ \t]*[=:]`)
	javaProxy  = lazy(`(?m)(?:-D|^[ \t]*systemProp\.)(?:https?\.proxyHost|socksProxyHost|javax\.net\.ssl\.trustStore|aether\.connector\.https\.securityMode|maven\.wagon\.http\.ssl\.(?:insecure|allowall))[ \t]*[=:]`)
	javaSign   = lazy(`\\u+[0-9A-Fa-f]{4}`)
)

// otherSettings reports whether an argument makes Maven read another settings
// file. Maven takes a shortened name, a long one with one dash, and -s together
// with its file.
func otherSettings(arg string) bool {
	if !strings.HasPrefix(arg, "-") {
		return false
	}
	name, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
	begins := func(long string) bool { return len(name) > 1 && strings.HasPrefix(long, name) }
	switch {
	case begins("settings"), begins("global-settings"):
		return true
	case strings.HasPrefix(arg, "--"), begins("show-version"), begins("strict-checksums"):
		return false
	}
	return mavenShort().MatchString(arg)
}

func mavenConfig(f *found, data []byte) error {
	for i, l := range strings.Split(string(unix(data)), "\n") {
		if strings.HasPrefix(l, "#") { // a comment since Maven 3.9, and before that a mistake
			continue
		}
		for _, arg := range strings.Fields(l) {
			if otherSettings(strings.Trim(arg, `"'`)) {
				f.add(Place{Line: i + 1, Kind: Other})
			}
		}
	}
	return jvmConfig(f, data)
}

func jvmConfig(f *found, data []byte) error {
	data = bytes.Map(func(r rune) rune { // a shell takes these away
		if r == '"' || r == '\'' || r == '\\' {
			return -1
		}
		return r
	}, unix(data))
	f.lines(data, javaHome(), Other)
	f.lines(data, javaProxy(), Reroute)
	return nil
}

func gradleProperties(f *found, data []byte) error {
	data = javaSign().ReplaceAllFunc(unix(data), func(m []byte) []byte {
		n, _ := strconv.ParseUint(string(m[len(m)-4:]), 16, 16)
		return []byte(string(rune(n)))
	})
	f.lines(data, javaHome(), Other)
	f.lines(data, javaProxy(), Reroute)
	return nil
}

var remote = lazy(`^[A-Za-z][A-Za-z0-9+.-]*:/{2}`)

// quoted gives the start and the end of what the quotes at i hold, or an end of
// -1. In double quotes, ${ } holds code that can have quotes of its own; in Ruby
// it is #{ }.
func quoted(s string, i int, code string, deep int) (from, end int) {
	quote := s[i : i+1]
	if long := strings.Repeat(quote, 3); strings.HasPrefix(s[i:], long) {
		quote = long
	}
	from = i + len(quote)
	open := 0
	for end = from; end < len(s); end++ {
		switch c := s[end]; {
		case open == 0 && strings.HasPrefix(s[end:], quote):
			return from, end
		case c == '\n' && open == 0 && len(quote) == 1:
			return from, -1
		case c == '\\' && open == 0:
			end++
		case quote[0] == '"' && open == 0 && strings.HasPrefix(s[end:], code):
			open = 1
			end++
		case open > 0 && c == '{':
			open++
		case open > 0 && c == '}':
			open--
		case open > 0 && (c == '"' || c == '\''):
			if deep == maxDepth {
				return from, -1
			}
			f, e := quoted(s, end, code, deep+1)
			if e < 0 {
				return from, -1
			}
			end = e + f - end - 1
		}
	}
	return from, -1
}

// publishes is the end of the code before the { of a block for publishing.
var publishes = lazy(`(?:^|\W)(?:(?:maven|nexus)?[pP]ublishing|publications|uploadArchives|distributionManagement)(?:\.(?:repositories(?:\.\w+)?|apply))?\s*(?:\(\s*\))?\s*$|\(\s*\w*Publish\w*(?:\.class|::class(?:\.java)?)?\s*\)\s*$|<\w*Publish\w*>\s*(?:\([^()]*\))?(?:\.\w+)*\s*$`)

const repositories = "epositories" // also pluginRepositories

var (
	gradleURL    = lazy(`(?:^|[^\w.])(?:url\b\s*=?\s*|setUrl\s*\(\s*|maven\s*\(\s*)([^\s)=:].*)$`)
	gradleFolder = lazy(`(?i)\bfile\b|dir\b|\blayout\b|directory|^(?:uri\s*\(\s*)?["'][^:$]*["'][\s)]*$|^["']\$\{System\.getProperty\(["']user\.home["']\)\}[/"']`)
	// A block for one of them, as in repositories.maven { }.
	oneRepository = lazy(repositories + `\s*\.\s*(?:maven|ivy|exclusiveContent|apply|configure)$`)
	gradleCenter  = lazy(`(?:^|\W)jcenter\s*\(`)
)

// gradle finds the sources in a repositories block: an address that stands
// there as a text, or code that gives one. A block for publishing says nothing
// about what a build takes.
func gradle(f *found, data []byte) error {
	type around struct{ repositories, publishing bool }
	var blocks []around
	var in around
	s, line := string(data), 1
	// Of this statement: its code without texts and comments, all of it, its
	// first line, and whether it has the word repositories, or an address. Then
	// the code of the line before.
	var code, all strings.Builder
	first, named, address, before := 0, false, false, ""
	write := func(b byte) {
		if blank := b == ' ' || b == '\t' || b == '\r' || b == '\n'; blank && all.Len() == 0 {
			return
		} else if blank {
			b = ' '
		}
		if first == 0 {
			first = line
		}
		code.WriteByte(b)
		all.WriteByte(b)
	}
	finish := func() {
		if (in.repositories || named) && !in.publishing && all.Len() > 0 {
			if m := gradleURL().FindStringSubmatch(strings.TrimRight(all.String(), " ")); m != nil && !address && !gradleFolder().MatchString(m[1]) {
				f.add(Place{first, Source, "$" + m[1][:min(len(m[1]), 100)]})
			}
			if gradleCenter().MatchString(code.String()) {
				f.add(Place{first, Source, "https://jcenter.bintray.com/"})
			}
		}
		before = strings.TrimRight(code.String(), " ")
		code.Reset()
		all.Reset()
		first, address = 0, false
		named = strings.HasSuffix(before, repositories)
	}
	last := byte(0) // the last sign that is no blank
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case strings.HasPrefix(s[i:], "//"):
			if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
				i += n
			} else {
				i = len(s)
			}
			continue
		case strings.HasPrefix(s[i:], "/*"):
			n := strings.Index(s[i+2:], "*/")
			if n < 0 {
				return bad(line, "a comment that does not end")
			}
			line += strings.Count(s[i:i+2+n], "\n")
			i += n + 4
			continue
		case c == '"' || c == '\'':
			from, to := quoted(s, i, "${", 0)
			if to < 0 {
				return bad(line, "a quote that does not end")
			}
			if first == 0 {
				first = line
			}
			body := s[from:to]
			if (in.repositories || named) && !in.publishing && remote().MatchString(body) {
				f.add(Place{line, Source, body})
				address = true
			}
			end := to + from - i
			all.WriteString(strings.ReplaceAll(s[i:end], "\n", " "))
			line += strings.Count(body, "\n")
			i, last = end, c
			continue
		case c == '\n':
			if all.Len() > 0 && !strings.ContainsRune("(=,.+:?", rune(last)) {
				finish()
			}
			write(c)
			line++
		case c == ';':
			finish()
			before, named = "", false
		case c == '{': // it can stand on the next line
			if all.Len() > 0 {
				finish()
			}
			blocks = append(blocks, in)
			in = around{in.repositories || named || oneRepository().MatchString(before), in.publishing || publishes().MatchString(before)}
			before, named = "", false
		case c == '}':
			finish()
			if n := len(blocks); n > 0 {
				blocks, in = blocks[:n-1], blocks[n-1]
			}
			before, named = "", false
		default:
			write(c)
			if c == 's' && strings.HasSuffix(s[:i+1], repositories) {
				named = true
			}
		}
		if c := s[i]; c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			last = c
		}
		i++
	}
	finish()
	return nil
}
