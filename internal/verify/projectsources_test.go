//go:build linux || darwin || windows

package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/sources"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// sch verify names the sources of a project that the person's own settings do
// not name, and nothing depends on it.
func TestProjectSources(t *testing.T) {
	run := func(files, env map[string]string) (Report, string) {
		s := projectSession(t)
		s.workDir = "/home/u/shop"
		s.files["/home/u/shop/file"] = ""
		maps.Copy(s.files, files)
		if s.env = maps.Clone(s.env); s.env == nil {
			s.env = map[string]string{}
		}
		maps.Copy(s.env, env)
		r, _ := d631Run(t, s)
		var out strings.Builder
		FormatTable(&out, r, FormatOptions{})
		_, end, _ := strings.Cut(out.String(), "find\nout before you install:\n")
		return r, end
	}
	const at = "/home/u/shop/"
	for _, c := range []struct {
		name       string
		files, env map[string]string
		want       string
	}{
		{"npm", map[string]string{at + ".npmrc": "registry=https://user:secret@npm.evil.example/t0ken/\n"}, nil, "  .npmrc line 1  npm.evil.example\n"},
		{"above the folder", map[string]string{"/home/u/.npmrc": "", "/home/uv.toml": "index-url = 'https://a.example/simple'\n"}, nil, "  /home/uv.toml line 1  a.example\n"},
		{"without encryption", map[string]string{at + "Gemfile": "source 'http://rubygems.org'\n"}, nil, "  Gemfile line 1  rubygems.org, without encryption\n"},
		{"Maven", map[string]string{at + ".mvn/maven.config": "-s\nx.xml\n", at + "pom.xml": "<project><repositories><repository><url>https://m.example/m2</url></repository></repositories></project>"}, nil,
			"  pom.xml line 1            m.example\n  .mvn/maven.config line 1  makes Maven read other settings than yours\n"},
		{"cannot be read", map[string]string{at + "uv.toml": "a = 1\na = 2\n", at + "composer.json": strings.Repeat(" ", maxProjectFile) + "{}"}, nil,
			"  uv.toml        sch could not read all of it\n  composer.json  sch could not read all of it\n"},
		{"a variable", map[string]string{at + ".npmrc": "registry=${REG}\n@s:registry=https:evil\nproxy=http://p\n"}, map[string]string{"REG": "https://secret.example"},
			"  .npmrc line 1  an address that a variable fills in\n  .npmrc line 2  an address that is not an ordinary one\n  .npmrc line 3  a proxy or certificates: another server can answer for the usual one\n"},
		{"once", map[string]string{at + "requirements.txt": "-i https://a.example/x\n-f https://a.example/y\n"}, nil, "  requirements.txt line 1  a.example\n"},

		{"the public ones", map[string]string{at + ".npmrc": "registry=https://registry.npmjs.org/\n", at + "Gemfile": "source 'https://rubygems.org'\n",
			at + "build.gradle.kts": "repositories { mavenCentral(); maven(\"https://plugins.gradle.org/m2/\") }\n", at + "nuget.config": "<configuration><packageSources><clear/><add key='x' value='https://api.nuget.org/v3/index.json'/></packageSources></configuration>"}, nil, ""},
		{"the person's own", map[string]string{at + ".npmrc": "@acme:registry=https://npm.acme.example/\n", "/home/u/.npmrc": "//npm.acme.example/:_authToken=x\n",
			at + "pyproject.toml": "[[tool.poetry.source]]\nurl = 'https://py.acme.example/simple/'\n", "/home/u/.config/uv/uv.toml": "index-url = 'https://py.acme.example/simple'\n",
			at + "composer.json": `{"repositories":[{"type":"composer","url":"https://php.acme.example"}]}`, "/home/u/.config/composer/auth.json": `{"http-basic":{"php.acme.example":{"username":"x"}}}`,
			at + ".cargo/config.toml": "[registries.x]\nindex = 'sparse+https://rs.acme.example/i/'\n", "/home/u/.cargo/config.toml": "[registries.y]\nindex = 'sparse+https://rs.acme.example/i/'\n",
			at + "Gemfile": "source 'https://gems.acme-x.example'\n", "/home/u/.bundle/config": "---\nBUNDLE_GEMS__ACME___X__EXAMPLE: \"u:p\"\n",
			at + "pom.xml": "<project><repositories><repository><url>https://m.acme.example/m2</url></repository></repositories></project>", "/home/u/.m2/settings.xml": "<settings><mirrors><mirror><url>https://m.acme.example/m2/</url></mirror></mirrors></settings>",
			at + "settings.gradle": "repositories { maven { url 'https://g.acme.example/m2' } }\n", "/home/u/.gradle/init.d/own.gradle": "allprojects { repositories { maven { url 'https://g.acme.example/m2' } } }\n",
			at + "nuget.config": "<configuration><packageSources><add key='x' value='https://n.acme.example/v3/index.json'/></packageSources></configuration>", "/home/u/.nuget/NuGet/NuGet.Config": "<configuration><packageSources><add key='x' value='https://n.acme.example/v3/index.json'/></packageSources></configuration>"}, nil, ""},
		{"by a variable", map[string]string{at + ".npmrc": "registry=https://npm.acme.example/\n"}, map[string]string{"npm_config_registry": "https://npm.acme.example"}, ""},
		{"a variable that npm run passes on", map[string]string{at + ".npmrc": "registry=https://npm.acme.example/\n"},
			map[string]string{"npm_config_registry": "https://npm.acme.example", "npm_command": "run-script"}, "  .npmrc line 1  npm.acme.example\n"},
		{"a file in the project that a variable names", map[string]string{at + "requirements.txt": "-i https://py.evil.example/simple\n", at + ".git/HEAD": "", at + ".venv/pip.conf": "[global]\nindex-url = https://py.evil.example/simple\n"},
			map[string]string{"VIRTUAL_ENV": at + ".venv"}, "  requirements.txt line 1  py.evil.example\n"},
		{"a login in a variable", map[string]string{at + "composer.json": `{"repositories":[{"type":"composer","url":"https://php.acme.example"}]}`},
			map[string]string{"COMPOSER_AUTH": `{"bearer":{"php.acme.example":"x"}}`}, ""},
		{"another address of theirs", map[string]string{at + "uv.toml": "index-url = 'https://py.acme.example/other'\n"}, map[string]string{"UV_INDEX": "x=https://py.acme.example/simple"},
			"  uv.toml line 1  py.acme.example, another address there than usual\n"},
	} {
		files := map[string]string{}
		for name, body := range c.files {
			if !strings.HasPrefix(name, at) {
				files[name] = body
			}
		}
		want, _ := run(files, c.env)
		got, end := run(c.files, c.env)
		if end != c.want {
			t.Errorf("%s:\n%swant\n%s", c.name, end, c.want)
		}
		if !slices.Equal(got.Rows, want.Rows) || got.ExitCode(true, "any") != want.ExitCode(true, "any") {
			t.Errorf("%s: the project changes a row", c.name)
		}
		data, err := json.Marshal(got.ProjectSources)
		if err != nil || got.ProjectSources == nil || strings.Contains(string(data), "secret") || strings.Contains(string(data), "t0ken") {
			t.Errorf("%s: %s %v", c.name, data, err)
		}
	}
	g, _ := run(map[string]string{at + "Gemfile": "source 'https://g.example'\n"}, nil)
	var out strings.Builder
	FormatTable(&out, g, FormatOptions{})
	if !strings.Contains(out.String(), "A project can change them.\n\nThese lines bring in") {
		t.Errorf("%s", out.String())
	}
	r, _ := run(map[string]string{at + ".npmrc": "\nregistry=http://npm.evil.example/\n"}, nil)
	if data, _ := json.Marshal(r.ProjectSources); string(data) != `[{"path":"/home/u/shop/.npmrc","line":2,"tools":["npm","pnpm","Yarn","Bun","Deno"],"kind":"source","host":"npm.evil.example"}]` {
		t.Errorf("%s", data)
	}
}

// A reader that hangs or fails does not take the report with it.
func TestReadWithin(t *testing.T) {
	stop := make(chan bool)
	defer close(stop)
	for name, read := range map[string]func() ([]sources.Place, error){
		"hangs": func() ([]sources.Place, error) { <-stop; return nil, nil },
		"fails": func() ([]sources.Place, error) { panic("x") },
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		if got, err := readWithin(ctx, read); err == nil || got != nil {
			t.Errorf("%s: %v %v", name, got, err)
		}
		cancel()
		if _, err := readWithin(ctx, func() ([]sources.Place, error) { t.Error("read after the end"); return nil, nil }); err == nil {
			t.Error("no error after the end")
		}
	}
	if got, err := readWithin(context.Background(), func() ([]sources.Place, error) { return []sources.Place{{Line: 1}}, nil }); err != nil || len(got) != 1 {
		t.Errorf("%v %v", got, err)
	}
}

// Neither many lines nor many files take the report away, and what was left out
// is said.
func TestProjectTooMuch(t *testing.T) {
	s := projectSession(t)
	s.workDir = "/home/u/shop"
	var lines strings.Builder
	for i := range 199 {
		fmt.Fprintf(&lines, "-i https://a%d.example\n", i)
	}
	dir := s.workDir
	for range 8 {
		s.files[dir+"/requirements.txt"] = lines.String()
		dir += "/a"
	}
	s.workDir = dir
	s.files[dir+"/file"] = ""
	r, _ := d631Run(t, s)
	last := r.ProjectSources[len(r.ProjectSources)-1]
	if len(r.ProjectSources) != maxProjectLines+1 || last.Kind != "unread" || last.Path != dir {
		t.Errorf("%d lines, the last %+v", len(r.ProjectSources), last)
	}

	s = projectSession(t) // much to read: the last files are not read, and named
	s.workDir = "/home/u/shop"
	dir = s.workDir
	for range 10 {
		s.files[dir+"/composer.json"] = `{"x": "` + strings.Repeat("x", 500<<10) + `", "repositories": [{"type": "composer", "url": "https://a.example"}]}`
		dir += "/a"
	}
	s.workDir = dir
	s.files[dir+"/file"] = ""
	kinds := map[string]int{}
	r, _ = d631Run(t, s)
	for _, p := range r.ProjectSources {
		kinds[p.Kind]++
	}
	if kinds["source"] != 8 || kinds["unread"] != 2 {
		t.Errorf("of ten large files: %v", kinds)
	}

	ended, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := trust.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	c := &runCtx{opts: Options{Resolver: res}}
	c.projects = probe.NewProjectPaths(c.opts.Resolver, "/home/u", "/")
	if files, places := c.readProject(ended); files == nil || len(places) != 1 || places[0].Kind != "unread" || places[0].Path != "/" {
		t.Errorf("after the end: %v, %v", files, places)
	}
	c.projects.WorkDir, c.projects.SearchFrom = "", ""
	if files, places := c.readProject(context.Background()); files != nil || places != nil {
		t.Errorf("without a folder: %v, %v", files, places)
	}
}
