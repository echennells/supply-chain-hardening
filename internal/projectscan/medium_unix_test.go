//go:build linux || darwin

package projectscan

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func put(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, data := range files {
		file := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func inspectDir(t *testing.T, dir string, opt Options) Report {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("local traversal is tested on the unprivileged pass")
	}
	return InspectContext(context.Background(), dir, opt)
}

func TestParentProject(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	put(t, home, map[string]string{
		"package.json": "{}", ".npmrc": "",
		"alone/src/a.js":          "",
		"repo/package.json":       `{"scripts":{"dev":"node a.woff2"}}`,
		"repo/src/deep/a.js":      "",
		"repo/app/package.json":   "{}",
		"rust/.cargo/config":      "",
		"rust/app/main.rs":        "",
		"repo/yaml/package.yaml":  "name: x\n",
		"repo/dir/package.json/x": "",
		"mise/mise.toml":          "", "mise/app/package.json": "{}",
	})
	if err := os.Symlink(filepath.Join(home, "repo/src"), filepath.Join(home, "link")); err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]struct {
		rule, path string
		code       int
	}{
		"alone/src":     {"", "", 0},
		"repo/src/deep": {"unread", "../../package.json", 2},
		"link/deep":     {"unread", "../../package.json", 2},
		"repo/app":      {"parent-project", "../package.json", 0},
		"rust/app":      {"parent-project", "../.cargo/config", 0},
		"repo/yaml":     {"unread", "../package.json", 2},
		"repo/dir":      {"unread", "../package.json", 2},
		"mise/app":      {"parent-project", "../mise.toml", 0},
	} {
		r := inspectDir(t, filepath.Join(home, dir), Options{})
		if code := r.ExitCode(false); code != want.code {
			t.Errorf("%s: exit %d, want %d", dir, code, want.code)
		}
		if want.rule == "" && len(r.Findings) != 0 || want.rule != "" && (len(r.Findings) != 1 || r.Findings[0].Rule != want.rule || r.Findings[0].Path != want.path) {
			t.Errorf("%s: %+v", dir, r.Findings)
		}
	}
	// A relative folder has the same parents.
	t.Chdir(filepath.Join(home, "repo/src"))
	if r := inspectDir(t, ".", Options{}); r.ExitCode(false) != 2 {
		t.Errorf("relative folder: %+v", r.Findings)
	}
}

func TestAcceptUnread(t *testing.T) {
	root := t.TempDir()
	put(t, root, map[string]string{"a/package.json": `{"scripts":`, "b/package.json": `{"scripts":`, "c/package.json": `{"scripts":{"x":"node a.woff2"}}`})
	for _, c := range []struct {
		accept       []string
		code, strict int
	}{
		{nil, 2, 2},
		{[]string{"a/package.json"}, 2, 2},
		{[]string{"a/package.json", "b/package.json"}, 1, 1},
		{[]string{"a/package.json", "b/package.json", "c/package.json"}, 1, 1},
	} {
		r := inspectDir(t, root, Options{AcceptUnread: c.accept})
		if r.ExitCode(false) != c.code || r.ExitCode(true) != c.strict || len(r.Findings) != 3 {
			t.Errorf("%v: %d %d %+v", c.accept, r.ExitCode(false), r.ExitCode(true), r.Findings)
		}
	}
	if err := os.RemoveAll(filepath.Join(root, "c")); err != nil {
		t.Fatal(err)
	}
	if r := inspectDir(t, root, Options{AcceptUnread: []string{"a/package.json", "b/package.json"}}); r.ExitCode(true) != 0 || len(r.Findings) != 2 {
		t.Errorf("accepted files: %+v", r)
	}
}

// An accepted file must not hide a limit, a folder or another file.
func TestAcceptedFileIsOneFile(t *testing.T) {
	accept := Options{Branches: true, AcceptUnread: []string{"a/big.woff2", "package.json", "sub"}}
	root := t.TempDir()
	put(t, root, map[string]string{"package.json/x": "", "sub/vite.config.js": ""})
	if err := os.Chmod(filepath.Join(root, "sub"), 0); err != nil {
		t.Fatal(err)
	}
	r := inspectDir(t, root, Options{AcceptUnread: accept.AcceptUnread})
	_ = os.Chmod(filepath.Join(root, "sub"), 0o755)
	if r.Complete {
		t.Errorf("accepted a folder: %+v", r.Findings)
	}

	root = t.TempDir()
	put(t, root, map[string]string{"a/big.woff2": "", "package.json": `{"scripts":{"x":"node a.woff2"}}`})
	if err := os.Truncate(filepath.Join(root, "a/big.woff2"), 128<<20+1); err != nil {
		t.Fatal(err)
	}
	commit(t, root)
	if r := inspectDir(t, root, accept); r.Complete {
		t.Errorf("accepted a limit: %+v", r.Findings)
	}
}

func commit(t *testing.T, root string) {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	// Plumbing stores the bytes as they are, whatever the attributes say.
	for _, command := range []string{
		"git init -q",
		`git ls-files -oz | while IFS= read -r -d "" f; do git update-index --add --cacheinfo "100644,$(git hash-object -w --no-filters -- "$f"),$f" || exit 1; done`,
		"git -c user.name=t -c user.email=t@example.invalid commit -qm x",
	} {
		c := exec.Command("bash", "-c", command)
		c.Dir = root
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", command, err, out)
		}
	}
}

func TestWorkingTreeEncoding(t *testing.T) {
	for _, c := range []struct {
		name, attributes, rule string
	}{
		{"all files", "*.js working-tree-encoding=UTF-16\n", "unread"},
		{"a path", "**/vite.config.* working-tree-encoding=UTF-16\n", "unread"},
		{"another folder", "docs/* working-tree-encoding=UTF-16\napp/**/*.js working-tree-encoding=UTF-16\n", ""},
		{"one file", "/vite.config.js text working-tree-encoding=UTF-7\n", "unread"},
		{"any case", "VITE.CONFIG.JS working-tree-encoding=UTF-16LE\n", "unread"},
		{"a macro", "[attr]x working-tree-encoding=UTF-16\n", "unread"},
		{"other files", "*.ps1 working-tree-encoding=UTF-16\n*.js text eol=lf\n", ""},
		{"the normal one", "*.js working-tree-encoding=UTF-8\n", ""},
	} {
		root := t.TempDir()
		put(t, root, map[string]string{".gitattributes": c.attributes, "vite.config.js": "export default {}\n"})
		commit(t, root)
		r := inspectDir(t, root, Options{Branches: true})
		got := ""
		if len(r.Findings) > 0 {
			got = r.Findings[0].Rule + r.Findings[0].Path
		}
		if c.rule == "" && got != "" || c.rule != "" && got != c.rule+"vite.config.js" {
			t.Errorf("%s: %+v", c.name, r.Findings)
		}
	}
}

func TestAttributePatterns(t *testing.T) {
	root := t.TempDir()
	if out, err := exec.Command("git", "init", "-q", root).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, c := range []struct {
		pattern, name string
		want          bool
	}{
		{"*.js", "a/b.js", true},
		{"/b.js", "a/b.js", false},
		{"a/*.js", "a/b.js", true},
		{"a/*.js", "a/c/b.js", false},
		{"**/b.js", "b.js", true},
		{"**/b.js", "a/c/b.js", true},
		{"a/**", "a/c/b.js", true},
		{"a/**", "a", false},
		{"a/**/b.js", "a/b.js", true},
		{"a/**/b.js", "a/c/d/b.js", true},
		{"a/**/b.js", "c/a/b.js", false},
		{"*.[rR][cC]", "a/x.rc", true},
		{"*.[rR][cC]", "a/b.js", false},
		{"a**/b.js", "abc/d/b.js", true},
		{"/a**", "a/b/c.js", true},
		{"[!a].js", "b.js", true},
		{"\"a b.js\"", "a b.js", true},
		{"[x/p]ackage.json", "package.json", true},
		{"*.[j/]son", "package.json", true},
		{"[^P]ackage.json", "package.json", true},
		{"[Q-p]ackage.json", "package.json", true},
		{"p??/package.json", "p\u00e9/package.json", true},
		{"p\xc3*/package.json", "p\u00e9/package.json", true},
		{"*\xa9/package.json", "p\u00e9/package.json", true},
		{"[pP]ackage.json", "package.json", true},
		{"[ab]ackage.json", "package.json", false},
	} {
		match := attributePattern(c.pattern)
		if got := match == nil || match(c.name); got != c.want {
			t.Errorf("%s %s: %v", c.pattern, c.name, got)
		}
		put(t, root, map[string]string{".gitattributes": c.pattern + " text=found\n"})
		out, err := exec.Command("git", "-C", root, "check-attr", "text", "--", c.name).Output()
		// Versions of Git read some forms differently. Those are not followed, and
		// then a match in any version is enough to count.
		if got := strings.HasSuffix(strings.TrimSpace(string(out)), ": found"); err != nil || got && !c.want || !got && c.want && match != nil {
			t.Errorf("git says %v for %s %s: %v", got, c.pattern, c.name, err)
		}
	}
}

func TestAttributesAreBounded(t *testing.T) {
	deep := strings.Repeat("a/", 2000) + "package.json"
	files := []blob{{name: deep}}
	for i := range 20000 {
		files = append(files, blob{name: fmt.Sprintf("%d/package.json", i)})
	}
	var data strings.Builder
	for i := range 99 {
		fmt.Fprintf(&data, "**/a/**/a/**/b%d/package.json working-tree-encoding=UTF-16\na/**/%sb%d working-tree-encoding=UTF-16\n", i, strings.Repeat("a/", 900), i)
	}
	for _, text := range []string{data.String(), strings.Repeat("x", maxFile-99) + " working-tree-encoding=UTF-16\n"} {
		s := fixture()
		start := time.Now()
		s.attributes(".gitattributes", []byte(text), files)
		if spent := time.Since(start); spent > 10*time.Second {
			t.Error(spent)
		}
	}
}

func TestLargeFilePointer(t *testing.T) {
	const text = "version https://git-lfs.github.com/spec/v1\noid sha256:aa\nsize 3\n"
	root := t.TempDir()
	put(t, root, map[string]string{"a.woff2": text, "bin/a.exe": text, "vite.config.js": text, "README.md": text})
	commit(t, root)
	r := inspectDir(t, root, Options{Branches: true, Extended: true})
	got := make(map[string]string)
	for _, f := range r.Findings {
		if f.Ref != "worktree" {
			got[f.Path] = f.Rule
		}
	}
	if len(got) != 2 || got["bin/a.exe"] != "native-helper" || got["vite.config.js"] != "unread" {
		t.Errorf("%+v", r.Findings)
	}
}
