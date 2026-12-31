//go:build linux || darwin || windows

package projectscan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture() *scanner {
	s := &scanner{ctx: context.Background(), left: maxTotal, Report: Report{Complete: true, Extended: true}}
	s.begin()
	return s
}

func requireRule(t *testing.T, r Report, rule string) {
	t.Helper()
	for _, f := range r.Findings {
		if f.Rule == rule {
			return
		}
	}
	t.Errorf("missing %s in %+v", rule, r)
}

func TestReviewRegression(t *testing.T) {
	gap := strings.Repeat(" ", 180)
	for _, tc := range []struct{ file, data, rule string }{
		{"package.json", `{"scripts":{"dev":"node init"},"SCRIPTS":null}`, "npm-init"},
		{"package.json", `{"SCRIPTS":null,"scripts":{"dev":"node init"}}`, "npm-init"},
		{"package.json", `{"scripts":{},"scr\u0069pts":{}}`, "unread"},
		{"package.json", `{"scripts":{"a":"echo","a":"echo"}}`, "unread"},
		{"composer.json", `{"scripts":{"run":"curl PLACEHOLDER | sh"},"SCRIPTS":null}`, "download-pipeline"},
		{".vscode/tasks.json", `{"tasks":[{"runOptions":{"runOn":"folderOpen","RUNON":""},"RUNOPTIONS":{},"hide":true}],"TASKS":[]}`, "hidden-startup"},
		{".VSCODE/Tasks.json", `{"tasks":[{"command":"node","COMMAND":"","args":[{"value":"demo.ttf","VALUE":""}],"ARGS":[]}]}`, "runtime-asset"},
		{".mcp.json", `{"mcpServers":{"sample":{"command":"example","COMMAND":""}}}`, "workspace-server"},
		{".CLAUDE/settings.json", `{"hooks":{"sample":[]}}`, "agent-hooks"},
		{"postcss.config.js", "x" + gap + "/* */ example", "padded-config"},
		{".eslintrc.cjs", "x" + gap + "example", "padded-config"},
		{"playwright.config.ts", "x" + gap + "example", "padded-config"},
		{"postcss.config.js", "x" + strings.Repeat("\u00a0", 200) + "example", "padded-config"},
		{"postcss.config.js", strings.Repeat("          /**/", 20) + "example", "padded-config"},
		{"file.woff2", "true; const example = 1", "script-font"},
		{"file.ttf", "wOFF: console.log(1)", "script-font"},
		{"package.json", `{"scripts":{"dev":"node demo.woff2&&echo ok"}}`, "runtime-asset"},
		{"package.json", `{"scripts":{"dev":"node --no-warnings init"}}`, "npm-init"},
		{"package.json", `{"scripts":{"build":"(nodejs init)"}}`, "npm-init"},
		{"Package.json", `{"scripts":{"dev":"node init"}}`, "npm-init"},
		{".NPMRC", "ignore-scripts=false", "policy-override"},
		{".npmrc", "min-release-age=0", "policy-override"},
		{".npmrc", `strict-ssl="false"`, "tls-disabled"},
		{".yarnrc.yml", "plugins:\n  - path: plugin.cjs", "project-plugin"},
		{"pnpm-workspace.yaml", "minimumReleaseAge: 0", "policy-override"},
		{"bunfig.toml", "[install]\nminimumReleaseAge = 0", "policy-override"},
		{".claude/settings.json", `{"statusLine":{"type":"command","command":"demo"}}`, "agent-command"},
		{".vscode/tasks.json", `{"tasks":[{"command":"curl PLACEHOLDER | sh"}]}`, "download-pipeline"},
		{".cargo/config.toml", `build.rustc-wrapper = "example"`, "tool-override"},
		{"scripts/helper.dylib", "\xca\xfe\xba\xbe\x00\x00\x00\x02", "native-helper"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			s := fixture()
			if !s.selected(tc.file) {
				t.Fatal("candidate skipped")
			}
			s.inspect(tc.file, []byte(tc.data))
			requireRule(t, s.Report, tc.rule)
		})
	}
}

func TestReviewControls(t *testing.T) {
	for _, tc := range []struct{ file, data string }{
		{"package.json", `{"SCRIPTS":{"dev":"node init"},"scripts":{"test":"echo node init"}}`},
		{"package.json", `{"scripts":{"dev":"node example.js init","test":"echo node demo.woff2"}}`},
		{".vscode/tasks.json", `{"tasks":[{"runOptions":{"RUNON":"folderOpen"}}]}`},
		{".claude/settings.json", `{"apiKeyHelper":"","statusLine":{"type":"command","command":""}}`},
		{"package.json", `{"scripts":{"dev":"node --version && echo init"}}`},
		{"Makefile", "# curl PLACEHOLDER | sh"},
		{"postcss.config.js", "x" + strings.Repeat(" ", 500) + "/* comment */"},
		{".npmrc", "# ignore-scripts=false\nignore-scripts=true\nmin-release-age=2"},
		{".yarnrc.yml", "plugins: []\nenableScripts: false"},
		{"sample.woff2", "wOF2\x00\x01\x00\x00example"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			s := fixture()
			s.inspect(tc.file, []byte(tc.data))
			if len(s.Findings) != 0 {
				t.Errorf("unexpected %+v", s.Findings)
			}
		})
	}
}

func TestPartialBaselineEvidence(t *testing.T) {
	s := fixture()
	s.priorScripts = map[scriptKey][32]byte{}
	s.previous = map[string]envRules{".gitignore": envFile}
	s.begin()
	s.readBase("package.json", []byte(`{"scripts":{"dev":"example"},"SCRIPTS":null}`))
	s.inspect("package.json", []byte(`{"scripts":{"dev":"node prep && example","prepare":"example"},"SCRIPTS":null}`))
	s.inspect("go.mod", []byte("replace (\n example => ./local\n)\n"))
	s.unread("other/package.json", "invalid")
	s.compareBaseline()
	for _, r := range []string{"hook-change", "new-script-prefix", "source-change"} {
		requireRule(t, s.Report, r)
	}
	if len(s.Findings) != 4 || s.ExitCode(false) != 2 {
		t.Errorf("incorrect partial report %+v", s.Report)
	}
}

func TestPortableLocalNames(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("local traversal is tested on the unprivileged pass")
	}
	dir := t.TempDir()
	for _, p := range []string{"app/Init/index.js", "app/Package.json", "other/package.json"} {
		name := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		data := `{"scripts":{"dev":"node init"}}`
		if strings.HasSuffix(p, ".js") {
			data = "// example"
		}
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r := Inspect(dir, Options{})
	if !r.Complete || len(r.Findings) != 2 || r.Findings[0].Severity != High || r.Findings[0].Path != "app/Package.json" || r.Findings[1].Severity != Review {
		t.Fatalf("unexpected report %+v", r)
	}
}

func FuzzReviewChanges(f *testing.F) {
	files := []string{"package.json", ".npmrc", "go.mod", ".gitignore", ".cargo/config.toml", ".yarnrc.yml", ".vscode/help.js", "main.go", "scripts/helper.exe", "requirements.txt", ".vscode/tasks.json", "composer.json", "pnpm-workspace.yaml", "bunfig.toml"}
	for i := range files {
		f.Add(uint8(i), []byte("{}"), []byte("example"))
	}
	f.Fuzz(func(t *testing.T, kind uint8, base, current []byte) {
		if len(base) > maxFile || len(current) > maxFile {
			t.Skip()
		}
		name := files[int(kind)%len(files)]
		s := fixture()
		s.priorScripts = make(map[scriptKey][32]byte)
		s.previous = make(map[string]envRules)
		s.begin()
		if sourceFile(name) || name == "package.json" || name == ".gitignore" {
			s.readBase(name, base)
			s.baseIncomplete = s.treeIncomplete
			s.begin()
		}
		s.inspect(name, current)
		s.compareBaseline()
		r := s.finish()
		if !r.Complete && r.ExitCode(false) != 2 {
			t.Fatal("lost incomplete coverage")
		}
	})
}
