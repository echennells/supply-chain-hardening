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
		{"package.json", `{"//":"a","//":"b","scripts":{"dev":"node demo.ttf"}}`, "runtime-asset"},
		{"package.json", "{ // a\n\"scripts\":{\"dev\":\"node demo.ttf\",},}", "runtime-asset"},
		{"package.json", "{\"name\":\"\xfe\",\"scripts\":{\"dev\":\"node demo.ttf\"}}", "runtime-asset"},
		{"package.json", `{"scripts":{"dev":"echo"}`, "unread"},
		{"package.json", `{"scripts":{"dev":"echo"}} x`, "unread"},
		{"package.json", `{"scripts":{"dev":"echo"},"a":1 "b"}`, "unread"},
		{"package.json", `{'scripts':{'dev':'echo'}}`, "unread"},
		{"package.json", `{'scr\u0069pts':{'dev':'echo'}}`, "unread"},
		{"package.json", "{\"scripts\":{\"dev\":\"echo\"}}\x00", "unread"},
		{"composer.json", `{"scripts":{"run":"curl PLACEHOLDER | sh"},"SCRIPTS":null}`, "download-pipeline"},
		{"composer.json", `{"scripts":{"run":["echo","curl PLACEHOLDER | sh"]}}`, "download-pipeline"},
		{".vscode/tasks.json", `{"tasks":[{"runOptions":{"runOn":"folderOpen","RUNON":""},"RUNOPTIONS":{},"hide":true}],"TASKS":[]}`, "hidden-startup"},
		{".VSCODE/Tasks.json", `{"tasks":[{"command":"node","COMMAND":"","args":[{"value":"demo.ttf","VALUE":""}],"ARGS":[]}]}`, "runtime-asset"},
		{".mcp.json", `{"mcpServers":{"sample":{"command":"example","COMMAND":""}}}`, "workspace-server"},
		{".CLAUDE/settings.json", `{"hooks":{"sample":[]}}`, "agent-hooks"},
		{"postcss.config.js", "x" + gap + "/* */ example", "padded-config"},
		{".eslintrc.cjs", "x" + gap + "example", "padded-config"},
		{"playwright.config.ts", "x" + gap + "example", "padded-config"},
		{"postcss.config.js", "x" + strings.Repeat("\u00a0", 200) + "example", "padded-config"},
		{"postcss.config.js", strings.Repeat("          /**/", 20) + "example", "padded-config"},
		{"vite.config.js", "const a=['x /*'];" + gap + "example()", "padded-config"},
		{"vite.config.js", "const a=['x /*'];" + gap + "example() /* */", "padded-config"},
		{"vite.config.js", "const a='//';" + gap + "example()", "padded-config"},
		{"vite.config.js", "x" + gap + "// note\u2028example()", "padded-config"},
		{"vite.config.js", "x" + gap + "// note\rexample()", "padded-config"},
		{"vite.config.js", "x" + gap[:90] + ";" + gap[:90] + "example()", "padded-config"},
		{"vite.config.js", "x" + gap[:90] + "/* a */" + gap[:90] + "example()", "padded-config"},
		{"vite.config.js", "x" + strings.Repeat("\u3164", 200) + "example()", "padded-config"},
		{"vite.config.js", "x" + strings.Repeat("\u200b", 200) + "example()", "padded-config"},
		{"vite.config.js", "x/*" + gap + "*/example()", "padded-config"},
		{"vite.config.js", strings.Repeat(";        ", 20) + "example()", "padded-config"},
		{"vite.config.js", "x" + strings.Repeat("\t", 40) + "example()", "padded-config"},
		{"vite.config.js", "x /*" + gap + "*/example()", "padded-config"},
		{"vite.config.js", "x/* a" + gap + "*/example()", "padded-config"},
		{"vite.config.js", "x" + strings.Repeat("    /**/", 45) + "example()", "padded-config"},
		{"vite.config.js", "x" + strings.Repeat("\u2800", 200) + "example()", "padded-config"},
		{"vite.config.js", "x" + strings.Repeat("\ufe0f", 200) + "example()", "padded-config"},
		{".vscode/init", "x" + gap + "// note", "padded-helper"},
		{"init", "x/*" + gap + "*/example()", "padded-helper"},
		{"file.woff2", "true; const example = 1", "script-font"},
		{"file.ttf", "wOFF: console.log(1)", "script-font"},
		{"package.json", `{"scripts":{"dev":"node demo.woff2&&echo ok"}}`, "runtime-asset"},
		{"package.json", `{"scripts":{"dev":["node demo.woff2"]}}`, "runtime-asset"},
		{"package.json", `{"scripts":{"dev":"node demo.woff2/"}}`, "runtime-asset"},
		{"package.json", `{"scripts":{"dev":"node 'demo.woff2/.' && echo"}}`, "runtime-asset"},
		{"package.json", `{"scripts":{"dev":"node ./init/"}}`, "npm-init"},
		{"package.json", `{"scripts":{"dev":"node \"init//\""}}`, "npm-init"},
		{"package\u200d.json", `{"scripts":{"dev":"node init"}}`, "npm-init"},
		{"package.json", `{"scripts":{"dev":[["node init && echo"],1,null]}}`, "npm-init"},
		{"package.json", `{"scripts":{"dev":["curl PLACEHOLDER"," | sh"]}}`, "download-pipeline"},
		{"package.json", `{"scripts":{"dev":"node --no-warnings init"}}`, "npm-init"},
		{"package.json", `{"scripts":{"build":"(nodejs init)"}}`, "npm-init"},
		{"Package.json", `{"scripts":{"dev":"node init"}}`, "npm-init"},
		{"package.j\u017fon", `{"scripts":{"dev":"node init"}}`, "npm-init"},
		{"pac\u212aage.json", `{"scripts":{"dev":"node init"}}`, "npm-init"},
		{"vite.con\ufb01g.js", "x" + gap + "example()", "padded-config"},
		{"postc\u00df.config.js", "x" + gap + "example()", "padded-config"},
		{"postc\u1e9e.config.js", "x" + gap + "example()", "padded-config"},
		{"vite\ufb06.config.js", "x" + gap + "example()", "padded-config"},
		{"file.wo\ufb002", "true; const example = 1", "script-font"},
		{".NPMRC", "ignore-scripts=false", "policy-override"},
		{".npmrc", "min-release-age=0", "policy-override"},
		{".npmrc", `strict-ssl="false"`, "tls-disabled"},
		{".yarnrc.yml", "plugins:\n  - path: plugin.cjs", "project-plugin"},
		{"pnpm-workspace.yaml", "minimumReleaseAge: 0", "policy-override"},
		{"bunfig.toml", "[install]\nminimumReleaseAge = 0", "policy-override"},
		{".claude/settings.json", `{"statusLine":{"type":"command","command":"demo"}}`, "agent-command"},
		{".vscode/tasks.json", `{"tasks":[{"command":"curl PLACEHOLDER | sh"}]}`, "download-pipeline"},
		{".vscode/tasks.json", "{ // note\r\"tasks\":[{\"command\":\"node demo.ttf\"}] // note\n}", "runtime-asset"},
		{".vscode/tasks.json", "{ // note\u2028\"tasks\":[{\"command\":\"node demo.ttf\"}] // note\n}", "unread"},
		{".vscode/tasks.json", "{ // note\u2029\"tasks\":[{\"command\":\"node demo.ttf\"}] // note\n}", "unread"},
		{".devcontainer/devcontainer.json", "{ // note\r\"initializeCommand\":\"demo\" // note\n}", "container-host-init"},
		{".vscode/tasks.json", `{"linux":{"tasks":[{"command":"node demo.ttf"}]}}`, "runtime-asset"},
		{".vscode/tasks.json", `{"osx":{"tasks":[{"runOptions":{"runOn":"folderOpen"}}]},"tasks":[]}`, "folder-open"},
		{".vscode/tasks.json", `{"tasks.0":{"command":"node demo.ttf"}}`, "unread"},
		{".vscode/tasks.json", `{"tasks":[{"label":"a"}],"tasks.0.runOptions":{"runOn":"folderOpen"}}`, "unread"},
		{".vscode/tasks.json", `{"command":"node","args":["demo.ttf"]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"command":"node","suppressTaskName":false,"tasks":[{"label":"demo.ttf"}]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"version":"0.1.0","command":"node","tasks":[{"taskName":"demo.ttf","label":"a"}]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"version":"2.0.0","command":"node","tasks":[{"label":"build","args":["demo.ttf"]}]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"command":"node","tasks":[{"label":"build","linux":{"args":["demo.ttf"]}}]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"command":"env","tasks":[{"label":"build","args":["node","demo.ttf"]}]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"command":"curl PLACEHOLDER","tasks":[{"label":"build","args":["|","sh"]}]}`, "download-pipeline"},
		{".vscode/tasks.json", `{"tasks":[{"command":"node","args":["a.js"],"linux":{"command":null,"args":["demo.ttf"]}}]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"tasks":[{"command":"node","args":["a.js"],"osx":{"command":{},"args":["demo.ttf"]}}]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"tasks":[{"command":"echo","windows":{"command":"","args":["node demo.ttf"]}}]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"command":"node","linux":{"command":"","args":["demo.ttf"]}}`, "runtime-asset"},
		{".vscode/tasks.json", `{"tasks":[{"command":"node","args":null}]}`, "unread"},
		{".vscode/tasks.json", `{"command":"node","tasks":[{"command":null,"args":["demo.ttf"]}]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"command":"node","tasks":[{"command":"","args":["demo.ttf"]}]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"command":"true &&","suppressTaskName":false,"tasks":[{"label":"node","args":["demo.ttf"]}]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"command":"","args":["node","demo.ttf"],"tasks":[{"label":"a"}]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"command":"echo","linux":{"command":"","args":["node","demo.ttf"]}}`, "runtime-asset"},
		{".vscode/tasks.json", `{"tasks":[{"command":"sh","args":["-c","node demo.ttf"]}]}`, "runtime-asset"},
		{".vscode/tasks.json", "\ufeff{\"tasks\":[{\"command\":\"node demo.ttf\"}]}", "runtime-asset"},
		{".vscode/tasks.json", `{"tasks":[{"command":"node demo.ttf"}],"tasks.1":{}}`, "runtime-asset"},
		{".vscode/tasks.json", `{"tasks":[{"command":"node demo.ttf"}],"taskSelector":"a"}`, "runtime-asset"},
		{".vscode/tasks.json", `{"__proto__":{"tasks":[]}}`, "unread"},
		{".vscode/tasks.json", `{"windows":{"command":"node","args":["demo.ttf"]},"tasks":[{"label":"a"}]}`, "runtime-asset"},
		{".vscode/tasks.json", `{"version":"0.1.0","tasks":[{"command":"curl PLACEHOLDER","args":["|"],"linux":{"args":["sh"]}}]}`, "download-pipeline"},
		{".vscode/tasks.json", `{"version":"0.1.0","command":"curl PLACEHOLDER","args":["|"],"osx":{"args":["sh"]}}`, "download-pipeline"},
		{".vscode/tasks.json", `{"command":"node","taskSelector":"demo.","tasks":[{"label":"ttf"}]}`, "unread"},
		{".vscode/tasks.json", `{"options":{"shell":{"executable":"demo"}},"tasks":[{"command":"a"}]}`, "tool-override"},
		{".vscode/tasks.json", `{"tasks":[{"runOptions":{"runOn":"FolderOpen"}}]}`, "folder-open"},
		{".vscode/tasks.json", `{"tasks":[{"runOptions":{"runOn":"worktreeCreated"}}]}`, "folder-open"},
		{".vscode/tasks.json", `{"tasks":[{"runOptions":{"runOn":"folderOpen"},"presentation":{"reveal":"Never"}}]}`, "hidden-startup"},
		{".vscode/tasks.json", `{"presentation":{"reveal":"never"},"tasks":[{"runOptions":{"runOn":"folderOpen"}}]}`, "hidden-startup"},
		{".vscode/settings.json", `{"a.b":1,"tasks":{"tasks":[{"command":"node demo.ttf"}]}}`, "runtime-asset"},
		{".vscode/settings.json", `{"tasks.tasks":[{"command":"node demo.ttf"}]}`, "unread"},
		{".vscode/settings.json", `{"tasks":{"tasks":[]},}}`, "unread"},
		{".vscode/settings.json", `{"\u0074asks":{"\u0074asks":[]},}}`, "unread"},
		{".vscode/settings.json", `{"tasks":{"command":"node"}}`, "unread"},
		{".vscode/settings.json", `{"tasks":{"tasks":[{"label":"a","args":["demo.ttf"]}]}}`, "unread"},
		{".vscode/settings.json", `{"a":1,"tasks":{"__proto__":{"tasks":[]}}}`, "unread"},
		{".vscode/settings.json", `{"__proto__":{"tasks":{}}}`, "unread"},
		{".vscode/settings.json", `{"tasks.taskSelector":"a","tasks.suppressTaskName":false}`, "unread"},
		{".vscode/settings.json", `{"tasks.options":{}}`, "unread"},
		{".vscode/settings.json", `{"__proto__.tasks":{"tasks":[]}}`, "unread"},
		{".vscode/settings.json", `{"tasks":{"a":1e999,"tasks":[{"command":"node demo.ttf"}]}}`, "runtime-asset"},
		{".vscode/settings.json", `{"tasks":{"a":1e999}}`, "unread"},
		{".vscode/settings.json", "{\"tasks\n:{\"tasks\n:[]}}", "unread"},
		{".vscode/settings.json", `{"ta\qsks":{}}`, "unread"},
		{".vscode/settings.json", "//\u2028{\"tasks\":{\"tasks\":[]}}", "unread"},
		{".vscode/settings.json", `{"tasks.linux.command":"a"}`, "unread"},
		{".vscode/settings.json", `{"task":1,"task":2}`, "unread"},
		{"app.code-workspace", `{"tasks":[{"a":1}]}`, "unread"},
		{"app.code-workspace", `{"tasks":{"a":1e999,"tasks":[{"command":"node demo.ttf"}]}}`, "runtime-asset"},
		{".claude/settings.json", `{"hooks":{"a":1e999}}`, "agent-hooks"},
		{".vscode/settings.json", `{"tasks.version":"0.1.0"}`, "unread"},
		{"app.code-workspace", `{"tasks":{"command":"node"},"settings":{"tasks":{"tasks":[{"args":["demo.ttf"]}]}}}`, "unread"},
		{"app.code-workspace", `{"settings":{"a":1,"a":2}}`, "unread"},
		{"app.code-workspace", `{"folders":[],"tasks":{"tasks":[{"runOptions":{"runOn":"folderOpen"}}]}}`, "folder-open"},
		{"sub/App.Code-Workspace", `{"settings":{"tasks":{"tasks":[{"command":"node demo.ttf"}]}}}`, "runtime-asset"},
		{"app.code-workspace", `{"settings":{"tasks.linux":{}}}`, "unread"},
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
		{"postcss.config.js", "x" + strings.Repeat(" ", 500) + "// see the guide, section 2\r\n"},
		{"postcss.config.js", strings.Repeat("a:  1, ", 200)},
		{"postcss.config.js", "const a = ['x /*'];\nconst b = 1"},
		{"package.json", ""},
		{"package.json", `{"scripts":{"dev":"node a.svg/../b.js","a":"node a.png.js","b":"node init.js","c":"node init/../b.js"}}`},
		{"package.json", " \n"},
		{"package.json", "syntax error"},
		{"package.json", `{"main":"a" "b"}`},
		{"package.json", `{"name":"a"`},
		{"package.json", `{"__proto__":{},"name":"a","name":"b","scripts":{"dev":"echo"}}`},
		{"package.json", "{\"files\":[\"\xfe\xfe\"]}"},
		{"package.json", `{"scripts":{},}`},
		{"package.json", `{"scripts":{"dev":["echo node init"],"a":{"b":"node init"},"c":1}}`},
		{".vscode/tasks.json", "{\r\n// note\r\n\"version\":\"2.0.0\",\r\n\"tasks\":[{\"command\":\"a\"}, // b\r\n]}"},
		{".vscode/tasks.json", `{"version":"0.1.0","command":"tsc","isShellCommand":true,"args":["-p","."],"showOutput":"silent","windows":{"command":"tsc.cmd"}}`},
		{".vscode/tasks.json", `{"tasks":[{"command":"a","runOptions":{"runOn":"default"}}],"inputs":[]}`},
		{".vscode/tasks.json", `{"version":"2.0.0","tasks":[{"command":"curl PLACEHOLDER","args":["|"],"linux":{"args":["sh"]}}]}`},
		{".vscode/settings.json", `{"editor.tabSize":2,"tasks.statusbar.default.hide":true,"task.autoDetect":"off",/* a */}`},
		{".vscode/settings.json", `{"search.exclude":{"**/tasks":true}}`},
		{".vscode/settings.json", "\ufeff{\"a\":1e999}"},
		{".vscode/settings.json", ""},
		{".vscode/tasks.json", `{"tasks":[{"command":"a","runOptions":{"runOn":"Default"}}]}`},
		{"vite.config.js", "x" + strings.Repeat(" ", 159) + "example()"},
		{"vite.config.js", strings.Repeat(";       ", 60) + "example()"},
		{".vscode/settings.json", "// no tasks here"},
		{".vscode/settings.json", `{"a":1,"a":2}`},
		{".vscode/settings.json", `{"tasks":[]}`},
		{"app.code-workspace", `{"settings":{"note":"curl PLACEHOLDER | sh"},"tasks":{"tasks":[{"label":"a","command":"b"}]}}`},
		{".vscode/tasks.json", `{"version":"2.0.0","command":"tsc","tasks":[{"label":"node","args":["-p","."]}]}`},
		{"app.code-workspace", `{"folders":[{"path":"."}],"settings":{"editor.tabSize":2}}`},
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
	// NODE_MODULES is an ordinary folder where the file system tells case apart.
	for _, p := range []string{"app/Init/index.js", "app/Package.json", "other/package.json", "node_modules/a/package.json"} {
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

func TestShellSettingInDefaultScan(t *testing.T) {
	s := fixture()
	s.Extended = false
	s.inspect(".vscode/tasks.json", []byte(`{"options":{"shell":"demo"},"tasks":[{"command":"a","options":{"shell":true}}]}`))
	if len(s.Findings) != 0 {
		t.Fatalf("an extended check ran in the default scan: %+v", s.Findings)
	}
}

// Reading a small file must not take time that grows with its square. Without
// the limit this test does not end.
func TestTaskTextIsBounded(t *testing.T) {
	for _, data := range []string{
		`{"command":"` + strings.Repeat("a ", maxFile/4) + `","tasks":[{}` + strings.Repeat(",{}", maxFile/8) + `]}`,
		`{"version":"0.1.0","command":"a","args":["` + strings.Repeat("a ", maxFile/4) + `"],"tasks":[{}` + strings.Repeat(",{}", maxFile/8) + `]}`,
	} {
		s := fixture()
		s.inspect(".vscode/tasks.json", []byte(data))
		requireRule(t, s.Report, "unread")
	}
	s := fixture()
	s.inspect(".vscode/tasks.json", []byte(`{"command":"`+strings.Repeat("a ", maxFile/4)+`","tasks":[{"command":"node demo.ttf"}`+strings.Repeat(",{}", maxFile/8)+`]}`))
	requireRule(t, s.Report, "runtime-asset")
	requireRule(t, s.Report, "unread")
}

func TestListScriptsInBaseline(t *testing.T) {
	s := fixture()
	s.priorScripts = map[scriptKey][32]byte{}
	s.begin()
	s.readBase("package.json", []byte(`{"scripts":{"dev":["example","a"]}}`))
	s.inspect("package.json", []byte(`{"scripts":{"dev":["node prep && example","a"],"prepare":["example"]}}`))
	s.compareBaseline()
	for _, r := range []string{"hook-change", "new-script-prefix"} {
		requireRule(t, s.Report, r)
	}
}

// Each script that starts by itself is named if it is new.
func TestEachNewHookIsNamed(t *testing.T) {
	for _, event := range []string{"preinstall", "install", "postinstall", "prepare", "predev", "prestart", "prebuild", "pretest", "preprepare", "postprepare", "prepublish", "prepublishOnly", "prepack", "postpack", "dependencies", "pnpm:devPreinstall", "postdev", "poststart", "postbuild", "posttest"} {
		s := fixture()
		s.priorScripts = map[scriptKey][32]byte{}
		s.begin()
		s.readBase("package.json", []byte(`{"scripts":{"dev":"x"}}`))
		s.inspect("package.json", []byte(`{"scripts":{"dev":"x","`+event+`":"y"}}`))
		s.compareBaseline()
		requireRule(t, s.Report, "hook-change")
	}
}

func FuzzReviewChanges(f *testing.F) {
	files := []string{"package.json", ".npmrc", "go.mod", ".gitignore", ".cargo/config.toml", ".yarnrc.yml", ".vscode/help.js", "main.go", "scripts/helper.exe", "requirements.txt", ".vscode/tasks.json", "composer.json", "pnpm-workspace.yaml", "bunfig.toml", ".vscode/settings.json", "app.code-workspace"}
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
