//go:build linux || darwin || windows

package projectscan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDecisions(t *testing.T) {
	for _, tc := range []struct {
		name, file, text, sibling, level string
	}{
		{"scripts only", "package.json", `{"description":"node init","scripts":{"dev":"echo node init"}}`, ".", ""},
		{"script", "package.json", `{"scripts":{"start":"node init"}}`, "", Review},
		{"sibling", "app/package.json", `{"scripts":{"dev":"node ./init && echo ready"}}`, "app", High},
		{"separate package", "app/package.json", `{"scripts":{"dev":"node init"}}`, "lib", Review},
		{"padded", "postcss.config.cjs", "void 0;" + strings.Repeat(" ", 7000) + "void 0;", "", High},
		{"trailing only", "postcss.config.js", "void 0;" + strings.Repeat(" ", 7000) + "\n", "", ""},
		{"long comment", "vite.config.ts", "//" + strings.Repeat("a", 10000), "", ""},
		{"task comments", ".vscode/tasks.json", `{"tasks":[/* example */{"command":"echo https://example.invalid","runOptions":{"runOn":"folderOpen"},},]}`, "", Review},
		{"quoted argument", ".vscode/tasks.json", `{"tasks":[{"command":"node","args":[{"value":"example.woff2"}]}]}`, "", High},
		{"malformed", ".vscode/tasks.json", `{"tasks":[/*`, "", Incomplete},
		{"unreadable UTF-8", ".vscode/tasks.json", "\xff", "", Incomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := scanner{Report: Report{Complete: true}, ctx: context.Background()}
			s.begin()
			s.inspect(tc.file, []byte(tc.text))
			s.initFiles[tc.sibling] = true
			s.correlate()
			if tc.level == "" {
				if len(s.Findings) > 0 {
					t.Fatalf("unexpected findings %v", s.Findings)
				}
				return
			}
			if len(s.Findings) != 1 || s.Findings[0].Severity != tc.level {
				t.Fatalf("got %v", s.Findings)
			}
			want := map[string]int{High: 1, Review: 0, Incomplete: 2}[tc.level]
			if s.ExitCode(false) != want || s.ExitCode(true) == 0 {
				t.Fatalf("wrong exit for %v", s.Findings)
			}
		})
	}
}

func TestBudgets(t *testing.T) {
	s := scanner{Report: Report{Complete: true}, ctx: context.Background()}
	for range maxFindings + 5 {
		s.add(Review, "test", "package.json", 1, "review")
	}
	if !s.done() || s.ExitCode(false) != 2 || len(s.Findings) != maxFindings+1 {
		t.Fatal("truncated output must be incomplete")
	}
	for _, s := range []*scanner{{ctx: context.Background(), left: -1}, {ctx: context.Background(), entries: maxEntries + 1}} {
		s.Complete = true
		if !s.done() || s.ExitCode(false) != 2 {
			t.Fatal("exhausted budget reported success")
		}
	}
}

func TestIgnoreEvidence(t *testing.T) {
	for _, tc := range []struct {
		input   string
		rules   envRules
		markers int
	}{
		{"# .env\n.env.example\n!.env\n", 0, 0},
		{".env\n!/.env\n", 0, 0},
		{"!.env\n.env\n", envFile, 0},
		{"/.env\r\n.env.production\n", envFile | envProduction, 0},
		{".env.*\n", envVariants | envProduction | envLocal, 0},
		{"config.bat\n/config.bat\n", 0, 1},
		{"temp_interactive_push.bat\nbranch_structure.json", 0, 2},
	} {
		got, count := ignoreIndicators([]byte(tc.input))
		if got != tc.rules || count != tc.markers {
			t.Errorf("got %v %d for %q", got, count, tc.input)
		}
	}
}

func TestNoCrossSnapshotEvidence(t *testing.T) {
	s := scanner{Report: Report{Complete: true}, ctx: context.Background(), priorScripts: make(map[scriptKey][32]byte)}
	s.begin()
	s.readBase("app/package.json", []byte(`{"scripts":{"dev":"echo example"}}`))
	s.inspect("package.json", []byte(`{"scripts":{"dev":"node step.js && echo example"}}`))
	s.compareBaseline()
	if len(s.Findings) > 0 {
		t.Fatal("a different directory provided evidence")
	}
	s.inspect("app/package.json", []byte(`{"scripts":{"dev":"node step.js && echo example"}}`))
	s.compareBaseline()
	if len(s.Findings) != 1 || s.Findings[0].Rule != "new-script-prefix" {
		t.Fatal("no prefix warning")
	}
	s.begin()
	s.compareBaseline()
	if len(s.Findings) != 1 {
		t.Fatal("a different branch provided evidence")
	}
}

func TestIncompleteTreeCannotHideLaterChange(t *testing.T) {
	s := scanner{Report: Report{Complete: true}, previous: map[string]envRules{".gitignore": envFile}}
	s.begin()
	s.unread(".gitignore", "read failed")
	s.compareBaseline()
	if len(s.Findings) != 1 {
		t.Fatal("inferred a removal from an incomplete tree")
	}
	s.begin()
	s.compareBaseline()
	if s.Complete || len(s.Findings) != 2 || s.Findings[1].Rule != "env-ignore-removed" {
		t.Fatal("a failure in an earlier tree masked an independent change")
	}
}

func TestWorkingFiles(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("local traversal is tested on the unprivileged pass")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "nested")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"package.json": `{"scripts":{"build":"node init && echo example"}}`, "init": "// example"} {
		if err := os.WriteFile(filepath.Join(sub, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got := Inspect(dir, Options{})
	if !got.Complete || got.Files != 2 || got.ExitCode(false) != 1 || len(got.Findings) != 1 || got.Findings[0].Path != "nested/package.json" {
		t.Fatalf("unexpected local report %+v", got)
	}
}

func TestSkippedFolders(t *testing.T) {
	for base, skip := range map[string]bool{"node_modules": true, ".git": true, "NODE_MODULES": false, "Node_Modules": false, ".GIT": false, "node_modules2": false} {
		if skipDir(base) != skip {
			t.Errorf("wrong decision for %q", base)
		}
	}
}

func FuzzProjectFiles(f *testing.F) {
	files := []string{"package.json", ".vscode/tasks.json", ".mcp.json", "postcss.config.js", "icon.woff", ".gitignore", "composer.json", ".claude/settings.json", ".devcontainer/devcontainer.json", "setup.py"}
	for i, seed := range []string{`{"scripts":{"dev":"node init"}}`, `{"tasks":[/*text*/{},]}`, `{"servers":{}}`, strings.Repeat("\t", 50) + "example", "wOFF", ".env\n", `{"scripts":{}}`, `{"hooks":{}}`, `{}`, "# example\n"} {
		f.Add(uint8(i), []byte(seed))
	}
	f.Fuzz(func(t *testing.T, kind uint8, input []byte) {
		if len(input) > maxFile {
			t.Skip()
		}
		s := scanner{Report: Report{Complete: true, Extended: true}, ctx: context.Background(), left: maxTotal}
		s.begin()
		s.inspect(files[int(kind)%len(files)], input)
		s.correlate()
		got := s.finish()
		if got.Files != 1 || got.Complete != (got.ExitCode(false) != 2) || (len(got.Findings) > 0 && got.ExitCode(true) == 0) {
			t.Fatal("inconsistent coverage or status")
		}
	})
}
