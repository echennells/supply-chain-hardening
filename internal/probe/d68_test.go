//go:build linux || darwin

package probe

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 68: the Maven, Gradle and NuGet gates are v2's role's
// (tasks/maven.yml, tasks/gradle.yml: the tool or java on PATH, or an
// executable $JAVA_HOME/bin/java; tasks/nuget.yml: dotnet on PATH), with no
// trust rule: a runner's tool cache (0777), Homebrew's prefix (the admin
// group can write it), another account's file behind a link and a JDK in a
// directory others can write all count. Finding them runs nothing.
// CONTROL: what v2's gates do not count (a file that is not executable, a
// directory named like the tool, a relative PATH entry or JAVA_HOME, a
// JAVA_HOME with no java) sets no gate.
func TestD68_ToolGatesFindAnyCopy(t *testing.T) {
	type want struct{ maven, gradle, dotnet bool }
	tr := testfs.New(t)
	tr.Dirs("/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/opt", "/home")
	tr.Dir("/home/u", testfs.UID, testfs.UserGID, 0o755)
	marker := filepath.Join(t.TempDir(), "ran")
	trap := "#!/bin/sh\ntouch " + marker + "\necho 1.0.0\n"
	// Homebrew's prefix: the user's own, writable by the admin group.
	tr.Dir("/opt/homebrew", testfs.UID, testfs.OtherGID, 0o775)
	tr.Dir("/opt/homebrew/bin", testfs.UID, testfs.OtherGID, 0o775)
	tr.File("/opt/homebrew/bin/mvn", trap, testfs.UID, testfs.OtherGID, 0o755)
	// A runner's tool cache: mode 0777 all the way down.
	for _, d := range []string{"/opt/hostedtoolcache", "/opt/hostedtoolcache/dotnet", "/opt/hostedtoolcache/dotnet/bin"} {
		tr.Dir(d, testfs.UID, testfs.UserGID, 0o777)
	}
	tr.File("/opt/hostedtoolcache/dotnet/bin/dotnet", trap, testfs.UID, testfs.UserGID, 0o777)
	// java in another account's directory.
	tr.Dir("/opt/other", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.Dir("/opt/other/bin", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.File("/opt/other/bin/java", trap, testfs.Nobody, testfs.OtherGID, 0o755)
	// gradle: a link the user owns, to another account's file.
	tr.Dir("/home/u/bin", testfs.UID, testfs.UserGID, 0o755)
	tr.File("/opt/other/gradle", trap, testfs.Nobody, testfs.OtherGID, 0o755)
	tr.Link("/home/u/bin/gradle", "/opt/other/gradle", testfs.UID, testfs.UserGID)
	// A link to another account's bin directory, for ".." after it.
	tr.Link("/home/u/lnk", "/opt/other/bin", testfs.UID, testfs.UserGID)
	// A JDK in a directory others can write, reached by JAVA_HOME only.
	tr.Dir("/opt/jdk", testfs.UID, testfs.UserGID, 0o777)
	tr.Dir("/opt/jdk/bin", testfs.UID, testfs.UserGID, 0o777)
	tr.File("/opt/jdk/bin/java", trap, testfs.UID, testfs.UserGID, 0o777)
	// What sets no gate.
	tr.Dir("/opt/noexec", testfs.UID, testfs.UserGID, 0o755)
	tr.File("/opt/noexec/mvn", trap, testfs.UID, testfs.UserGID, 0o644)
	tr.File("/opt/noexec/dotnet", trap, testfs.UID, testfs.UserGID, 0o644)
	tr.Dir("/opt/dirs", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/opt/dirs/mvn", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/opt/dirs/java", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/opt/dirs/bin", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/opt/dirs/bin/java", testfs.UID, testfs.UserGID, 0o755)
	res, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	sys := &sysDirs{
		etcXDG:      "/etc/xdg",
		binDirs:     []string{"/usr/local/bin", "/usr/bin"},
		npmBins:     []string{"/usr/bin/npm"},
		pnpmDirs:    []string{"/usr/local/bin", "/usr/bin"},
		nPrefixRoot: "/usr/local",
	}
	for _, tc := range []struct {
		name           string
		path, javaHome string
		want           want
	}{
		{"mvn in Homebrew's prefix", "/opt/homebrew/bin:/usr/bin", "", want{maven: true}},
		{"dotnet in a 0777 tool cache", "/opt/hostedtoolcache/dotnet/bin:/usr/bin", "", want{dotnet: true}},
		{"java in another account's directory", "/opt/other/bin:/usr/bin", "", want{maven: true, gradle: true}},
		{"gradle behind a link to another account's file", "/home/u/bin:/usr/bin", "", want{gradle: true}},
		{"JAVA_HOME in a 0777 directory", "/usr/bin", "/opt/jdk", want{maven: true, gradle: true}},
		{"all of them", "/opt/homebrew/bin:/opt/hostedtoolcache/dotnet/bin:/home/u/bin:/usr/bin", "", want{maven: true, gradle: true, dotnet: true}},
		{"a PATH entry with ..", "/opt/other/../homebrew/bin:/usr/bin", "", want{maven: true}},
		// The kernel takes ".." after a link from where the link led
		// (/opt/other/bin/.. is /opt/other, so java), not lexically
		// (/home/u/bin, where only gradle is).
		{".. after a link, as the kernel takes it", "/home/u/lnk/../bin:/usr/bin", "", want{maven: true, gradle: true}},
		{"a JAVA_HOME with ..", "/usr/bin", "/opt/other/../jdk", want{maven: true, gradle: true}},
		// /home/u/lnk/../.. is /opt as the kernel takes it, / lexically.
		{"a JAVA_HOME with .. after a link", "/usr/bin", "/home/u/lnk/../../jdk", want{maven: true, gradle: true}},
		// CONTROL.
		{"nothing", "/usr/bin", "", want{}},
		{"not executable", "/opt/noexec:/usr/bin", "", want{}},
		{"a directory named like the tool", "/opt/dirs:/usr/bin", "/opt/dirs", want{}},
		{"a relative PATH entry", "opt/homebrew/bin:./opt/hostedtoolcache/dotnet/bin:/usr/bin", "", want{}},
		{"a relative JAVA_HOME", "/usr/bin", "opt/jdk", want{}},
		{"a JAVA_HOME with no java", "/usr/bin", "/opt/homebrew", want{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{"PATH": tc.path}
			if tc.javaHome != "" {
				env["JAVA_HOME"] = tc.javaHome
			}
			got := runWith(res, trust.User(testfs.UID), "/home/u", "/", testfs.UID, env, sys)
			if g := (want{got.HasMaven, got.HasGradle, got.HasDotnet}); g != tc.want {
				t.Errorf("gates (maven, gradle, dotnet) = %+v, want %+v", g, tc.want)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("finding a tool ran it")
			}
		})
	}
	// v3 also searches its fixed directories (here Homebrew's, standing in for
	// /usr/local/bin), which v2's `command -v` did not unless PATH had them:
	// kept, as decision 68 keeps what v3 writes beyond v2.
	fixed := *sys
	fixed.binDirs = []string{"/opt/homebrew/bin", "/usr/bin"}
	got := runWith(res, trust.User(testfs.UID), "/home/u", "/", testfs.UID, map[string]string{"PATH": "/usr/bin"}, &fixed)
	if !got.HasMaven || got.HasGradle || got.HasDotnet {
		t.Errorf("mvn in a fixed search directory: gates (maven, gradle, dotnet) = (%v, %v, %v), want (true, false, false)", got.HasMaven, got.HasGradle, got.HasDotnet)
	}
}

// Decision 68's gates stay on the user's side: onPath, the unjudged lookup,
// is called from runWith, javaHomeJava, uvDateOnly and there (which npm and
// pnpm decide about the script block, decision 83) alone, javaHomeJava from
// runWith, firstOnPath, which judges as little, from there and from
// copiesOfWindows, which runWith calls, and runWith from Run, which returns before it as root
// (TestRunAsRootReturnsEmpty).
func TestD68_GatesOnlyFromRun(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	callers := map[string][]string{}
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			for _, decl := range f.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					if call, ok := n.(*ast.CallExpr); ok {
						if id, ok := call.Fun.(*ast.Ident); ok && (id.Name == "onPath" || id.Name == "javaHomeJava" || id.Name == "runWith" || id.Name == "firstOnPath" || id.Name == "copiesOfWindows") {
							if !slices.Contains(callers[id.Name], fd.Name.Name) {
								callers[id.Name] = append(callers[id.Name], fd.Name.Name)
							}
						}
					}
					return true
				})
			}
		}
	}
	for name, want := range map[string][]string{
		"onPath":          {"javaHomeJava", "runWith", "there", "uvDateOnly"},
		"javaHomeJava":    {"runWith"},
		"firstOnPath":     {"copiesOfWindows", "there"},
		"copiesOfWindows": {"runWith"},
		"runWith":         {"Run"},
	} {
		got := slices.Sorted(slices.Values(callers[name]))
		if !slices.Equal(got, want) {
			t.Errorf("%s is called from %v, want %v", name, got, want)
		}
	}
}
