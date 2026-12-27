//go:build linux

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// TestHelperD68Apply is TestHelperRunAsUser with the PATH and JAVA_HOME the
// test gives ("-": unset): root, sch, PATH, JAVA_HOME, then sch's arguments.
func TestHelperD68Apply(t *testing.T) {
	args := testfs.ChildArgs(t)
	os.Setenv("PATH", args[2])
	os.Unsetenv("JAVA_HOME")
	if args[3] != "-" {
		os.Setenv("JAVA_HOME", args[3])
	}
	newResolver = func() (*trust.Resolver, error) { return trust.Open(args[0]) }
	homeOf = func(int) (homes, error) { return homes{dir: "/home/u", jvm: "/home/u"}, nil }
	runRootHelper = func(string, root.Options, bool, io.Writer, io.Writer) error { return nil }
	selfExe = func() (*trust.Handle, error) { return nil, fmt.Errorf("none") }
	selfPath = func() (string, error) { return args[1], nil }
	code, out, errs := runSch("", append([]string{"sch"}, args[4:]...)...)
	fmt.Printf("EXIT %d\n%s%s", code, out, errs)
}

// d68Files are the three per-user files decision 68 is about, below the
// passwd home /home/u.
var d68Files = [3]string{
	"/home/u/.m2/settings.xml",
	"/home/u/.gradle/init.d/supply-chain-security.gradle",
	"/home/u/.nuget/NuGet/NuGet.Config",
}

// d68Layout is a runner-like host: Homebrew's prefix (the user's, writable by
// the admin group) with mvn, gradle and dotnet; a runner's tool cache (mode
// 0777) with mvn, dotnet and a JDK. Every tool there touches marker if run.
func d68Layout(t *testing.T, marker string) *testfs.Tree {
	tr := fakeHost(t)
	tr.Dirs("/etc", "/usr/bin", "/bin", "/opt")
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	trap := "#!/bin/sh\ntouch " + marker + "\n"
	tr.Dir("/opt/homebrew", testfs.UID, testfs.OtherGID, 0o775)
	tr.Dir("/opt/homebrew/bin", testfs.UID, testfs.OtherGID, 0o775)
	for _, tool := range []string{"mvn", "gradle", "dotnet"} {
		tr.File("/opt/homebrew/bin/"+tool, trap, testfs.UID, testfs.OtherGID, 0o755)
	}
	for _, d := range []string{"/opt/hostedtoolcache", "/opt/hostedtoolcache/maven", "/opt/hostedtoolcache/maven/bin",
		"/opt/hostedtoolcache/dotnet", "/opt/hostedtoolcache/jdk", "/opt/hostedtoolcache/jdk/bin"} {
		tr.Dir(d, testfs.UID, testfs.UserGID, 0o777)
	}
	tr.File("/opt/hostedtoolcache/maven/bin/mvn", trap, testfs.UID, testfs.UserGID, 0o777)
	tr.File("/opt/hostedtoolcache/dotnet/dotnet", trap, testfs.UID, testfs.UserGID, 0o777)
	tr.File("/opt/hostedtoolcache/jdk/bin/java", trap, testfs.UID, testfs.UserGID, 0o777)
	return tr
}

// Decision 68: sch apply writes Maven's settings.xml, Gradle's init script
// and NuGet.Config whenever v2's role gates find the tool, whoever else could
// write its directory: Homebrew's prefix, a runner's 0777 tool cache, a JDK
// there named by JAVA_HOME. Finding a tool runs nothing. CONTROL: with none of
// them on PATH and no JAVA_HOME, none of the three is written (the gates are
// still gates).
func TestD68_ApplyWritesJVMAndNuGetFilesForSharedTools(t *testing.T) {
	for _, tc := range []struct {
		name, path, javaHome string
		want                 [3]bool // maven, gradle, nuget
	}{
		{"Homebrew's prefix", "/opt/homebrew/bin:/usr/bin:/bin", "-", [3]bool{true, true, true}},
		{"a runner's 0777 tool cache", "/opt/hostedtoolcache/maven/bin:/opt/hostedtoolcache/dotnet:/usr/bin:/bin", "-", [3]bool{true, false, true}},
		{"a JDK in the tool cache, by JAVA_HOME", "/usr/bin:/bin", "/opt/hostedtoolcache/jdk", [3]bool{true, true, false}},
		{"CONTROL: none of them", "/usr/bin:/bin", "-", [3]bool{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mdir, err := os.MkdirTemp("/tmp", "sch-d68-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(mdir) })
			if err := os.Chmod(mdir, 0o777); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(mdir, "ran")
			tr := d68Layout(t, marker)
			out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperD68Apply", tr.Root, "/usr/local/bin/sch", tc.path, tc.javaHome, "apply")
			if err != nil || !strings.Contains(out, "EXIT 0") {
				t.Fatalf("%v\n%s", err, out)
			}
			for i, p := range d68Files {
				if got := tr.Exists(p); got != tc.want[i] {
					t.Errorf("%s written: %v, want %v\n%s", p, got, tc.want[i], out)
				}
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("apply ran a tool it found")
			}
		})
	}
}

// Decision 68 leaves root's side as it was: root as the caller reads no PATH
// and looks for no tool, so with Homebrew's tools and a JDK on its PATH it
// plans none of the three files and says so (EF1-4). CONTROL: the person's
// preflight on the same tree plans all three.
func TestD68_RootCallerLooksForNoTool(t *testing.T) {
	mdir := t.TempDir()
	marker := filepath.Join(mdir, "ran")
	tr := d68Layout(t, marker)
	clearPrivEnv(t)
	t.Setenv("PATH", "/opt/homebrew/bin:/opt/hostedtoolcache/maven/bin:/opt/hostedtoolcache/dotnet:/usr/bin:/bin")
	t.Setenv("JAVA_HOME", "/opt/hostedtoolcache/jdk")
	code, out, errs := runSch("", "sch", "preflight")
	if code != 0 || !strings.Contains(out, "maven, gradle and nuget: sch runs no tool as root") {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	for _, f := range []string{".m2/settings.xml", "supply-chain-security.gradle", "NuGet.Config"} {
		if strings.Contains(out, f) {
			t.Errorf("root's preflight plans %s:\n%s", f, out)
		}
	}
	// CONTROL: the person's preflight, same tree and PATH.
	out2, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperD68Apply", tr.Root, "/usr/local/bin/sch",
		os.Getenv("PATH"), "/opt/hostedtoolcache/jdk", "preflight")
	if err != nil || !strings.Contains(out2, "EXIT 0") {
		t.Fatalf("CONTROL: %v\n%s", err, out2)
	}
	for _, p := range d68Files {
		if !strings.Contains(out2, p) {
			t.Errorf("CONTROL: the person's preflight does not plan %s:\n%s", p, out2)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("a tool ran")
	}
}

// What the files for Gradle, NuGet and Maven refuse is said where they are
// written, also beside the copy of NuGet's own first file: a build that needs
// one of these fails with a message that does not name sch.
func TestJVMAndNuGetStepsNameTheirRules(t *testing.T) {
	const stock = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  <packageSources>\n" +
		"    <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" protocolVersion=\"3\" />\n  </packageSources>\n</configuration>\n"
	tr := d68Layout(t, "/nonexistent")
	tr.Dir("/home/u/.nuget", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/home/u/.nuget/NuGet", testfs.UID, testfs.UserGID, 0o755)
	tr.File(d68Files[2], stock, testfs.UID, testfs.UserGID, 0o644)
	for _, cmd := range []string{"preflight", "apply"} {
		out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperD68Apply", tr.Root, "/usr/local/bin/sch", "/opt/homebrew/bin:/usr/bin:/bin", "-", cmd, "--home-only")
		if err != nil || !strings.Contains(out, "EXIT 0") {
			t.Fatalf("%v\n%s", err, out)
		}
		for i, rule := range []string{
			"maven: no http repositories (Maven 3.8.1 and later), checksums of Central enforced",
			"gradle: https only, no dynamic or SNAPSHOT versions",
			"nuget: only nuget.org by default, signed packages only",
		} {
			n := 0
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, d68Files[i]) && strings.HasSuffix(l, "("+rule+")") {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%s: %d lines name %s and %q:\n%s", cmd, n, d68Files[i], rule, out)
			}
		}
	}
}
