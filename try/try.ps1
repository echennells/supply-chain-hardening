$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
mkdir -Force C:\lab\f | Out-Null
$u = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText('C:\lab\f\zz_start_windows_test.go', @'
package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

type said struct {
	Self string
	Args []string
}

var cut = regexp.MustCompile(`[^\pL\pN._-]`)

// Which file starts, and with which arguments.
func TestZZLines(t *testing.T) {
	folders := []string{"plain", "a b", "a;b", "a&b", "a,b", "a=b", "a^b", "a(b", "a)b", "a (x86)", "a!b", "a'b", "a@b", "@b", "a [b]", "a{b", "a b;c", "R&D x", "a & b", "&b",
		"a%b", "100%", "a%OS%b", "%TMP%", "a%NOPE%b", "a%b c%d", "a\u00a0b", "a\u3000b", "a\uff1bb", "e\u0301", "\u00e4 \u6f22", "\U0001f600", "a`b", "a$b", "a#b c", " a", "a..b", "-a", "~a+b"}
	argLists := [][]string{
		{"--version"}, {"config", "get", "globalconfig"}, {"config", "list", "--logs-dir=/dev/null/x", "--logs-max=0"},
		{"-I", "-S", "-c", "import sys; sys.stdout.buffer.write(sys.executable.encode('utf-8', 'surrogatepass'))"},
		{"x", "--a=/C/a&b"}, {"x", "--a=/C/a b"}, {"x", "/C/a (x86)/b"}, {"x", "/C/R&D x/b"}, {"x", "/C/a;b,c=d"}, {"x", "/C/a^b"}, {"x", "/C/a!b"}, {"x", "/C/a%b"}, {"x", "/C/a%OS%b"},
		{"x", `C:\a b\`}, {"x", `C:\a&b\`, "y"}, {"x", ""}, {"x", "a|b"}, {"x", "a>b"}, {"x", `a"b`}, {"x", `a" & echo hi & "b`}, {"x", "a\u00a0b"},
	}
	base := `C:\lab\d`
	os.RemoveAll(base)
	bad, good := 0, 0
	for _, folder := range folders {
		dir := filepath.Join(base, folder)
		for _, at := range cut.FindAllStringIndex(folder, -1) {
			if p := strings.TrimRight(folder[:at[0]], " ."); p != "" {
				for _, e := range []string{".cmd", ".bat"} {
					put(t, filepath.Join(base, p+e), "@echo ANOTHER FILE %~nx0\r\n")
				}
			}
		}
		for _, name := range []string{"tool.cmd", "t u.bat"} {
			tool := put(t, filepath.Join(dir, name), "@\"C:\\lab\\argv.exe\" \"%~f0\" %*\r\n")
			for n, args := range argLists {
				if n > 3 && folder != "plain" && folder != "a b" && folder != "a;b" && folder != "R&D x" {
					continue
				}
				var out strings.Builder
				err := runProgram(context.Background(), append([]string{tool}, args...), systemEnv("/C/Users/ann"), &out)
				want := slices.Clone(args)
				for i, a := range want {
					if o, p, ok := strings.Cut(a, "=/"); ok && strings.HasPrefix(o, "--") {
						want[i] = o + "=" + native("/"+p)
					} else {
						want[i] = native(a)
					}
				}
				var got said
				if json.Unmarshal([]byte(out.String()), &got) == nil && strings.EqualFold(got.Self, filepath.Join(dir, name)) && slices.Equal(got.Args, want) {
					good++
					continue
				}
				bad++
				fmt.Printf("DIFF folder=%q file=%q args=%q err=%v out=%.200q\n", folder, name, args, err, out.String())
			}
		}
	}
	fmt.Printf("LINES right %d, not right %d\n", good, bad)
}

// The real starters through links whose names have such signs.
func TestZZRealTools(t *testing.T) {
	var path []string
	for _, d := range strings.Split(os.Getenv("PATH"), ";") {
		if own := unix.FromNative(d); own != d && !strings.Contains(own, ";") {
			path = append(path, own)
		}
	}
	env := BuildVerifyEnv(unix.FromNative(os.Getenv("USERPROFILE")), path)
	if j := os.Getenv("JAVA_HOME"); j != "" {
		env = append(env, "JAVA_HOME="+j)
	}
	os.RemoveAll(`C:\lab\r`)
	for _, tool := range strings.Split(os.Getenv("ZZ_TOOLS"), "|") {
		dir, file := filepath.Split(tool)
		dir = filepath.Clean(dir)
		asks := [][]string{{"--version"}}
		if strings.HasPrefix(file, "npm") {
			asks = append(asks, []string{"config", "get", "globalconfig"}, []string{"config", "get", "prefix"}, []string{"config", "list", "--json", "--logs-dir=/dev/null/x", "--logs-max=0"})
		}
		if strings.HasPrefix(file, "yarn") {
			asks = append(asks, []string{"config", "get", "registry", "--json"})
		}
		for _, ask := range asks {
			plain, ok := runTool(unix.FromNative(tool), env, ask...)
			fmt.Printf("TOOL %s %q: %v %.120q\n", tool, ask, ok, strings.TrimSpace(plain))
			for i, name := range []string{"a b", "a;b", "a&b", "a b;c", "a (x86)", "R&D tools", "a@b", "@b c", "\u00e4\u6f22", "\u00e4 \u6f22", "a%b", "100% x", "a%OS%b", "a^b", "a!b", "a,b", "a=b", "a'b c", "a)b"} {
				link := filepath.Join(`C:\lab\r`, fmt.Sprint(filepath.Base(dir)), name)
				os.MkdirAll(filepath.Dir(link), 0o700)
				if err := os.Symlink(dir, link); err != nil && !os.IsExist(err) {
					t.Fatal(i, err)
				}
				out, ok2 := runTool(unix.FromNative(filepath.Join(link, file)), env, ask...)
				norm := func(s string) string {
					for _, l := range []string{link, unix.FromNative(link), strings.ReplaceAll(link, `\`, `\\`)} {
						s = strings.ReplaceAll(s, l, "DIR")
					}
					for _, l := range []string{dir, unix.FromNative(dir), strings.ReplaceAll(dir, `\`, `\\`)} {
						s = strings.ReplaceAll(s, l, "DIR")
					}
					return s
				}
				if ok != ok2 || norm(out) != norm(plain) {
					fmt.Printf("  DIFF in %q: %v %.160q\n", name, ok2, strings.TrimSpace(out))
				}
			}
		}
	}
}

// The names of npm's global file in the environment, beside npm's own answer.
func TestZZGlobals(t *testing.T) {
	home := os.Getenv("USERPROFILE")
	search := toolSearch{r: system(t), pol: trust.User(unix.Geteuid()), rootHost: "/"}
	node, _ := exec.LookPath("node")
	var kept []string
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(strings.ToLower(kv), "="); !strings.HasPrefix(k, "npm_") && k != "prefix" && k != "home" {
			kept = append(kept, kv)
		}
	}
	values := []string{`C:\g`, `c:\g`, `C:/g/x`, `C:\g\`, `C:\g\..\h`, `C:\g\.\h`, `C:\\g`, `\g`, `/g`, `/c/g`, `~\g`, `~/g`, `~`, `~g`, `${USERPROFILE}\g`, `${userprofile}\g`, `${UserProfile}/g`, `${NOPE}\g`, `${NOPE?}\g`,
		`C:\u\${USERNAME}\g`, `C:/u/${USERNAME}/g`, `C:\u${USERNAME}\g`, `%APPDATA%\g`, `\\?\C:\g`, `\\.\C:\g`, `//?/C:/g`, `\\localhost\C$\g`, `//localhost/C$/g`, `C:g`, `C:`, `g`, `.\g`, `..\g`, ` C:\g`, `C:\g `, `C:\g x`, `"C:\g"`,
		`C:\g;x`, `C:\R&D\g`, `C:\` + "\u00e4\u6f22", `C:\g.`, `C:\g`+"\t", `D:\g`, `Z:\g`, `C:\g:x`, `/C/g`, `C:\g#x`, `C:\g\\\h`}
	for _, cli := range strings.Split(os.Getenv("ZZ_NPMS"), "|") {
		same, other := 0, 0
		var mu sync.Mutex
		var wg sync.WaitGroup
		slots := make(chan bool, 8)
		for _, extra := range []string{"", `HOME=C:\lab\otherhome`} {
			for _, name := range []string{"npm_config_prefix", "NPM_CONFIG_PREFIX", "npm_config_globalconfig", "NPM_CONFIG_GLOBALCONFIG", "Npm_Config_Prefix", "PREFIX", "Prefix"} {
				for _, value := range values {
					set := append(slices.Clone(kept), name+"="+value)
					if extra != "" {
						if name != "npm_config_prefix" && name != "NPM_CONFIG_GLOBALCONFIG" {
							continue
						}
						set = append(set, extra)
					}
					wg.Add(1)
					slots <- true
					go func() {
					defer func() { <-slots; wg.Done() }()
					cmd := exec.Command(node, cli, "config", "get", "globalconfig")
					cmd.Env = set
					out, err := cmd.Output()
					npm := strings.TrimRight(string(out), "\r\n")
					env := map[string]string{}
					for _, kv := range set {
						if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
							env[k] = v
						}
					}
					got := search.namedGlobals(unix.FromNative(home), ourEnv(env))
					mu.Lock()
					defer mu.Unlock()
					if want := unix.FromNative(npm); err == nil && len(got) == 1 && strings.EqualFold(got[0], want) {
						same++
					} else {
						other++
						fmt.Printf("  OTHER %s %s=%q: npm %q (%v), sch %q\n", extra, name, value, npm, err, got)
					}
					}()
				}
			}
		}
		wg.Wait()
		fmt.Printf("GLOBALS %s: %d as npm, %d not\n", cli, same, other)
	}
}

'@, $u)
[IO.File]::WriteAllText('C:\lab\f\zz_here_windows_test.go', @'
package verify

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

func TestZZHere(t *testing.T) {
	c, dir := windowsRun(t, nil)
	c.projects = probe.NewProjectPaths(c.opts.Resolver, c.opts.Home, "/C/none")
	for _, d := range []string{"a", "clone/.git", "clone/bin"} {
		if err := os.MkdirAll(unix.Native(dir+"/"+d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	put(t, dir+"/a/git.exe", "MZ a")
	put(t, dir+"/clone/bin/git.exe", "MZ c")
	for _, wd := range []string{"/C/none", dir + "/a"} {
		for _, path := range []string{"clone/bin:a", "a:clone/bin", "a/.:clone/bin"} {
			c.opts.WorkDir = wd
			c.env, c.pathEntries, c.cwdPath = map[string]string{"PATH": dir + "/" + strings.ReplaceAll(path, ":", ":"+dir+"/")}, nil, false
			c.readSessionPath()
			fmt.Printf("HERE cwd %s, PATH %s: vouched %v\n", strings.TrimPrefix(wd, dir), path, c.pathVouched())
		}
	}
}

'@, $u)
[IO.File]::WriteAllText('C:\lab\f\argv.go', @'
package main

import (
	"encoding/json"
	"os"
)

func main() {
	e := json.NewEncoder(os.Stdout)
	e.SetEscapeHTML(false)
	e.Encode(map[string]any{"Self": os.Args[1], "Args": os.Args[2:]})
}

'@, $u)
[IO.File]::WriteAllText('C:\lab\f\older.py', @'
import subprocess, sys
from pathlib import Path
# The files of the patch with plain line ends, then the patch backwards.
root, patch = Path(sys.argv[1]), Path(sys.argv[2])
names = [l[6:].strip() for l in patch.read_text(encoding="utf-8").splitlines() if l.startswith("+++ b/")]
for n in names:
    f = root / n
    f.write_bytes(f.read_bytes().replace(b"\r\n", b"\n"))
patch.write_bytes(patch.read_bytes().replace(b"\r\n", b"\n"))
sys.exit(subprocess.run(["git", "apply", "-R", str(patch)], cwd=root).returncode)

'@, $u)
[IO.File]::WriteAllText('C:\lab\f\older.patch', @'
diff --git a/.github/workflows/windows.yml b/.github/workflows/windows.yml
--- a/.github/workflows/windows.yml
+++ b/.github/workflows/windows.yml
@@ -167,7 +167,7 @@
     strategy:
       fail-fast: false
       matrix:
-        part: [projects, shells, elsewhere, pythons]
+        part: [projects, shells, folders, elsewhere, pythons]
     steps:
       - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0
         with:
diff --git a/cmd/sch/main.go b/cmd/sch/main.go
--- a/cmd/sch/main.go
+++ b/cmd/sch/main.go
@@ -636,8 +636,10 @@
 			if varRefusal != nil {
 				userRs = append(userRs, *varRefusal)
 			}
-			userRs = append(userRs, vars.write(stopCtx())...)
-			varsDone = vars != nil
+			written := vars.write(stopCtx())
+			userRs = append(userRs, written...)
+			_, changed, refused := report.Summary(written)
+			varsDone = vars != nil && (changed > 0 || refused == 0)
 			if err := complete(); err != nil {
 				refuse(err)
 				return
diff --git a/cmd/sch/variables_test.go b/cmd/sch/variables_test.go
--- a/cmd/sch/variables_test.go
+++ b/cmd/sch/variables_test.go
@@ -31,7 +31,7 @@
 	left             int // changes until the run is cut short, -1 for never
 	told, flushed    int
 	broken           error
-	stuck            string // a name that cannot be written or deleted
+	stuck            string // a name that cannot be written or deleted, "*" for all
 	record           func() // runs before the first change
 }
 
@@ -48,7 +48,7 @@
 		g.record()
 		g.record = nil
 	}
-	if g.stuck != "" && strings.EqualFold(name, g.stuck) {
+	if g.stuck == "*" || g.stuck != "" && strings.EqualFold(name, g.stuck) {
 		return errors.New("access is denied")
 	}
 	if g.left == 0 {
@@ -438,10 +438,19 @@
 	}
 	left("a file refused at the write", run(1, "apply"))
 	betweenCheckAndWrite = hook
+	for _, args := range [][]string{{"preflight"}, {"apply", "--dry-run"}} {
+		if out := run(1, args...); strings.Contains(out, sessionNote) {
+			t.Errorf("%s speaks of new variables although apply would leave them:\n%s", args, out)
+		}
+	}
 	run(0, "remove")
 	if err := os.Remove(tr.Path("/var/roothome/.npmrc")); err != nil {
 		t.Fatal(err)
 	}
+	g.stuck = "*"
+	left("no variable can be written", run(1, "apply"))
+	g.stuck = ""
+	run(0, "remove")
 	// remove cannot write one of them: the record keeps its old value for the
 	// next remove.
 	run(0, "apply")
diff --git a/internal/probe/export.go b/internal/probe/export.go
--- a/internal/probe/export.go
+++ b/internal/probe/export.go
@@ -62,6 +62,10 @@
 	return mergeUniqueDirs(a, b)
 }
 
+// SplitsPath reports whether the folder dir would be more than one entry of the PATH
+// that a program of sch gets.
+func SplitsPath(dir string) bool { return strings.ContainsAny(dir, listSigns) }
+
 // FilterTrustedDirs keeps only directories judged trusted by r under pol.
 func FilterTrustedDirs(r *trust.Resolver, pol trust.Policy, dirs []string) (relDirs, hostDirs []string) {
 	return filterTrustedDirs(r, pol, dirs)
diff --git a/internal/probe/platform_unix.go b/internal/probe/platform_unix.go
--- a/internal/probe/platform_unix.go
+++ b/internal/probe/platform_unix.go
@@ -20,6 +20,10 @@
 // OneShell is for Windows.
 const OneShell = ""
 
+// listSigns are the signs that end an entry of PATH, for a program that sch starts.
+// A folder with one of them in its name would be handed on as two others.
+const listSigns = ":"
+
 func hostGlob(pattern string) ([]string, error) { return hostpath.Glob(pattern) }
 
 // programFiles are the names under which a shell finds the program p.
diff --git a/internal/probe/platform_windows.go b/internal/probe/platform_windows.go
--- a/internal/probe/platform_windows.go
+++ b/internal/probe/platform_windows.go
@@ -342,7 +342,7 @@
 			add(whole, true)
 		}
 		for _, e := range entries {
-			add(e, len(entries) > 1)
+			add(e, len(entries) > 1 && !quoted) // behind a quote without its pair the Command Prompt finds nothing
 		}
 	}
 	return dirs
@@ -432,7 +432,9 @@
 		case lists[k]:
 			dirs := strings.Split(v, ":")
 			for i, d := range dirs {
-				dirs[i] = native(d)
+				if dirs[i] = native(d); strings.Contains(dirs[i], ";") {
+					dirs[i] = noDirs // or it would be two other folders
+				}
 			}
 			v = strings.Join(dirs, ";")
 		default:
@@ -443,6 +445,11 @@
 	return out
 }
 
+// listSigns are the signs that end an entry of PATH: the one of sch and, for a
+// program that sch starts, the one of Windows. There a folder with it in its name
+// would be two others, and nobody has looked at those.
+const listSigns = ":;"
+
 // noDirs is the PATH of a program that is to find no other.
 const noDirs = "NUL"
 
@@ -466,6 +473,31 @@
 	return env
 }
 
+var ordinary = regexp.MustCompile(`^[\pL\pN\\/:._~+-]*$`)
+
+// batchLine is the command line for a .cmd or .bat with another sign than these in its
+// path or in an argument. cmd.exe, which runs it, takes away the first and the last
+// quote of most lines, and then ends the name at a sign: C:\a;b\npm.cmd started
+// C:\a.cmd, and "C:\R&D x\npm.cmd" C:\R.cmd. With one more pair around all of it each
+// name was right (MEASURED on Windows 10 and Server 2025). For all others it is "", and
+// Go writes the line.
+func batchLine(args []string) string {
+	odd := !ordinary.MatchString(strings.ReplaceAll(args[0], " ", ""))
+	line := `""` + args[0] + `"`
+	for _, a := range args[1:] {
+		odd = odd || !ordinary.MatchString(a)
+		q := syscall.EscapeArg(a)
+		if q == a && strings.ContainsAny(a, "&^()") {
+			q = `"` + a + `"`
+		}
+		line += " " + q
+	}
+	if e := strings.ToLower(filepath.Ext(unix.FromNative(args[0]))); e != ".cmd" && e != ".bat" || !odd {
+		return ""
+	}
+	return line + `"`
+}
+
 // runProgram starts a tool in the folder of Windows itself, where no other
 // account can put anything. It has no settings of a project above it. What the
 // tool started ends with it when its time is up: npm.cmd is a shell that
@@ -482,7 +514,7 @@
 	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
 	cmd.Dir = unix.Native(systemFolder())
 	cmd.Env = childEnv(env)
-	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
+	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CmdLine: batchLine(args)}
 	cmd.Stdout = out
 	cmd.Stderr = io.Discard
 	cmd.WaitDelay = toolWaitDelay
diff --git a/internal/probe/platform_windows_test.go b/internal/probe/platform_windows_test.go
--- a/internal/probe/platform_windows_test.go
+++ b/internal/probe/platform_windows_test.go
@@ -163,6 +163,34 @@
 			t.Errorf("%s: %q, want %q", tc.line, got, tc.want)
 		}
 	}
+	// The environment goes before the file.
+	for _, tc := range []struct{ name, value, want string }{
+		{"npm_config_prefix", `C:\g`, "/C/g/etc/npmrc"},
+		{"NPM_CONFIG_PREFIX", `/g`, drive + "/g/etc/npmrc"},
+		{"npm_config_prefix", `~\g`, own + "/g/etc/npmrc"},
+		{"NPM_CONFIG_PREFIX", `//server/share/g`, ""},
+		{"NPM_CONFIG_GLOBALCONFIG", `C:\g\rc`, "/C/g/rc"},
+		{"npm_config_globalconfig", `${APPDATA}/rc`, own + "/data/rc"},
+		{"Prefix", `C:\g`, "/C/g/etc/npmrc"},
+	} {
+		put(t, filepath.Join(home, ".npmrc"), "fund=false\r\n")
+		env := ourEnv(map[string]string{"APPDATA": filepath.Join(home, "data"), tc.name: tc.value})
+		if got := strings.Join(search.namedGlobals(own, env), " "); got != tc.want {
+			t.Errorf("%s=%s: %q, want %q", tc.name, tc.value, got, tc.want)
+		}
+	}
+}
+
+// A folder with a ; in its name would be two others to a program that sch starts, and
+// every account could make the first.
+func TestFolderThatSplits(t *testing.T) {
+	dir := t.TempDir()
+	put(t, filepath.Join(dir, "dev;v2", "x"), "")
+	put(t, filepath.Join(dir, "dev", "x"), "")
+	own := unix.FromNative(dir)
+	if got, _ := filterTrustedDirs(system(t), trust.User(unix.Geteuid()), []string{own + "/dev;v2", own + "/dev"}); !slices.Equal(got, []string{own + "/dev"}) {
+		t.Errorf("handed on: %q", got)
+	}
 }
 
 // What sch cannot look at can be there all the same, but not everything is.
@@ -270,8 +298,8 @@
 	if got := SessionEnv()["Sch_Test_Letters"]; got != `C:\x` || UserEnv()["SCH_TEST_LETTERS"] != "/C/x" {
 		t.Errorf("as the session has it: %q", got)
 	}
-	back := childEnv([]string{"PATH=/C/Windows/system32:/dev/null", "HOME=/C/Users/ann", "COREPACK_HOME=/dev/null/x", "npm_config_userconfig=/dev/null", "A=/Cx/y", "B"})
-	if want := []string{`PATH=C:\Windows\system32;NUL`, `HOME=C:\Users\ann`, `COREPACK_HOME=NUL\x`, "npm_config_userconfig=NUL", "A=/Cx/y", "B="}; !slices.Equal(back, want) {
+	back := childEnv([]string{"PATH=/C/Windows/system32:/dev/null:/C/dev;v2", "HOME=/C/Users/ann", "COREPACK_HOME=/dev/null/x", "npm_config_userconfig=/dev/null", "A=/Cx/y", "B"})
+	if want := []string{`PATH=C:\Windows\system32;NUL;NUL`, `HOME=C:\Users\ann`, `COREPACK_HOME=NUL\x`, "npm_config_userconfig=NUL", "A=/Cx/y", "B="}; !slices.Equal(back, want) {
 		t.Errorf("got  %q\nwant %q", back, want)
 	}
 }
@@ -302,7 +330,8 @@
 		`"C:\Users"\x;C:\"Users"\x;"C:\Users\"x;" C:\Users\x"`: "/C/Users/x/.:/C/Users/x/.:/C/Users/x/.:/C/Users/x/.",
 		`"C:\x\s;t";C:\b`:                                      "/C/x/s;t/.:/C/x/s/.:t/.:/C/b",
 		`C:\x\"s;t";C:\b`:                                      "/C/x/s;t/.:/C/x/s/.:t/.:/C/b",
-		`C:\a";C:\b;C:\c`:                                      "/C/a/.:/C/b/.:/C/c/.",
+		`C:\a";C:\b;C:\c`:                                      "/C/a/.:/C/b:/C/c",
+		`"C:\p";C:\a";C:\b;C:\c`:                               "/C/p/.:/C/a/.:/C/b:/C/c",
 		`C:\a";C:\b";C:\c`:                                     "/C/a/.:/C/b/.:/C/c",
 		`"C:\a;C:\b";C:\c`:                                     "/C/a/.:/C/b/.:/C/c",
 		`C:\x::$INDEX_ALLOCATION;\??\C:\y`:                     "C/x??$INDEX_ALLOCATION:C/??/C?/y",
@@ -521,3 +550,29 @@
 		t.Errorf("a short one: %v %q", err, out.String())
 	}
 }
+
+// The program that sch judged is the one that starts, whatever its folder is called.
+func TestStartsTheFileItself(t *testing.T) {
+	for _, folder := range []string{"a;b", "a&b", "a,b", "a=b", "a^b", "a(b", "a)b", "a!b", "a'b", "a@b", "a+b", "a~b", "a[b", "a{b", "a b", "a&b c", "a @b", "a^b c", "a (x86)", "a b;c", "\u00e4 \u6f22"} {
+		dir := t.TempDir()
+		for _, other := range []string{"a.cmd", "a b.cmd", folder + ".cmd"} {
+			put(t, filepath.Join(dir, other), "@echo another\r\n")
+		}
+		for _, name := range []string{"t.cmd", "t u.bat"} {
+			tool := put(t, filepath.Join(dir, folder, name), "@echo %*\r\n")
+			for _, args := range [][]string{{"--version"}, {"config", "--x=/C/" + folder}} {
+				var out strings.Builder
+				err := runProgram(context.Background(), append([]string{tool}, args...), systemEnv("/C/Users/ann"), &out)
+				got := strings.ReplaceAll(strings.TrimSpace(out.String()), `"`, "")
+				if want := strings.ReplaceAll(strings.Join(args, " "), "/C/", `C:\`); err != nil || got != want && folder != "\u00e4 \u6f22" || !strings.HasPrefix(got, args[0]) {
+					t.Errorf("%s in %s: %q, want %q: %v", name, folder, got, want, err)
+				}
+			}
+		}
+	}
+	for _, args := range [][]string{{`C:\Program Files\nodejs\npm.cmd`, "config", "get", "prefix"}, {"C:\\Users\\J\u00f6rg\\npm.CMD", "--version"}, {`C:\a;b\node.exe`, "a&b"}} {
+		if got := batchLine(args); got != "" {
+			t.Errorf("%q is written %q", args, got)
+		}
+	}
+}
diff --git a/internal/probe/probe.go b/internal/probe/probe.go
--- a/internal/probe/probe.go
+++ b/internal/probe/probe.go
@@ -632,7 +632,7 @@
 		}
 		// A link can resolve to one directory whose name would split
 		// into multiple, unchecked entries in a serialized child PATH.
-		if strings.Contains(h.HostPath(), ":") {
+		if SplitsPath(h.HostPath()) {
 			h.Close()
 			continue
 		}
diff --git a/internal/probe/scripts.go b/internal/probe/scripts.go
--- a/internal/probe/scripts.go
+++ b/internal/probe/scripts.go
@@ -238,7 +238,7 @@
 // names of the file the measured answer is not the usual one, so both count.
 func (search *toolSearch) namedGlobals(home string, env map[string]string) []string {
 	named := map[string][]string{}
-	add := func(key, value string) {
+	add := func(key, value string) { // value as npm reads it
 		value = npmVariable.ReplaceAllStringFunc(value, func(v string) string {
 			name := npmVariable.FindStringSubmatch(v)[1]
 			if _, ok := env[name]; onWindows && !ok {
@@ -255,7 +255,7 @@
 	}
 	for _, k := range slices.Sorted(maps.Keys(env)) {
 		if l := strings.ToLower(k); l == "npm_config_globalconfig" || l == "npm_config_prefix" {
-			add(strings.TrimPrefix(l, "npm_config_"), env[k])
+			add(strings.TrimPrefix(l, "npm_config_"), unix.Native(env[k]))
 		}
 	}
 	asked := named["prefix"] != nil
@@ -274,7 +274,7 @@
 		return files
 	}
 	if named["prefix"] == nil {
-		add("prefix", env["PREFIX"])
+		add("prefix", unix.Native(env["PREFIX"]))
 	}
 	var files []string
 	for _, p := range named["prefix"] {
diff --git a/internal/verify/onwindows_test.go b/internal/verify/onwindows_test.go
--- a/internal/verify/onwindows_test.go
+++ b/internal/verify/onwindows_test.go
@@ -91,6 +91,25 @@
 			t.Errorf("%s: %q, %q", tc.path, virt, where)
 		}
 	}
+	// A program that npm starts can be the one of a clone in the next folder.
+	for _, d := range []string{"clone/.git", "clone/bin", "dev;v2"} {
+		if err := os.MkdirAll(unix.Native(dir+"/"+d), 0o700); err != nil {
+			t.Fatal(err)
+		}
+	}
+	put(t, dir+"/a/git.exe", "MZ a")
+	put(t, dir+"/clone/bin/git.exe", "MZ c")
+	for path, want := range map[string]bool{"a:clone/bin": true, "a/.:clone/bin": false, "a/.:b/.:clone/bin": false, "a/.:a:clone/bin": true, "clone/bin:a": false} {
+		c.env, c.pathEntries, c.cwdPath = map[string]string{"PATH": dir + "/" + strings.ReplaceAll(path, ":", ":"+dir+"/")}, nil, false
+		c.readSessionPath()
+		if got := c.pathVouched(); got != want {
+			t.Errorf("git in %s: vouched for is %v, want %v", path, got, want)
+		}
+	}
+	// Nor does a program of sch get a folder that would be two others.
+	if got := c.childPath([]string{dir + "/dev;v2", dir + "/a"}, nil, nil); len(got) != 1 || !strings.HasSuffix(got[0], "/a") || !c.omittedChildDirs[dir+"/dev;v2"] {
+		t.Errorf("handed on: %q", got)
+	}
 	// pip alone in such folders, beside the Python that was asked.
 	put(t, dir+"/a/pip.exe", "MZ a")
 	put(t, dir+"/b/pip.exe", "MZ b")
diff --git a/internal/verify/shellpath.go b/internal/verify/shellpath.go
--- a/internal/verify/shellpath.go
+++ b/internal/verify/shellpath.go
@@ -481,12 +481,17 @@
 		}
 	}
 	for _, prog := range probe.PathPrograms() {
-		i, p, f := c.shellHit(prog, nil)
-		if i < 0 {
-			continue
-		}
-		if p == "" || c.pathEntries[i].project || c.omittedChildDirs[c.pathEntries[i].clean] || c.projectDir(filepath.Dir(f.Path)) {
-			return false
+		// A shell that passes over an entry takes the next copy.
+		for i, more := 0, true; more; i++ {
+			var p string
+			var f trust.Peeked
+			if i, p, f = c.shellHitFrom(i, prog, nil); i < 0 {
+				break
+			}
+			if p == "" || c.pathEntries[i].project || c.omittedChildDirs[c.pathEntries[i].clean] || c.projectDir(filepath.Dir(f.Path)) {
+				return false
+			}
+			more = c.pathEntries[i].one
 		}
 	}
 	return !c.cwdPath
@@ -544,7 +549,7 @@
 	seen := map[string]bool{}
 	for _, d := range session {
 		f, ok := c.shellFile(d, 0)
-		if !ok || !f.Info.IsDir() || strings.Contains(f.HostPath, ":") {
+		if !ok || !f.Info.IsDir() || probe.SplitsPath(f.HostPath) {
 			c.omittedChildDirs[d] = true
 		}
 		if !c.omittedChildDirs[d] {
diff --git a/tests/windows/sessions.py b/tests/windows/sessions.py
--- a/tests/windows/sessions.py
+++ b/tests/windows/sessions.py
@@ -371,37 +371,23 @@
     check(p.returncode == 0, "remove ends well", p.stdout[-600:])
 
 
-def elsewhere():
-    away = r"\\localhost\C$"
-    there = lambda p: away + str(p)[2:]
-    link = lambda name, target, *kind: run("cmd", "/c", "mklink", *kind, str(name), str(target))
-    # `python` is the first pip 26.3.1. Each of these has another Python, with pip 25.0.1.
-    named = HOME / "J\u00f6rg"
-    other = HOME / "\u0141ukasz" / "newer"  # a letter that the code page of Windows does not have
-    for folder, pip in ((HOME / "older", "25.0.1"), (named / "newer", "26.3.1"), (named / "older", "25.0.1"), (other, "26.3.1")):
-        folder.parent.mkdir(exist_ok=True)
-        if (p := run(sys.executable, "-m", "venv", str(folder))).returncode or (p := run(str(folder / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==" + pip)).returncode:
-            sys.exit(p.stdout + p.stderr)
-    pip_of = lambda name, **more: run(env["COMSPEC"], "/d", "/c", name + " -m pip --version", **more).stdout.split()[1]
+def link(name, target, *kind):
+    run("cmd", "/c", "mklink", *kind, str(name), str(target))
 
-    print("== an environment on another machine")
-    env["PATH"] = str(newer / "Scripts") + os.pathsep + path
-    for name in (there(HOME / "older"), there(HOME / "older").replace("\\", "/"), "/" + there(HOME / "older")[1:]):
-        starts = pip_of("py", VIRTUAL_ENV=name)
-        found = rows(VIRTUAL_ENV=name)[PIP]
-        check(starts == "25.0.1" and found["status"] == "GAP", f"py starts pip {starts} with VIRTUAL_ENV={name}, and verify has a GAP", found)
 
-    print("== a folder with a letter outside ASCII")
-    found = rows(VIRTUAL_ENV=str(named / "older"))[PIP]
-    check(pip_of("py", VIRTUAL_ENV=str(named / "older")) == "25.0.1" and found["status"] == "WEAK", "py starts another pip there, and verify says so", found)
-    env["PATH"] = str(named / "newer/Scripts") + os.pathsep + path
-    found = rows()[PIP]
-    check(pip_of("python") == "26.3.1" and found["status"] == "WEAK" and "py -m pip" in found["detail"], "nor does python there stand for the one of py", found)
-    found = rows(VIRTUAL_ENV=str(named / "newer"))[PIP]
-    check(found["status"] == "OK", "active, it is OK", found)
+def python_with(folder, pip):
+    folder.parent.mkdir(exist_ok=True)
+    if (p := run(sys.executable, "-m", "venv", str(folder))).returncode or (p := run(str(folder / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==" + pip)).returncode:
+        sys.exit(p.stdout + p.stderr)
+
+
+def pip_of(name, **more):
+    return run(env["COMSPEC"], "/d", "/c", name + " -m pip --version", **more).stdout.split()[1]
+
+
+def folders():
+    python_with(HOME / "older", "25.0.1")
     env["PATH"] = str(newer / "Scripts") + os.pathsep + no_py
-    found = rows(PATH=str(other / "Scripts") + ";" + env["PATH"])[PIP]
-    check(found["status"] == "OK", "a pip that cannot write the name of its own folder is asked too", found)
 
     print("== other ways to write a folder on PATH")
     old = str(HOME / "older/Scripts")
@@ -429,8 +415,62 @@
         cmd = run(env["COMSPEC"], "/d", "/c", "python -m pip --version", PATH=both).stdout.split()[1:2]
         found = rows(PATH=both)[PIP]
         check(cmd == ["25.0.1"] and found["status"] == "GAP", f"the Command Prompt starts pip {cmd} from {name}, and verify says so", found)
-    broken = f'C:\\none";{good};{system}'
-    check(rows(PATH=broken)[PIP]["status"] == "OK", "a quote without its pair, after which the Command Prompt finds nothing, is no other program", rows(PATH=broken)[PIP])
+    found = rows(PATH=f'C:\\none";{good};{old};{system}')[PIP]
+    check(found["status"] == "OK", "a quote without its pair, after which the Command Prompt finds nothing, is no other program", found)
+
+    print("== a project below a folder that this account may only pass through")
+    closed = HOME / "closed"
+    for name in ("project", "tools"):
+        (closed / name).mkdir(parents=True)
+        (closed / name / "npm.cmd").write_text("@echo of the project\r\n")
+        run("icacls", str(closed / name), "/inheritance:r", "/grant:r", me + ":(OI)(CI)F")
+    # Not even an administrator is on its list, or owns it.
+    run("icacls", str(closed), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F")
+    print(run("icacls", str(closed), "/setowner", "*S-1-5-18").stdout.strip())
+    check(run(env["COMSPEC"], "/d", "/c", f'dir "{closed}"').returncode != 0, "it is closed")
+    ran = run(env["COMSPEC"], "/d", "/c", "npm --version", cwd=closed / "project").stdout
+    found = rows(closed / "project")[NPM]
+    check("of the project" in ran and found["status"] != "OK", "the project's npm.cmd starts there, and npm is not OK", (ran, found))
+    first = str(closed / "tools") + ";" + env["PATH"]
+    ran = run(env["COMSPEC"], "/d", "/c", "npm --version", PATH=first).stdout
+    found = rows(PATH=first)[NPM]
+    check("of the project" in ran and found["status"] != "OK", "nor is it with such a folder first on PATH", (ran, found))
+    # CONTROL: folders on PATH that an ordinary session can have.
+    apps = run("powershell", "-NoProfile", "-Command", "(Get-AppxPackage).InstallLocation").stdout.splitlines()
+    apps = [a for a in apps if a.lower().startswith("c:\\program files\\windowsapps\\")][:3]
+    check(apps, "there are apps of the store")
+    for name in (str(closed / "gone"), *apps, r"C:\Program Files\WindowsApps\gone", r"C:\System Volume Information\x", "C:\\" + "x" * 300, "C:\\what?", "X:\\"):
+        found = rows(PATH=env["PATH"] + ";" + name)
+        check(status(found) == status(base), f"{name} at the end of PATH changes no row", {n: r for n, r in found.items() if r["status"] != status(base).get(n)})
+
+
+def elsewhere():
+    away = r"\\localhost\C$"
+    there = lambda p: away + str(p)[2:]
+    # `python` is the first pip 26.3.1. Each of these has another Python, with pip 25.0.1.
+    named = HOME / "J\u00f6rg"
+    other = HOME / "\u0141ukasz" / "newer"  # a letter that the code page of Windows does not have
+    for folder, pip in ((HOME / "older", "25.0.1"), (named / "newer", "26.3.1"), (named / "older", "25.0.1"), (other, "26.3.1")):
+        python_with(folder, pip)
+
+    print("== an environment on another machine")
+    env["PATH"] = str(newer / "Scripts") + os.pathsep + path
+    for name in (there(HOME / "older"), there(HOME / "older").replace("\\", "/"), "/" + there(HOME / "older")[1:]):
+        starts = pip_of("py", VIRTUAL_ENV=name)
+        found = rows(VIRTUAL_ENV=name)[PIP]
+        check(starts == "25.0.1" and found["status"] == "GAP", f"py starts pip {starts} with VIRTUAL_ENV={name}, and verify has a GAP", found)
+
+    print("== a folder with a letter outside ASCII")
+    found = rows(VIRTUAL_ENV=str(named / "older"))[PIP]
+    check(pip_of("py", VIRTUAL_ENV=str(named / "older")) == "25.0.1" and found["status"] == "WEAK", "py starts another pip there, and verify says so", found)
+    env["PATH"] = str(named / "newer/Scripts") + os.pathsep + path
+    found = rows()[PIP]
+    check(pip_of("python") == "26.3.1" and found["status"] == "WEAK" and "py -m pip" in found["detail"], "nor does python there stand for the one of py", found)
+    found = rows(VIRTUAL_ENV=str(named / "newer"))[PIP]
+    check(found["status"] == "OK", "active, it is OK", found)
+    env["PATH"] = str(newer / "Scripts") + os.pathsep + no_py
+    found = rows(PATH=str(other / "Scripts") + ";" + env["PATH"])[PIP]
+    check(found["status"] == "OK", "a pip that cannot write the name of its own folder is asked too", found)
 
     print("== PATH and the working folder on another machine")
     folder = there(HOME / "older/Scripts")
@@ -487,31 +527,6 @@
         (clone / "npm.cmd").unlink()
         (clone / ".npmrc").unlink()
 
-    print("== a project below a folder that this account may only pass through")
-    closed = HOME / "closed"
-    for name in ("project", "tools"):
-        (closed / name).mkdir(parents=True)
-        (closed / name / "npm.cmd").write_text("@echo of the project\r\n")
-        run("icacls", str(closed / name), "/inheritance:r", "/grant:r", me + ":(OI)(CI)F")
-    # Not even an administrator is on its list, or owns it.
-    run("icacls", str(closed), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F")
-    print(run("icacls", str(closed), "/setowner", "*S-1-5-18").stdout.strip())
-    check(run(env["COMSPEC"], "/d", "/c", f'dir "{closed}"').returncode != 0, "it is closed")
-    ran = run(env["COMSPEC"], "/d", "/c", "npm --version", cwd=closed / "project").stdout
-    found = rows(closed / "project")[NPM]
-    check("of the project" in ran and found["status"] != "OK", "the project's npm.cmd starts there, and npm is not OK", (ran, found))
-    first = str(closed / "tools") + ";" + env["PATH"]
-    ran = run(env["COMSPEC"], "/d", "/c", "npm --version", PATH=first).stdout
-    found = rows(PATH=first)[NPM]
-    check("of the project" in ran and found["status"] != "OK", "nor is it with such a folder first on PATH", (ran, found))
-    # CONTROL: folders on PATH that an ordinary session can have.
-    apps = run("powershell", "-NoProfile", "-Command", "(Get-AppxPackage).InstallLocation").stdout.splitlines()
-    apps = [a for a in apps if a.lower().startswith("c:\\program files\\windowsapps\\")][:3]
-    check(apps, "there are apps of the store")
-    for name in (str(closed / "gone"), *apps, r"C:\Program Files\WindowsApps\gone", r"C:\System Volume Information\x", "C:\\" + "x" * 300, "C:\\what?", "X:\\"):
-        found = rows(PATH=env["PATH"] + ";" + name)
-        check(status(found) == status(base), f"{name} at the end of PATH changes no row", {n: r for n, r in found.items() if r["status"] != status(base).get(n)})
-
     print("== other folders of this machine")
     link(HOME / "top", "\\Users", "/D")
     (HOME / "volume").mkdir()
@@ -557,7 +572,7 @@
     check(says == "false" and found["status"] == "GAP" and "HOME" in found["detail"], f"npm says ignore-scripts={says}, and verify does not say another thing", found)
 
 
-for part in sys.argv[2:] or ("projects", "elsewhere", "pythons", "shells"):  # shells ends with sch remove
-    {"projects": projects, "shells": shells, "elsewhere": elsewhere, "pythons": pythons}[part]()
+for part in sys.argv[2:] or ("projects", "folders", "elsewhere", "pythons", "shells"):  # shells ends with sch remove
+    {"projects": projects, "shells": shells, "folders": folders, "elsewhere": elsewhere, "pythons": pythons}[part]()
 print(f"{len(failures)} failed")
 sys.exit(1 if failures else 0)

'@, $u)
$src = (Get-Location).Path
"in $src, $(go version)"
Copy-Item $src C:\new -Recurse
Copy-Item $src C:\old -Recurse
Remove-Item C:\old\.git, C:\new\.git -Recurse -Force -ErrorAction Ignore
python -B C:\lab\f\older.py C:\old C:\lab\f\older.patch; "older: $LASTEXITCODE"
go build -o C:\lab\argv.exe C:\lab\f\argv.go
$npm = (Get-Command npm.cmd).Source
"npm $npm"
npm install -g --no-audit --no-fund --loglevel=error --prefix C:\lab\npm12 npm@12.2.3 | Out-Host
npm install -g --no-audit --no-fund --loglevel=error --prefix C:\lab\npm10 npm@10.9.4 | Out-Host
npm install -g --no-audit --no-fund --loglevel=error --prefix C:\lab\glob pnpm@11.29.1 yarn@1.22.22 | Out-Host
$tools = @($npm, 'C:\lab\npm12\npm.cmd', 'C:\lab\glob\pnpm.cmd', 'C:\lab\glob\yarn.cmd')
foreach ($n in 'bundle.bat', 'composer.bat', 'gradle.bat', 'mvn.cmd') { $c = Get-Command $n -ErrorAction Ignore; if ($c) { $tools += $c.Source } else { "no $n" } }
$env:ZZ_TOOLS = $tools -join '|'
$env:ZZ_NPMS = 'C:\lab\npm12\node_modules\npm\bin\npm-cli.js|C:\lab\npm10\node_modules\npm\bin\npm-cli.js'
foreach ($tree in 'old', 'new') {
  Copy-Item C:\lab\f\zz_start_windows_test.go C:\$tree\internal\probe\
  Copy-Item C:\lab\f\zz_here_windows_test.go C:\$tree\internal\verify\
  Set-Location C:\$tree
  "######## $tree $(Get-Date -Format HH:mm:ss)"
  go test -count=1 -v -run 'TestZZLines|TestZZRealTools' ./internal/probe 2>&1 | Out-Host
  go test -count=1 -v -run 'TestZZHere' ./internal/verify 2>&1 | Out-Host
  "$(Get-Date -Format HH:mm:ss)"
}
foreach ($tree in 'new', 'old') {
  Set-Location C:\$tree
  "######## names, $tree $(Get-Date -Format HH:mm:ss)"
  if ($tree -eq 'old') { $env:ZZ_NPMS = 'C:\lab\npm12\node_modules\npm\bin\npm-cli.js' }
  go test -count=1 -v -run 'TestZZGlobals' ./internal/probe 2>&1 | Out-Host
}
Get-Date -Format HH:mm:ss
exit 0
