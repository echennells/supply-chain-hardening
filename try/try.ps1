$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
mkdir -Force C:\lab\f | Out-Null
$u = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText('C:\lab\f\more.py', @'
"""More sessions with the newer and the older sch, after apply."""
import json, os, re, shutil, subprocess, sys
from pathlib import Path
NEW, OLD = r"C:\sch\sch.exe", r"C:\schold\sch.exe"
HOME = Path(os.environ["USERPROFILE"])
drop = re.compile(r"(?i)(npm_|pnpm_|PREFIX$|HOME$)")
env = {k.upper(): v for k, v in os.environ.items() if not drop.match(k)}
import winreg
with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
    i = 0
    while True:
        try:
            n, v, _ = winreg.EnumValue(k, i)
        except OSError:
            break
        i += 1
        if n.upper() not in ("PATH", "TEMP", "TMP"):
            env[n] = v
usual = [d for d in env["PATH"].split(";") if d]
env["PATH"] = ";".join([str(HOME / "newer/Scripts"), str(HOME / "programs")] + usual)


def run(*cmd, cwd=HOME, **more):
    e = {k: v for k, v in {**env, **more}.items() if v is not None}
    return subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)


def rows(sch, cwd=HOME, **more):
    p = run(sch, "verify", "--json", cwd=cwd, **more)
    try:
        return {r["protection"]: (r["status"], r["detail"]) for r in json.loads(p.stdout)["rows"]}
    except ValueError:
        print("NO JSON", p.stdout[-300:], p.stderr[-300:])
        return {}


def differ(a, b, much=230):
    for n in a:
        if a[n][0] != b.get(n, ("-",))[0]:
            print(f"      {n}: {a[n][0]} -> {b.get(n, ('-', ''))[0]}: {b.get(n, ('-', ''))[1][:much]}")


base = rows(NEW)
print("BASE", {n: s for n, (s, _) in base.items()})
print("== the older one in the same session"); differ(base, rows(OLD))

print("== ordinary lists with quotes")
quoted = ";".join(f'"{d}"' for d in env["PATH"].split(";"))
gitdir = str(Path(shutil.which("git")).parent)
for what, p in (("all in quotes", quoted), ("those with a space in quotes", ";".join(f'"{d}"' if " " in d else d for d in env["PATH"].split(";"))),
                ("the usual twice in quotes in front", f'"{gitdir}";"{gitdir}";' + env["PATH"]), ("a lone quote at the end", env["PATH"] + '"'), ("a lone quote in the middle", ";".join([env["PATH"].split(";")[0]] + ['C:\\none"'] + env["PATH"].split(";")[1:])),
                ("empty entries and a space", env["PATH"].replace(";", "; ", 3))):
    a, b = rows(OLD, PATH=p), rows(NEW, PATH=p)
    print(f"   {what}: older against base"); differ(base, a)
    print(f"   {what}: newer against older"); differ(a, b)

print("== tools in folders whose names have signs")
lab = HOME / "signs"
lab.mkdir(exist_ok=True)
plain = None
glob = r"C:\lab\glob"
for name in ("plain", "R&D tools", "tools (x86)", "a;b", "a@b", "a%b", "a^b", "a,b", "\u00e4 \u6f22"):
    link = lab / name
    try:
        os.symlink(glob, link, target_is_directory=True)
    except FileExistsError:
        pass
    p = (f'"{link}"' if ";" in name else str(link)) + ";" + env["PATH"]
    ran = [run(env["COMSPEC"], "/d", "/c", t + " --version", PATH=p).stdout.strip() for t in ("yarn", "pnpm")]
    a, b = rows(OLD, PATH=p), rows(NEW, PATH=p)
    if name == "plain":
        plain = b
    print(f"   {name}: the Command Prompt has yarn, pnpm {ran}; older against plain"); differ(plain, a)
    print(f"   {name}: newer against plain"); differ(plain, b)

print("== a folder with the name of a variable between two percent signs")
mark = HOME / "signs/started.txt"
for name, text in (("a%NO_COLOR%b", "@echo 1.22.22\r\n"), ("a1b", f'@echo started> "{mark}"\r\n@echo 9.9.9\r\n')):
    (lab / name).mkdir(exist_ok=True)
    (lab / name / "yarn.cmd").write_text(text)
for sch in (OLD, NEW):
    mark.unlink(missing_ok=True)
    p = f"{lab}\\a%NO_COLOR%b;" + env["PATH"]
    print("   the Command Prompt has", run(env["COMSPEC"], "/d", "/c", "yarn --version", PATH=p).stdout.strip(), mark.exists())
    r = rows(sch, PATH=p)
    print("  ", Path(sch).name, "started the one of a1b:", mark.exists(), {n: v for n, v in r.items() if n.startswith("yarn")})

print("== the window is in a folder of the system, and a project's folder is first on PATH")
bin_ = HOME / "repo/bin"
(HOME / "repo/.git").mkdir(parents=True, exist_ok=True)
bin_.mkdir(exist_ok=True)
system = r"C:\Windows\System32"
for name, folder in (("bash.exe", system), ("git.exe", gitdir), ("node.exe", r"C:\Program Files\nodejs")):
    for f in bin_.iterdir():
        f.unlink()
    shutil.copy(r"C:\lab\argv.exe", bin_ / name)
    p = f"{bin_};" + env["PATH"]
    for cwd in (HOME, folder):
        ps = run("powershell", "-NoProfile", "-Command", f"(Get-Command {name}).Source", cwd=cwd, PATH=p).stdout.strip()
        there = (Path(cwd) / name).exists()
        a, b = rows(OLD, cwd=cwd, PATH=p), rows(NEW, cwd=cwd, PATH=p)
        plain = rows(NEW, cwd=cwd)
        print(f"   {name} in {cwd} (a copy there: {there}): PowerShell starts {ps}; older against the same without the project:"); differ(plain, a, 90)
        print("      newer:"); differ(plain, b, 90)

print("== an npm 12 that sch does not start, and a prefix in the environment")
root = Path(r"C:\opentools")
shutil.copytree(r"C:\lab\npm12", root, dirs_exist_ok=True)
run("icacls", str(root), "/grant", "*S-1-5-11:(OI)(CI)M")
print(run("cmd", "/c", "ren", r"C:\Program Files\nodejs", "nodejs-away").stderr.strip())
shutil.copy(r"C:\Program Files\nodejs-away\node.exe", root / "node.exe")
g = HOME / "g"
(g / "etc").mkdir(parents=True, exist_ok=True)
(g / "etc/npmrc").write_text("ignore-scripts=true\n")
for d in (HOME / "programs",):
    shutil.rmtree(d, ignore_errors=True)
for more in ({}, {"npm_config_prefix": str(g)}, {"npm_config_prefix": str(g).replace("\\", "/")}, {"NPM_CONFIG_PREFIX": "~\\g"}, {"NPM_CONFIG_PREFIX": "${USERPROFILE}\\g"}, {"NPM_CONFIG_GLOBALCONFIG": str(g / "etc/npmrc")}, {"PREFIX": str(g)}, {"npm_config_prefix": str(g) + " "}):
    p = str(root) + ";" + ";".join(d for d in usual if not (Path(d) / "npm.cmd").exists() and "nodejs" not in d.lower())
    said = run(env["COMSPEC"], "/d", "/c", "npm config get globalconfig ignore-scripts", PATH=p, **more).stdout.split("\n")
    print("  ", more, "npm:", [x.strip() for x in said if x.strip()])
    for sch in (OLD, NEW):
        out = run(sch, "preflight", PATH=p, **more)
        said = [l for l in (out.stdout + out.stderr).splitlines() if "install scripts" in l or "ignore-scripts" in l]
        print("     ", sch, out.returncode, *[l[:360] for l in said], sep="\n         ")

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

'@, $u)
$src = (Get-Location).Path
"in $src"
Copy-Item $src C:\old -Recurse
Remove-Item C:\old\.git -Recurse -Force -ErrorAction Ignore
python -B C:\lab\f\older.py C:\old C:\lab\f\older.patch; "older: $LASTEXITCODE"
if (Select-String -Quiet batchLine C:\old\internal\probe\platform_windows.go) { "the older tree is not older"; exit 1 }
go build -o C:\lab\argv.exe C:\lab\f\argv.go
$env:CGO_ENABLED = '0'
mkdir C:\schold | Out-Null
Set-Location C:\old; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\schold\sch.exe ./cmd/sch; "older sch $LASTEXITCODE"
Set-Location $src
npm install -g --no-audit --no-fund --loglevel=error --prefix C:\lab\npm12 npm@12.2.3 | Out-Host
npm install -g --no-audit --no-fund --loglevel=error --prefix C:\lab\glob pnpm@11.29.1 yarn@1.22.22 | Out-Host
npm install -g --no-audit --no-fund --loglevel=error --prefix $HOME\programs pnpm@11.29.1 | Out-Host
python -m venv $HOME\newer
& $HOME\newer\Scripts\python.exe -m pip install -q pip==26.3.1
$env:PYTHONUTF8 = '1'
$usual = $env:PATH
$env:PATH = "$HOME\newer\Scripts;$HOME\programs;$usual"
C:\sch\sch.exe apply | Select-Object -Last 4
$env:PATH = $usual
"######## more $(Get-Date -Format HH:mm:ss)"
python -B C:\lab\f\more.py 2>&1 | Out-Host
Get-Date -Format HH:mm:ss
exit 0
