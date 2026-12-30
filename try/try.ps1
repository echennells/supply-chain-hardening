$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
mkdir -Force C:\lab\f | Out-Null
$u = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText('C:\lab\f\places2.py', @'
"""The same session in several folders, with the newer and the older sch."""
import json, os, re, shutil, subprocess, winreg
from pathlib import Path
NEW, OLD = r"C:\sch\sch.exe", r"C:\schold\sch.exe"
HOME = Path(os.environ["USERPROFILE"])
drop = re.compile(r"(?i)(npm_|pnpm_|PREFIX$|HOME$)")
env = {k.upper(): v for k, v in os.environ.items() if not drop.match(k)}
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
    return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)


def rows(sch, cwd, **more):
    p = run(sch, "verify", "--json", cwd=cwd, **more)
    try:
        return {r["protection"]: r["status"] for r in json.loads(p.stdout)["rows"]}
    except ValueError:
        print("NO JSON", p.stdout[-300:], p.stderr[-300:])
        return {}


def text(r):
    return " ".join(f"{v}:{sum(x == v for x in r.values())}" for v in ("OK", "WEAK", "GAP", "N/A"))


def compare(what, cwd, **more):
    a, b = rows(OLD, cwd, **more), rows(NEW, cwd, **more)
    print(f"CASE {what} in [{cwd}]: older {text(a)}, newer {text(b)}; changed", {n: (a.get(n), b.get(n)) for n in {**a, **b} if a.get(n) != b.get(n)}, flush=True)


system, gits = r"C:\Windows\System32", str(Path(shutil.which("git")).parent)
project = HOME / "work/app"
(project / ".git").mkdir(parents=True)
(project / "package.json").write_text('{"name": "app", "version": "1.0.0"}\n')
print("PATH", env["PATH"])
for name in ("bash.exe", "git.exe", "node.exe", "python.exe", "ssh.exe"):
    print("COPIES of", name[:-4], [d for d in env["PATH"].split(";") if os.path.lexists(os.path.join(d, name))])
wa = str(HOME / r"AppData\Local\Microsoft\WindowsApps")
print("the usual aliases:", os.listdir(wa) if os.path.isdir(wa) else None)
for cwd in (HOME, system, project, r"C:\Program Files\nodejs", gits, r"C:\Program Files\Git\bin", r"C:\Program Files", "C:\\"):
    compare("the usual PATH", str(cwd))
compare("the home folder on PATH", str(HOME), PATH=env["PATH"] + ";" + str(HOME))
shutil.copy(r"C:\lab\argv.exe", HOME / "ssh.exe")
compare("the home folder on PATH with an ssh.exe of one's own", str(HOME), PATH=env["PATH"] + ";" + str(HOME))
(HOME / "ssh.exe").unlink()
compare("aliases of the store first", system, PATH=wa + ";" + env["PATH"])
compare("a folder that is not there first", system, PATH="C:\\none;" + env["PATH"])
compare("Git's bash first", system, PATH=r"C:\Program Files\Git\bin;" + env["PATH"])
quoted = ";".join(f'"{d}"' if " " in d else d for d in env["PATH"].split(";"))
compare("folders with a space in quotes", system, PATH=quoted)
compare("no search in the working folder", system, NODEFAULTCURRENTDIRECTORYINEXEPATH="1")
bin_ = HOME / "repo/bin"
(HOME / "repo/.git").mkdir(parents=True)
bin_.mkdir()
for name, folder in (("bash.exe", system), ("node.exe", r"C:\Program Files\nodejs"), ("git.exe", gits)):
    for f in bin_.iterdir():
        f.unlink()
    shutil.copy(r"C:\lab\argv.exe", bin_ / name)
    for where, p in (("first", f"{bin_};" + env["PATH"]), ("last", env["PATH"] + f";{bin_}")):
        for cwd in (str(HOME), folder):
            compare(f"a project's {name[:-4]} {where} on PATH", cwd, PATH=p)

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
@@ -638,8 +638,8 @@
 			}
 			written := vars.write(stopCtx())
 			userRs = append(userRs, written...)
-			_, changed, refused := report.Summary(written)
-			varsDone = vars != nil && (changed > 0 || refused == 0)
+			_, changed := countVariables(written, false)
+			varsDone = vars != nil && (changed > 0 || !report.AnyRefused(written))
 			if err := complete(); err != nil {
 				refuse(err)
 				return
diff --git a/cmd/sch/variables_test.go b/cmd/sch/variables_test.go
--- a/cmd/sch/variables_test.go
+++ b/cmd/sch/variables_test.go
@@ -449,6 +449,11 @@
 	}
 	g.stuck = "*"
 	left("no variable can be written", run(1, "apply"))
+	// If only one cannot, the others are new.
+	g.stuck = npmAgeName
+	if out := run(1, "apply"); !strings.Contains(out, sessionNote) || strings.Contains(out, variablesLeft) || g.shown() == start {
+		t.Errorf("one variable cannot be written: %s\n%s", g.shown(), out)
+	}
 	g.stuck = ""
 	run(0, "remove")
 	// remove cannot write one of them: the record keeps its old value for the
diff --git a/internal/probe/platform_windows.go b/internal/probe/platform_windows.go
--- a/internal/probe/platform_windows.go
+++ b/internal/probe/platform_windows.go
@@ -479,8 +479,9 @@
 // path or in an argument. cmd.exe, which runs it, takes away the first and the last
 // quote of most lines, and then ends the name at a sign: C:\a;b\npm.cmd started
 // C:\a.cmd, and "C:\R&D x\npm.cmd" C:\R.cmd. With one more pair around all of it each
-// name was right (MEASURED on Windows 10 and Server 2025). For all others it is "", and
-// Go writes the line.
+// name was right (MEASURED on Windows 10 and Server 2025), but for one with a variable
+// of the program between two percent signs, which cmd.exe replaces in quotes too. For
+// all others it is "", and Go writes the line.
 func batchLine(args []string) string {
 	odd := !ordinary.MatchString(strings.ReplaceAll(args[0], " ", ""))
 	line := `""` + args[0] + `"`
diff --git a/internal/probe/platform_windows_test.go b/internal/probe/platform_windows_test.go
--- a/internal/probe/platform_windows_test.go
+++ b/internal/probe/platform_windows_test.go
@@ -551,7 +551,7 @@
 	}
 }
 
-// The program that sch judged is the one that starts, whatever its folder is called.
+// The program that sch judged is the one that starts, whatever signs its folder has.
 func TestStartsTheFileItself(t *testing.T) {
 	for _, folder := range []string{"a;b", "a&b", "a,b", "a=b", "a^b", "a(b", "a)b", "a!b", "a'b", "a@b", "a+b", "a~b", "a[b", "a{b", "a b", "a&b c", "a @b", "a^b c", "a (x86)", "a b;c", "\u00e4 \u6f22"} {
 		dir := t.TempDir()
diff --git a/internal/verify/onwindows_test.go b/internal/verify/onwindows_test.go
--- a/internal/verify/onwindows_test.go
+++ b/internal/verify/onwindows_test.go
@@ -106,6 +106,17 @@
 			t.Errorf("git in %s: vouched for is %v, want %v", path, got, want)
 		}
 	}
+	// So can it be behind the folder you are in, where only the Command Prompt looks.
+	old := c.opts.WorkDir
+	c.opts.WorkDir = dir + "/a"
+	for path, want := range map[string]bool{"clone/bin:a": false, "a:clone/bin": true, "a/.:clone/bin": false} {
+		c.env, c.pathEntries, c.cwdPath = map[string]string{"PATH": dir + "/" + strings.ReplaceAll(path, ":", ":"+dir+"/")}, nil, false
+		c.readSessionPath()
+		if got := c.pathVouched(); got != want {
+			t.Errorf("git in %s, from its folder: vouched for is %v, want %v", path, got, want)
+		}
+	}
+	c.opts.WorkDir = old
 	// Nor does a program of sch get a folder that would be two others.
 	if got := c.childPath([]string{dir + "/dev;v2", dir + "/a"}, nil, nil); len(got) != 1 || !strings.HasSuffix(got[0], "/a") || !c.omittedChildDirs[dir+"/dev;v2"] {
 		t.Errorf("handed on: %q", got)
diff --git a/internal/verify/shellpath.go b/internal/verify/shellpath.go
--- a/internal/verify/shellpath.go
+++ b/internal/verify/shellpath.go
@@ -481,7 +481,8 @@
 		}
 	}
 	for _, prog := range probe.PathPrograms() {
-		// A shell that passes over an entry takes the next copy.
+		// A shell that passes over an entry, or does not look first in the folder you
+		// are in, takes the next copy.
 		for i, more := 0, true; more; i++ {
 			var p string
 			var f trust.Peeked
@@ -491,7 +492,7 @@
 			if p == "" || c.pathEntries[i].project || c.omittedChildDirs[c.pathEntries[i].clean] || c.projectDir(filepath.Dir(f.Path)) {
 				return false
 			}
-			more = c.pathEntries[i].one
+			more = c.pathEntries[i].one || c.pathEntries[i].here
 		}
 	}
 	return !c.cwdPath

'@, $u)
$src = (Get-Location).Path
"in $src"
Copy-Item $src C:\old -Recurse
Remove-Item C:\old\.git -Recurse -Force -ErrorAction Ignore
python -B C:\lab\f\older.py C:\old C:\lab\f\older.patch; "older: $LASTEXITCODE"
if (Select-String -Quiet -SimpleMatch 'c.pathEntries[i].one || c.pathEntries[i].here' C:\old\internal\verify\shellpath.go) { "the older tree is not older"; exit 1 }
"newer has it: $(Select-String -Quiet -SimpleMatch 'c.pathEntries[i].one || c.pathEntries[i].here' internal\verify\shellpath.go)"
$env:CGO_ENABLED = '0'
mkdir C:\schold | Out-Null
Set-Location C:\old; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\schold\sch.exe ./cmd/sch; "older sch $LASTEXITCODE"
"######## the new test beside the older code"
Copy-Item "$src\internal\verify\onwindows_test.go" internal\verify\
go test -count=1 -run '^TestPathOfOneShell$' ./internal/verify 2>&1 | Out-Host
Set-Location $src
"######## and beside the newer"
go test -count=1 -v -run '^TestPathOfOneShell$' ./internal/verify 2>&1 | Out-Host
go test -count=1 -v -run '^TestStartsTheFileItself$' ./internal/probe 2>&1 | Out-Host
go build -o C:\lab\argv.exe C:\lab\f\argv.go
npm install -g --no-audit --no-fund --loglevel=error --prefix $HOME\programs pnpm@11.29.1 | Out-Host
python -m venv $HOME\newer
& $HOME\newer\Scripts\python.exe -m pip install -q pip==26.3.1
$env:PYTHONUTF8 = '1'
$usual = $env:PATH
$env:PATH = "$HOME\newer\Scripts;$HOME\programs;$usual"
C:\sch\sch.exe apply | Select-Object -Last 1
$env:PATH = $usual
"######## places $(Get-Date -Format HH:mm:ss)"
python -B C:\lab\f\places2.py 2>&1 | Out-Host
"######## all tests of verify $(Get-Date -Format HH:mm:ss)"
go test -count=1 -timeout 12m ./internal/verify 2>&1 | Select-Object -Last 25 | Out-Host
Get-Date -Format HH:mm:ss
exit 0
