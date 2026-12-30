$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
mkdir -Force C:\lab\f | Out-Null
$u = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText('C:\lab\f\system.py', @'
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


KEEP = ("npm lifecycle scripts blocked", "pnpm age gate", "go checksum verification")
bin_ = HOME / "repo/bin"
(HOME / "repo/.git").mkdir(parents=True, exist_ok=True)
bin_.mkdir(exist_ok=True)
gitdir = str(Path(shutil.which("git")).parent)
for name, folder in (("bash.exe", r"C:\Windows\System32"), ("git.exe", gitdir)):
    for f in bin_.iterdir():
        f.unlink()
    shutil.copy(r"C:\lab\argv.exe", bin_ / name)
    p = f"{bin_};" + env["PATH"]
    for cwd in (str(HOME), folder):
        ps = run("powershell", "-NoProfile", "-Command", f"(Get-Command {name}).Source", cwd=cwd, PATH=p).stdout.strip()
        for what, sch, path in (("without the project, newer", NEW, env["PATH"]), ("project first, older", OLD, p), ("project first, newer", NEW, p)):
            r = rows(sch, cwd=cwd, PATH=path)
            print(f"CASE [{name}] folder [{cwd}] {what}: PowerShell starts [{ps if path is p else '-'}] rows {[r[k][0] for k in KEEP]}")

mvn = shutil.which("mvn", path=env["PATH"])
if mvn:
    top = Path(mvn).resolve().parent.parent
    for name in ("plain", "a;b", "a b;c", "\u00e4 \u6f22", "R&D x"):
        link = HOME / "mvn" / name
        link.parent.mkdir(exist_ok=True)
        os.symlink(top, link, target_is_directory=True)
        out = subprocess.run(f'"{env["COMSPEC"]}" /d /s /c ""{link}\\bin\\mvn.cmd" --version"', env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
        print(f"CASE mvn.cmd by the Command Prompt in [{name}]:", out.returncode, repr(out.stdout[:60]), repr(out.stderr[:140]))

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
$src = (Get-Location).Path
$f = "$src\internal\verify\shellpath.go"
$t = [IO.File]::ReadAllText($f)
$n = $t.Replace('more = c.pathEntries[i].one', 'more = c.pathEntries[i].one || c.pathEntries[i].here')
"changed: $($t -ne $n)"
[IO.File]::WriteAllText($f, $n, $u)
Copy-Item C:\lab\f\zz_here_windows_test.go internal\verify\
go test -count=1 -v -run 'TestZZHere|TestPathOfOneShell|OnWindows|WorkingFolder' ./internal/verify 2>&1 | Select-String 'HERE|^---|^ok|FAIL' | Out-Host
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
mkdir C:\schold | Out-Null; Copy-Item C:\sch\sch.exe C:\schold\sch.exe
go build -o C:\lab\argv.exe C:\lab\f\argv.go
npm install -g --no-audit --no-fund --loglevel=error --prefix $HOME\programs pnpm@11.29.1 | Out-Host
python -m venv $HOME\newer
& $HOME\newer\Scripts\python.exe -m pip install -q pip==26.3.1
$env:PYTHONUTF8 = '1'
$usual = $env:PATH
$env:PATH = "$HOME\newer\Scripts;$HOME\programs;$usual"
C:\sch\sch.exe apply | Select-Object -Last 1
$env:PATH = $usual
python -B C:\lab\f\system.py 2>&1 | Out-Host
exit 0
