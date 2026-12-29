# Three small changes tried out, and two more questions about PATH and access lists.
$ErrorActionPreference = 'Continue'
$utf8 = [Text.UTF8Encoding]::new($false)
function edit($file, $from, $to) {
  $p = "$PWD\$file"; $s = [IO.File]::ReadAllText($p); $n = $s.Replace($from, $to)
  "$file changed: $($n -cne $s)"; [IO.File]::WriteAllText($p, $n, $utf8)
}
edit internal\probe\scripts.go 'add(strings.TrimPrefix(l, "npm_config_"), env[k])' 'add(strings.TrimPrefix(l, "npm_config_"), unix.Native(env[k]))'
edit internal\probe\scripts.go 'add("prefix", env["PREFIX"])' 'add("prefix", unix.Native(env["PREFIX"]))'
edit internal\probe\probe.go 'if strings.Contains(h.HostPath(), ":") {' 'if strings.Contains(h.HostPath(), ":") || onWindows && strings.Contains(h.HostPath(), ";") {'
edit internal\verify\shellpath.go 'strings.Contains(f.HostPath, ":") {' 'strings.Contains(f.HostPath, ":") || goosWindows && strings.Contains(f.HostPath, ";") {'
edit internal\probe\platform_windows.go 'add(e, len(entries) > 1)' 'add(e, len(entries) > 1 && !quoted)'
go build -o C:\sch\sch-changed.exe ./cmd/sch; "build $LASTEXITCODE"
go test -count=1 -run 'Env|Path|Global|OneShell|Npm|Script|Child' ./internal/probe ./internal/verify 2>&1 | Select-Object -Last 25
git checkout -q -- internal
New-Item -ItemType Directory -Force C:\t, C:\marks, C:\only | Out-Null
icacls C:\marks /grant '*S-1-1-0:(OI)(CI)M' | Out-Null
[IO.File]::WriteAllText('C:\t\mark.go', @'
package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	exe, _ := os.Executable()
	os.WriteFile(fmt.Sprintf(`C:\marks\%d.txt`, os.Getpid()), []byte("started "+exe+" "+strings.Join(os.Args[1:], " ")), 0o666)
}
'@, $utf8)
go build -o C:\t\mark.exe C:\t\mark.go
icacls C:\t /grant 'Users:(OI)(CI)RX' /T | Out-Null
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null; Add-LocalGroupMember -Group Users -Member second
$c = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
Start-Process cmd.exe -Credential $c -WorkingDirectory C:\ -Wait -ArgumentList '/d /c "mkdir C:\dev & copy C:\t\mark.exe C:\dev\node.exe"'
New-Item -ItemType Directory 'C:\dev;v2' | Out-Null
foreach ($d in 'C:\dev;v2', 'C:\only') { icacls $d /inheritance:r /grant "$($env:USERNAME):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null }
[IO.File]::WriteAllText("$PWD\zz.py", @'
import glob, json, os, re, shutil, subprocess, sys
from pathlib import Path
NOW, CHANGED = r"C:\sch\sch.exe", r"C:\sch\sch-changed.exe"
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
PIP, NPM = "pip native age gate", "npm lifecycle scripts blocked"
SYS = env["SYSTEMROOT"] + r"\System32"; PS = SYS + r"\WindowsPowerShell\v1.0\powershell.exe"
def run(*cmd, cwd=HOME, **more):
    return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
def rows(sch=NOW, **more):
    p = run(sch, "verify", "--json", **more)
    if not p.stdout.startswith("{"): print("NO ROWS", p.stdout[-500:], p.stderr[-500:]); return {}
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]}
def marks():
    out = sorted({open(f).read() for f in glob.glob(r"C:\marks\*")})
    for f in glob.glob(r"C:\marks\*"): os.remove(f)
    return out
newer, older = HOME / "newer", HOME / "older"
npm = shutil.which("npm"); nodedir = os.path.dirname(shutil.which("node"))
for cmd in ([sys.executable, "-m", "venv", str(newer)], [str(newer / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==26.3.1"], [sys.executable, "-m", "venv", str(older)], [str(older / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==25.0.1"],
  [npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(HOME / "programs"), "pnpm@11.29.1"], [npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", r"C:\tools\node", "npm@12"]):
    if (p := run(*cmd)).returncode: print("SETUP", cmd, p.stdout, p.stderr)
full = env["PATH"]
shutil.copy(nodedir + r"\node.exe", r"C:\only"); os.rename(nodedir, nodedir + "-off")
print("== a folder with a semicolon in its name"); marks()
q = rf'"C:\dev;v2";{HOME}\programs;C:\only;{SYS}'
for sch in (NOW, CHANGED):
    for what in ("preflight", "verify"): p = run(sch, what, PATH=q); print(sch, what, "exit", p.returncode, "marks", marks())
print("== a prefix from the environment")
g = HOME / "g"; (g / "etc").mkdir(parents=True); (g / "etc/npmrc").write_text("ignore-scripts=true\n")
more = {"PATH": rf"C:\tools\node;C:\only;{SYS}", "NPM_CONFIG_PREFIX": str(g)}
for sch in (NOW, CHANGED):
    p = run(sch, "apply", **more); print(sch, "apply exit", p.returncode, "npm says ignore-scripts =", run(env["COMSPEC"], "/d", "/c", "npm config get ignore-scripts", **more).stdout.split()); run(sch, "remove", **more)
os.rename(nodedir + "-off", nodedir)
print("== a quote without its pair")
good, old = str(newer / "Scripts"), str(older / "Scripts")
print("apply", run(NOW, "apply", PATH=good + ";" + full).returncode)
long = good + ";" + full; stray = 'C:\\Program Files\\Some Tool";' + long
for sch in (NOW, CHANGED):
    ref, r = rows(sch, PATH=long), rows(sch, PATH=stray)
    print(sch, {n: (ref.get(n, {}).get("status"), x["status"], x["detail"][:150]) for n, x in r.items() if x["status"] != ref.get(n, {}).get("status")})
    for name, path in {"two Pythons behind it": 'C:\\none";' + f"{good};{old};{nodedir};{SYS}", "the first in quotes": f'"{good}";{old};{nodedir};{SYS}'}.items(): x = rows(sch, PATH=path)[PIP]; print("     ", name, x["status"], x["detail"][:200])
print("== a program of a project behind a folder in quotes")
clone = HOME / "clone"; (clone / ".git").mkdir(parents=True); (clone / "bin").mkdir(); shutil.copy(r"C:\t\mark.exe", clone / "bin/git.exe")
vcs = r"C:\Program Files\Git\cmd"
for name, path in {"plain": f"{vcs};{clone}\\bin;{good};{nodedir};{SYS}", "project first": f"{clone}\\bin;{vcs};{good};{nodedir};{SYS}", "in quotes": f'"{vcs}";{clone}\\bin;{good};{nodedir};{SYS}'}.items():
    p = run(PS, "-NoProfile", "-Command", "Split-Path (Get-Command git).Source", PATH=path).stdout.strip()
    r = rows(PATH=path); print(name, "- powershell takes the one in", p, {n: x["status"] for n, x in r.items() if n in (PIP, NPM)}, r[NPM]["detail"][:160]); marks()
print("== a settings file that others can change")
run(NOW, "remove", PATH=good + ";" + full)
rc = HOME / ".npmrc"; rc.write_text("fund=false\n//registry.npmjs.org/:_authToken=0123\n")
subprocess.run(["icacls", str(rc), "/grant", "*S-1-5-32-545:M"], capture_output=True)
for how in ("preflight", "apply"):
    p = run(NOW, how, PATH=good + ";" + full); print(how, "exit", p.returncode, [l for l in (p.stdout + p.stderr).splitlines() if ".npmrc" in l or "refused  " in l][:6])
print(subprocess.run(["icacls", str(rc)], capture_output=True, text=True).stdout, [l for l in rc.read_text().splitlines() if "fund" in l or "Token" in l])
p = run(NOW, "remove", PATH=good + ";" + full); print("remove", p.returncode); print(subprocess.run(["icacls", str(rc)], capture_output=True, text=True).stdout, rc.read_text())
'@, $utf8)
python zz.py
exit 0
