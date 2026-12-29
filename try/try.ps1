# sch in sessions with an unusual PATH, an npm prefix from the environment, and files with access entries of their own.
$ErrorActionPreference = 'Continue'
$utf8 = [Text.UTF8Encoding]::new($false)
New-Item -ItemType Directory -Force C:\t, C:\marks | Out-Null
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
	os.WriteFile(fmt.Sprintf(`C:\marks\%d.txt`, os.Getpid()), []byte(os.Getenv("USERNAME")+" started "+exe+" "+strings.Join(os.Args[1:], " ")), 0o666)
}
'@, $utf8)
go build -o C:\t\mark.exe C:\t\mark.go
icacls C:\t /grant 'Users:(OI)(CI)RX' /T | Out-Null
# One line of the program written another way, to compare.
Copy-Item internal\probe\scripts.go C:\t\scripts.go.txt
$s = [IO.File]::ReadAllText("$PWD\internal\probe\scripts.go")
$n = $s.Replace('add(strings.TrimPrefix(l, "npm_config_"), env[k])', 'add(strings.TrimPrefix(l, "npm_config_"), unix.Native(env[k]))').Replace('add("prefix", env["PREFIX"])', 'add("prefix", unix.Native(env["PREFIX"]))')
"changed: $($n -ne $s)"
[IO.File]::WriteAllText("$PWD\internal\probe\scripts.go", $n)
go build -o C:\sch\sch-other.exe ./cmd/sch
[IO.File]::WriteAllText("$PWD\internal\probe\scripts.go", $s)
# A second ordinary account makes a folder at the top of the drive.
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null; Add-LocalGroupMember -Group Users -Member second
$c = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
Start-Process cmd.exe -Credential $c -WorkingDirectory C:\ -Wait -ArgumentList '/d /c "mkdir C:\dev & copy C:\t\mark.exe C:\dev\node.exe"'
New-Item -ItemType Directory 'C:\dev;v2' | Out-Null
icacls 'C:\dev;v2' /inheritance:r /grant "$($env:USERNAME):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
"owner of C:\dev: $((Get-Acl C:\dev).Owner); of C:\dev;v2: $((Get-Acl -LiteralPath 'C:\dev;v2').Owner)"
icacls C:\dev
[IO.File]::WriteAllText("$PWD\zz.py", @'
import glob, json, os, re, shutil, subprocess, sys, time
from pathlib import Path
SCH, OTHER = r"C:\sch\sch.exe", r"C:\sch\sch-other.exe"
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
PIP, NPM = "pip native age gate", "npm lifecycle scripts blocked"
PS = env["SYSTEMROOT"] + r"\System32\WindowsPowerShell\v1.0\powershell.exe"
SYS = env["SYSTEMROOT"] + r"\System32"
def run(*cmd, cwd=HOME, **more):
    return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
def rows(sch=SCH, **more):
    t = time.time(); p = run(sch, "verify", "--json", **more)
    if not p.stdout.startswith("{"): print("NO ROWS", p.stdout[-500:], p.stderr[-500:]); return {}, 0
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]}, time.time() - t
def marks():
    out = sorted({open(f).read() for f in glob.glob(r"C:\marks\*.txt")})
    for f in glob.glob(r"C:\marks\*.txt"): os.remove(f)
    return out
newer, older = HOME / "newer", HOME / "older"
npm = shutil.which("npm"); nodedir = os.path.dirname(shutil.which("node"))
for cmd in ([sys.executable, "-m", "venv", str(newer)], [str(newer / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==26.3.1"], [sys.executable, "-m", "venv", str(older)], [str(older / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==25.0.1"],
  [npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(HOME / "programs"), "pnpm@11.29.1"], [npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", r"C:\tools\node", "npm@12"]):
    if (p := run(*cmd)).returncode: print("SETUP", cmd, p.stdout, p.stderr)
full = env["PATH"]
print("node", nodedir, "npm", npm, "entries of PATH", len(full.split(";")))

print("== a folder with ; in its name"); marks()
base = f"{HOME}\\programs;{nodedir};{SYS}"
q = '"C:\\dev;v2";' + base
for name, cmd in {"cmd": [env["COMSPEC"], "/d", "/c", "pnpm --version"], "powershell": [PS, "-NoProfile", "-Command", "pnpm --version"], "python": [sys.executable, "-c", "import shutil; print(shutil.which('node'))"]}.items():
    p = run(*cmd, PATH=q); print(name, p.stdout.split(), "marks", marks())
for name, path in {"plain, the folder of the second account": "C:\\dev;" + base, "in quotes": q}.items():
    for what in (["preflight"], ["verify"]):
        p = run(SCH, *what, PATH=path); print(name, what, "exit", p.returncode, "marks", marks())
run("cmd", "/c", "mklink", "/J", r"C:\t\join", r"C:\dev;v2"); p = run(SCH, "preflight", PATH="C:\\t\\join;" + base); print("through a junction, preflight, exit", p.returncode, "marks", marks())

print("== the npm of a folder that others can change, and a prefix from the environment")
off = [d for d in (r"C:\Program Files\nodejs",) if os.path.isdir(d)]
g = HOME / "g"; (g / "etc").mkdir(parents=True); (g / "etc/npmrc").write_text("ignore-scripts=true\n"); (HOME / ".npmrc").write_text("fund=false\n")
nodeonly = Path(r"C:\only"); nodeonly.mkdir(); shutil.copy(nodedir + r"\node.exe", nodeonly)
for d in off: os.rename(d, d + "-off")
path = rf"C:\tools\node;{nodeonly};{SYS}"
print(subprocess.run(["icacls", r"C:\tools\node"], capture_output=True, text=True).stdout)
for var, val in (("NPM_CONFIG_PREFIX", str(g)), ("PREFIX", str(g)), ("NPM_CONFIG_GLOBALCONFIG", str(g / "etc/npmrc"))):
    more = {"PATH": path, var: val}
    asked = lambda: run(env["COMSPEC"], "/d", "/c", "npm --version & npm config get globalconfig & npm config get ignore-scripts", **more).stdout.split()
    print(var, "npm says before:", asked())
    for sch in (SCH, OTHER):
        p = run(sch, "preflight", **more); print("  ", sch, "preflight exit", p.returncode, [l for l in p.stdout.splitlines() if "install scripts" in l])
    for sch in (SCH, OTHER):
        p = run(sch, "apply", **more); print("  ", sch, "apply exit", p.returncode, "npm says after:", asked(), [l for l in (HOME / ".npmrc").read_text().splitlines() if "script" in l])
        r, _ = rows(sch, **more); print("     verify:", r.get(NPM))
        run(sch, "remove", **more)
for d in off: os.rename(d + "-off", d)
(HOME / ".npmrc").unlink(missing_ok=True)

print("== ordinary PATHs")
good, old = str(newer / "Scripts"), str(older / "Scripts")
p = run(SCH, "apply", PATH=good + ";" + base); print("apply", p.returncode, p.stdout[-200:])
print("sessions have these variables:", [k for k in env if "RELEASE" in k])
def differ(name, path, against):
    r, took = rows(PATH=path)
    d = {n: (against[n]["status"], x["status"], x["detail"][:420]) for n, x in r.items() if n in against and (x["status"], x["detail"]) != (against[n]["status"], against[n]["detail"])}
    print(f"-- {name}: {took:.1f}s, {len(path.split(';'))} entries, {len(d)} rows differ")
    for n, x in d.items(): print("    ", n, x)
    return r
long = good + ";" + full
ref, took = rows(PATH=long); print(f"reference {took:.1f}s", {n: r["status"] for n, r in ref.items()})
for name, path in {"again": long, "; at the end": long + ";", "two ;": long.replace(";", ";;"), "empty quotes at the end": long + ';""', "a quote at the end": long + '"', "double backslashes": long.replace("\\", "\\\\"), "a backslash behind each": ";".join(d.rstrip("\\") + "\\" for d in long.split(";")),
  "all in quotes": ";".join('"' + d + '"' for d in long.split(";") if d), "a space behind each ;": long.replace(";", "; "), "one more in quotes, without tools": '"C:\\Program Files\\Some Tool";' + long,
  "a quote without its pair in front": 'C:\\Program Files\\Some Tool";' + long, "300 more": ";".join(f"C:\\none\\{i}" for i in range(300)) + ";" + long, "300 more in quotes": ";".join(f'"C:\\none\\{i}"' for i in range(300)) + ";" + long,
  "300 times the same in quotes": ";".join([f'"{good}"'] * 300) + ";" + long}.items(): differ(name, path, ref)

print("== a quote without its pair, and two Pythons")
two = f"{good};{old};{base}"
for name, path in {"no quote": two, "one quote in front": 'C:\\none";' + two, "one quote in front, the tool in front of it": f'{good};C:\\none";{old};{base}'}.items():
    cmd = run(env["COMSPEC"], "/d", "/c", "python -m pip --version", PATH=path).stdout.split()[1:2]
    ps = run(PS, "-NoProfile", "-Command", "python -m pip --version", PATH=path).stdout.split()[1:2]
    r, _ = rows(PATH=path); print(name, "cmd", cmd, "powershell", ps, "verify", r[PIP]["status"], r[PIP]["detail"][:500])

print("== git from a project behind one in quotes")
clone = HOME / "clone"; (clone / ".git").mkdir(parents=True); (clone / "bin").mkdir(); shutil.copy(r"C:\t\mark.exe", clone / "bin/git.exe")
git = r"C:\Program Files\Git\cmd"
for name, path in {"plain": f"{git};{clone}\\bin;{good};{base}", "project first": f"{clone}\\bin;{git};{good};{base}", "in quotes": f'"{git}";{clone}\\bin;{good};{base}'}.items():
    ps = run(PS, "-NoProfile", "-Command", "(Get-Command git).Source", PATH=path).stdout.strip()
    r, _ = rows(PATH=path); print(name, "| powershell starts", ps, "|", {n: x["status"] for n, x in r.items() if x["status"] != "N/A"}); marks()

print("== files with entries of their own")
run(SCH, "remove", PATH=good + ";" + base)
rc = HOME / ".npmrc"; rc.write_text("fund=false\n//registry.npmjs.org/:_authToken=0123\n")
cargo = HOME / ".cargo/config.toml"; cargo.parent.mkdir(exist_ok=True); cargo.write_text("[net]\nretry = 3\n") if not cargo.exists() else None
for who, right in (("*S-1-5-32-545", "M"), ("*S-1-5-32-545", "RX")):
    for f in (rc, cargo): subprocess.run(["icacls", str(f), "/grant", f"{who}:{right}"], capture_output=True)
    for how in ("preflight", "apply"):
        p = run(SCH, how, PATH=good + ";" + base); print(right, how, "exit", p.returncode, [l for l in (p.stdout + p.stderr).splitlines() if "npmrc" in l or "config.toml" in l or "refused" in l][:8])
    print(subprocess.run(["icacls", str(rc)], capture_output=True, text=True).stdout, subprocess.run(["icacls", str(cargo)], capture_output=True, text=True).stdout, rc.read_text()[:300])
    p = run(SCH, "remove", PATH=good + ";" + base); print("remove", p.returncode); print(subprocess.run(["icacls", str(rc)], capture_output=True, text=True).stdout)
'@, $utf8)
python zz.py
exit 0
