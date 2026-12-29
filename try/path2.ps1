# More ways to write entries of PATH, with sch as it is and with an earlier rule in one function; then files with entries for others.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force C:\lab | Out-Null
$f = "$PWD\internal\probe\platform_windows.go"
$text = [IO.File]::ReadAllText($f)
$rule = @'
func Unseen(path string, err error) bool {
	switch {
	case err == nil, errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ENXIO):
		return false
	case errors.Is(err, unix.EACCES):
		name, err := windows.UTF16PtrFromString(unix.Native(path))
		if err != nil || within(strings.ToLower(path), strings.ToLower(programFolder())+"/windowsapps") {
			return false
		}
		_, err = windows.GetFileAttributes(name)
		return err == nil
	}
	return true
}

'@ -replace "`r", ''
$start = $text.IndexOf('func Unseen('); $end = $text.IndexOf('func besideProgram(')
[IO.File]::WriteAllText($f, $text.Substring(0, $start) + $rule + $text.Substring($end))
$env:CGO_ENABLED = '0'
go build -o C:\lab\earlier.exe ./cmd/sch; "built: $LASTEXITCODE"
[IO.File]::WriteAllText($f, $text)
@'
import json, os, re, shutil, subprocess, sys
from pathlib import Path
SCH, EARLIER = r"C:\sch\sch.exe", r"C:\lab\earlier.exe"
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
PIP = "pip native age gate"
def run(*cmd, cwd=HOME, **more):
    return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
def rows(exe=SCH, cwd=HOME, **more):
    p = run(exe, "verify", "--json", cwd=cwd, **more)
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]} if p.stdout.startswith("{") else {PIP: {"status": "?", "detail": p.stdout + p.stderr}}
newer, older = HOME / "newer", HOME / "older"
for d, v in ((newer, "26.3.1"), (older, "25.0.1")):
    run(sys.executable, "-m", "venv", str(d)); run(str(d / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==" + v)
system = str(Path(env["SYSTEMROOT"]) / "System32")
ps5 = system + r"\WindowsPowerShell\v1.0\powershell.exe"
p = run(SCH, "apply"); print("apply", p.returncode)
def ver(p):
    m = re.search(r"pip (\d+\.\d+(\.\d+)?)", p.stdout); return m.group(1) if m else "-"
def show(name, path, cwd=HOME, tool="python -m pip"):
    a = ver(run(env["COMSPEC"], "/d", "/c", tool + " --version", PATH=path, cwd=cwd))
    b = ver(run(ps5, "-NoProfile", "-Command", tool + " --version", PATH=path, cwd=cwd))
    r, e = rows(PATH=path, cwd=cwd)[PIP], rows(EARLIER, PATH=path, cwd=cwd)[PIP]
    bad = r["status"] == "OK" and "25.0.1" in (a, b)
    print(("!!BAD " if bad else "      ") + f"{name:40} cmd={a:7} powershell={b:7} verify={r['status']:5} with the earlier rule={e['status']:5} | {r['detail'][:200]} | {e['detail'][:120]}", flush=True)
good, old = str(newer / "Scripts"), str(older / "Scripts")
show('"%OLDER%"\\Scripts first', f'"{older}"\\Scripts;{good};{system}')
show('"C:\\Users"\\...\\older first', f'"{old[:8]}"{old[8:]};{good};{system}')
show('C:\\...\\"older"\\Scripts first', f'{HOME}\\"older"\\Scripts;{good};{system}')
show('"%NEWER%"\\Scripts, then old', f'"{newer}"\\Scripts;{old};{system}')
show('quoted twice, then old', f'"{good}";"{good}";{old};{system}')
show('a space behind, then old', f'{good} ;{old};{system}')
show('all quoted, in the folder itself', f'"{good}";{old};{system}', cwd=good)
show('control: older plain first', f'{old};{good};{system}')
show('control: newer plain first', f'{good};{old};{system}')
print("== as a person types it")
def typed(*lines):
    bat = Path(r"C:\lab\typed.cmd"); bat.write_text("@echo off\r\n" + "\r\n".join(lines) + "\r\npython -m pip --version\r\npowershell -NoProfile -Command \"python -m pip --version\"\r\n" + SCH + " verify --json > C:\\lab\\typed.json\r\n")
    p = run(env["COMSPEC"], "/d", "/c", str(bat), PATH=f"{old};{system};{system}\\WindowsPowerShell\\v1.0")
    r = {r["protection"]: r for r in json.loads(Path(r"C:\lab\typed.json").read_text("utf-8"))["rows"]}[PIP]
    print(lines, re.findall(r"pip (\S+)", p.stdout), r["status"], r["detail"][:160])
typed(f"set PATH={good} ;%PATH%")
typed(f'set PATH="{good}";%PATH%')
typed(f'set PATH="{good}";%PATH%', f'set PATH="{good}";%PATH%')
typed(f"set NEWER={newer}", 'set PATH="%NEWER%"\\Scripts;%PATH%')
typed(f"set OLDER={older}", f"set PATH={good};%PATH%", 'set PATH="%OLDER%"\\Scripts;%PATH%')
print("== only pip in the folder in quotes")
only = HOME / "onlypip"; only.mkdir(); shutil.copy(older / "Scripts/pip.exe", only / "pip.exe")
show("pip there, python after it", f'"{only}";{good};{system}', tool="pip")
show("twice", f'"{newer}\\none";"{only}";"{only}";{good};{system}', tool="pip")
print("== apply beside an older uv")
run(str(older / "Scripts/python.exe"), "-m", "pip", "install", "-q", "uv==0.9.16")
uvtoml = Path(env["APPDATA"]) / "uv/uv.toml"
def pick(path):
    run(SCH, "remove"); p = run(SCH, "apply", PATH=path)
    line = [l for l in uvtoml.read_text().splitlines() if l.startswith("exclude-newer")] if uvtoml.exists() else None
    u = run(env["COMSPEC"], "/d", "/c", "uv pip compile --help > nul && echo x> C:\\lab\\r.in && uv pip compile C:\\lab\\r.in", PATH=path)
    print(p.returncode, line, "| uv from the Command Prompt:", (u.stdout + u.stderr).strip()[:200].replace("\n", " "))
for path in (f"{old};{system}", f'"{old}";{system}', f'"{older}"\\Scripts;{system}', f"{old} ;{system}"):
    print(repr(path)); pick(path)
run(SCH, "remove")
print("== files with an entry for others, in the usual home folder")
me = env["USERNAME"]
files = {".npmrc": "fund=false\n", ".yarnrc.yml": "enableTelemetry: false\n", ".cargo\\config.toml": "[net]\nretry = 3\n", "AppData\\Roaming\\pip\\pip.ini": "[global]\ntimeout = 60\n",
         "AppData\\Roaming\\go\\env": "GOFLAGS=-v\n", ".gemrc": "verbose: true\n", "AppData\\Roaming\\pypoetry\\config.toml": "[virtualenvs]\nin-project = true\n", ".m2\\settings.xml": "<settings/>\n"}
def one(home, more):
    for name, text in files.items():
        f = Path(home, name); keep = f.read_bytes() if f.exists() else None
        f.parent.mkdir(parents=True, exist_ok=True); f.write_text(text)
        run("icacls", str(f), "/grant", "*S-1-5-32-545:M")
        p = run(SCH, "apply", **more)
        line = [l[:230] for l in p.stdout.splitlines() if str(f) in l]
        after = "Users" in run("icacls", str(f)).stdout.replace("C:\\Users", "").replace("W:\\Users", "")
        print(f"{name}: exit {p.returncode}; Users still in its list: {after}; {line[:2]}")
        run(SCH, "remove", **more)
        if keep is None: f.unlink(missing_ok=True)
        else: f.write_bytes(keep); run("icacls", str(f), "/reset")
one(HOME, {})
print("== the commands of the documentation on a second drive")
vhd = r"C:\w.vhdx"
subprocess.run("diskpart", input=f'create vdisk file="{vhd}" maximum=300 type=expandable\nselect vdisk file="{vhd}"\nattach vdisk\ncreate partition primary\nassign letter=W\n', text=True, capture_output=True)
run("powershell", "-NoProfile", "-Command", "Format-Volume -DriveLetter W -FileSystem NTFS -Force -Confirm:$false")
home = Path(r"W:\Users") / me
for d in ("AppData/Roaming", "AppData/Local/Temp"): (home / d).mkdir(parents=True)
(home / ".npmrc").write_text("fund=false\n"); run("icacls", str(home / ".npmrc"), "/grant", "*S-1-5-32-545:M")
there = {"USERPROFILE": str(home), "APPDATA": str(home / "AppData/Roaming"), "LOCALAPPDATA": str(home / "AppData/Local"), "TEMP": str(home / "AppData/Local/Temp"), "TMP": str(home / "AppData/Local/Temp"), "HOMEDRIVE": "W:", "HOMEPATH": f"\\Users\\{me}"}
p = run(SCH, "apply", **there); print("before the commands:", p.returncode, [l[:260] for l in p.stdout.splitlines() if "refused" in l][:2])
doc = f"""icacls W:\\Users\\{me} /inheritance:r /grant '{me}:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
icacls W:\\Users /inheritance:d
icacls W:\\Users /remove:g '*S-1-5-11' '*S-1-5-32-545'
icacls W:\\Users /grant '*S-1-5-32-545:(OI)(CI)RX'
"""
print(run("powershell", "-NoProfile", "-Command", doc).stdout[-900:])
print(run("icacls", str(home / ".npmrc")).stdout)
p = run(SCH, "apply", **there); print("after them:", p.returncode, [l[:300] for l in p.stdout.splitlines() if "refused" in l or ".npmrc" in l][:4])
print(run("icacls", str(home / ".npmrc")).stdout)
run(SCH, "remove", **there)
print("== the hint for a volume in a folder")
os.makedirs(r"C:\mounted")
run("icacls", r"C:\mounted", "/inheritance:r", "/grant", f"{me}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
run("powershell", "-NoProfile", "-Command", r"$p = Get-Partition -DriveLetter W; Add-PartitionAccessPath -DiskNumber $p.DiskNumber -PartitionNumber $p.PartitionNumber -AccessPath C:\mounted")
p = run(SCH, "apply", CARGO_HOME=r"C:\mounted"); text = p.stdout + p.stderr
print(p.returncode, [l[:300] for l in text.splitlines() if "refused" in l][:2])
for h in sorted(set(re.findall(r'icacls "[^"]*"', text))):
    c = subprocess.run(f'{env["COMSPEC"]} /d /c {h}', capture_output=True, text=True, env=env); s = run("powershell", "-NoProfile", "-Command", h)
    print("   ", h, "| cmd:", c.returncode, (c.stdout + c.stderr)[:120], "| powershell:", s.returncode, (s.stdout + s.stderr)[:120])
'@ | Set-Content -Encoding utf8 C:\lab\path2.py
$env:PYTHONUTF8 = '1'
python -B C:\lab\path2.py
exit 0
