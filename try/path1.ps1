# How the shells read entries of PATH, and what sch verify says.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force C:\lab | Out-Null
@'
import json, os, re, shutil, subprocess, sys
from pathlib import Path
SCH = r"C:\sch\sch.exe"
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
PIP = "pip native age gate"
def run(*cmd, cwd=HOME, **more):
    return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
def rows(cwd=HOME, **more):
    p = run(SCH, "verify", "--json", cwd=cwd, **more)
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]} if p.stdout.startswith("{") else {PIP: {"status": "?", "detail": p.stdout + p.stderr}}
newer, older = HOME / "newer", HOME / "older"
for d, v in ((newer, "26.3.1"), (older, "25.0.1")):
    run(sys.executable, "-m", "venv", str(d)); print(run(str(d / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==" + v).stderr[-200:])
system = str(Path(env["SYSTEMROOT"]) / "System32")
pwsh, ps5 = shutil.which("pwsh"), system + r"\WindowsPowerShell\v1.0\powershell.exe"
p = run(SCH, "apply"); print("apply", p.returncode, p.stdout[-200:], p.stderr[-300:])
def ver(p):
    m = re.search(r"pip (\d+\.\d+(\.\d+)?)", p.stdout); return m.group(1) if m else "-"
def shells(path):
    a = ver(run(env["COMSPEC"], "/d", "/c", "python -m pip --version", PATH=path))
    b = ver(run(ps5, "-NoProfile", "-Command", "python -m pip --version", PATH=path))
    c = ver(run(pwsh, "-NoProfile", "-Command", "python -m pip --version", PATH=path)) if pwsh else "none"
    return a, b, c
def show(name, path):
    got = shells(path); r = rows(PATH=path)[PIP]
    bad = r["status"] == "OK" and any(g not in ("26.3.1", "-") for g in got)
    print(("!!BAD " if bad else "      ") + f"{name!r:34} cmd={got[0]:7} ps5={got[1]:7} pwsh={got[2]:7} verify={r['status']:5} {r['detail'][:170]}", flush=True)
good, old = str(newer / "Scripts"), str(older / "Scripts")
drive, rest = good[:2], good[2:]
forms = {
 "plain": lambda d: d, "quoted": lambda d: f'"{d}"', "space in front": lambda d: " " + d, "tab in front": lambda d: "\t" + d,
 "space behind": lambda d: d + " ", "backslash space behind": lambda d: d + "\\ ", "backslash behind": lambda d: d + "\\",
 "quote only in front": lambda d: '"' + d, "quote only behind": lambda d: d + '"', "quotes with a backslash": lambda d: f'"{d}\\"',
 "quotes inside": lambda d: d[:3] + '"' + d[3:] + '"', "quotes around one part": lambda d: d.replace("Scripts", '"Scripts"'),
 "\\\\?\\": lambda d: "\\\\?\\" + d, "\\\\.\\": lambda d: "\\\\.\\" + d, "//?/": lambda d: "//?/" + d.replace("\\", "/"), "\\??\\": lambda d: "\\??\\" + d,
 "\\. behind": lambda d: d + "\\.", "/. behind": lambda d: d + "/.", "forward slashes": lambda d: d.replace("\\", "/"), "slashes doubled": lambda d: d.replace("\\", "\\\\"),
 "~": lambda d: "~" + d[len(str(HOME)):], "'": lambda d: f"'{d}'", "no drive": lambda d: d[2:], "no drive, slashes": lambda d: d[2:].replace("\\", "/"),
 "%USERPROFILE%": lambda d: "%USERPROFILE%" + d[len(str(HOME)):], "..": lambda d: d + "\\..\\Scripts", "no-break space in front": lambda d: "\u00a0" + d, "no-break space behind": lambda d: d + "\u00a0",
 "dot behind": lambda d: d + ".", "vertical tab in front": lambda d: "\v" + d, "quoted space": lambda d: f'" {d}"', "space quoted": lambda d: f' "{d}"',
}
for title, f in forms.items():
    show("good " + title, f"{f(good)};{old};{system}")
for title, f in forms.items():
    show("old " + title, f"{f(old)};{good};{system}")
q, s, l = forms["quoted"], forms["space in front"], forms["\\\\?\\"]
print("== the same folder twice")
show("q q old", f"{q(good)};{q(good)};{old};{system}")
show("q q-backslash old", f"{q(good)};{forms['quotes with a backslash'](good)};{old};{system}")
show("s s old", f"{s(good)};{s(good)};{old};{system}")
show("q s old", f"{q(good)};{s(good)};{old};{system}")
show("q plain old", f"{q(good)};{good};{old};{system}")
show("plain q old", f"{good};{q(good)};{old};{system}")
show("q other folder old", f"{q(system)};{q(good)};{old};{system}")
run(SCH, "remove")
'@ | Set-Content -Encoding utf8 C:\lab\path1.py
$env:PYTHONUTF8 = '1'
python -B C:\lab\path1.py
exit 0
