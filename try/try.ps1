# sch apply while another program holds a file open, and files with entries for others.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force C:\lab | Out-Null
@'
import json, os, re, subprocess, sys, winreg, ctypes
from pathlib import Path
SCH = r"C:\sch\sch.exe"
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
def run(*cmd, cwd=HOME, **more):
    return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
def variables():
    out = {}
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
        i = 0
        while True:
            try: n, v, _ = winreg.EnumValue(k, i)
            except OSError: break
            i += 1
            if re.match(r"(?i)(npm|pnpm|cargo|poetry|composer)_", n): out[n] = v
    return out
def show(title, p, full=False):
    print(f"=== {title}: exit {p.returncode}")
    for l in (p.stdout + "\n--stderr--\n" + p.stderr).splitlines():
        if full or re.search(r"refused|note:|variable|checked|error|sch:", l) and not re.search(r"^(unchanged|created|replaced|removed|kept|would)", l): print("   ", l[:420])
    print("    variables:", {k: v for k, v in variables().items() if "AGE" in k.upper() or "PERIOD" in k.upper()}, flush=True)
npmrc = HOME / ".npmrc"
record = HOME / ".config/supply-chain-hardening"
start = variables()
print("== a file held open at the first apply")
npmrc.write_text("fund=false\n")
with open(npmrc) as f:
    show("first apply, .npmrc open", run(SCH, "apply"))
print("record:", [x.name for x in record.iterdir()] if record.exists() else None, "marker:", (HOME / ".sch-apply-pending").exists())
show("remove right after it", run(SCH, "remove"))
print("npmrc:", npmrc.read_text(), "vars as before:", variables() == start)
with open(npmrc) as f:
    show("first apply again, .npmrc open", run(SCH, "apply"))
show("apply again, closed", run(SCH, "apply"))
with open(npmrc) as f:
    show("a longer wait, .npmrc open", run(SCH, "apply", "--release-age-hours", "96"))
with open(npmrc) as f:
    show("a longer wait without variables, .npmrc open", run(SCH, "apply", "--release-age-hours", "96", "--env-layer=false"))
r = json.loads((record / "applied.json").read_text()) if (record / "applied.json").exists() else {}
print("record files:", [x.name for x in record.iterdir()], "variables in it:", list((r.get("variables") or {}).items())[:12])
print("== the record held open")
for name in [x for x in record.iterdir() if x.suffix == ".json"]:
    with open(name) as f:
        show(f"a longer wait, {name.name} open", run(SCH, "apply", "--release-age-hours", "96"))
        show(f"no variables, {name.name} open", run(SCH, "apply", "--env-layer=false"))
show("apply, nothing open", run(SCH, "apply"))
print("== settings on a share, and a file refused")
run("powershell", "-NoProfile", "-Command", "New-Item -ItemType Directory C:\\far | Out-Null; New-SmbShare -Name far -Path C:\\far -FullAccess Everyone | Out-Null")
show("remove", run(SCH, "remove"))
far = r"\\localhost\far"
npmrc.write_text("fund=false\n")
with open(npmrc) as f:
    show("APPDATA on a share, .npmrc open", run(SCH, "apply", APPDATA=far))
show("remove", run(SCH, "remove"))
show("APPDATA and LOCALAPPDATA on a share", run(SCH, "apply", APPDATA=far, LOCALAPPDATA=far))
show("remove", run(SCH, "remove"))
show("the same without variables", run(SCH, "apply", "--env-layer=false", APPDATA=far, LOCALAPPDATA=far))
show("remove", run(SCH, "remove"))
print("vars as before:", variables() == start)
print("== a file with an entry for others")
npmrc.write_text("fund=false\n")
print(run("icacls", str(npmrc), "/grant", "*S-1-5-32-545:M").stdout)
show("apply, .npmrc can be changed by Users", run(SCH, "apply"), True)
print(run("icacls", str(npmrc)).stdout)
run(SCH, "remove"); 
print(run("icacls", str(npmrc), "/reset").stdout)
print(run("icacls", str(npmrc), "/grant", "*S-1-5-32-545:R").stdout)
show("apply, .npmrc can be read by Users", run(SCH, "apply"))
print(run("icacls", str(npmrc)).stdout)
run(SCH, "remove"); run("icacls", str(npmrc), "/reset")
print("== the hint at the top of a drive")
vhd = r"C:\w.vhdx"
subprocess.run("diskpart", input=f'create vdisk file="{vhd}" maximum=300 type=expandable\nselect vdisk file="{vhd}"\nattach vdisk\ncreate partition primary\nassign letter=W\n', text=True, capture_output=True)
print(run("powershell", "-NoProfile", "-Command", "Format-Volume -DriveLetter W -FileSystem NTFS -Force -Confirm:$false").stderr[-300:])
print(run("icacls", "W:\\").stdout)
for d in ("W:\\", "W:\\c", "W:\\with space\\c"):
    os.makedirs(d, exist_ok=True)
    p = run(SCH, "apply", CARGO_HOME=d)
    text = p.stdout + p.stderr
    hints = sorted(set(re.findall(r'icacls "[^"]*"', text)))
    print(d, p.returncode, [l[:300] for l in text.splitlines() if "refused" in l][:3])
    for h in hints:
        c = run(env["COMSPEC"], "/d", "/s", "/c", '"' + h + '"') if False else subprocess.run(f'{env["COMSPEC"]} /d /c {h}', capture_output=True, text=True, env=env)
        s = run("powershell", "-NoProfile", "-Command", h)
        print("   ", h, "| cmd:", c.returncode, c.stdout.splitlines()[:1], c.stderr[:80], "| powershell:", s.returncode, s.stdout.splitlines()[:1], s.stderr[:80])
    run(SCH, "remove", CARGO_HOME=d)
print("== a drive letter for all of another drive")
os.makedirs(r"W:\mine\cargo", exist_ok=True)
me = env["USERNAME"]
print(run("icacls", r"W:\mine", "/inheritance:r", "/grant", f"{me}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F").stdout)
run("subst", "Q:", "W:\\")
p = run(SCH, "apply", CARGO_HOME=r"Q:\mine\cargo"); show("apply with CARGO_HOME on Q:", p)
print("config there:", os.path.exists(r"W:\mine\cargo\config.toml"))
p = run(SCH, "verify", "--json", CARGO_HOME=r"Q:\mine\cargo"); print([r for r in json.loads(p.stdout)["rows"] if "cargo" in r["protection"]][:2])
show("remove", run(SCH, "remove", CARGO_HOME=r"Q:\mine\cargo")); print("left there:", os.listdir(r"W:\mine\cargo"))
'@ | Set-Content -Encoding utf8 C:\lab\apply1.py
$env:PYTHONUTF8 = '1'
python -B C:\lab\apply1.py
exit 0
