import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

SCH = r"C:\sch\sch.exe"
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|LOCALAPPDATA|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}


def run(*cmd, cwd=None, **more):
    p = subprocess.run(cmd, cwd=cwd or "C:\\away", env={k: v for k, v in {**env, **more}.items() if v is not None}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    return p.returncode, (p.stdout + p.stderr).strip()


def ps(text):
    print("PS", text, run("powershell", "-NoProfile", "-Command", text, PSMODULEPATH=None))


def verify(title, cwd=None, pick=("bundler",), **more):
    code, out = run(SCH, "verify", "--json", cwd=cwd, **more)
    print("\n###", title, code)
    try:
        d = json.loads(out)
    except ValueError:
        print(out[:1500])
        return
    print("  files:", [f["path"] for f in d.get("project_files") or []])
    print("  sources:", [(s.get("path"), s.get("kind"), s.get("line")) for s in d.get("project_sources") or []])
    for r in d["rows"]:
        if any(p in r["protection"] for p in pick):
            print("  ", r["status"], r["protection"], "|", r.get("detail") or r)


os.makedirs(r"C:\away")
print(run("cmd", "/c", "gem", "install", "bundler", "-v", "4.1.4", "--no-document"))
print(run("cmd", "/c", "ruby --version & gem --version & bundle --version"))
print("===== 1. case")
print(run(SCH, "apply")[0])
proj = HOME / "src" / "proj"
os.makedirs(proj)
verify("usual case", cwd=str(proj))
verify("lower case", cwd=str(proj).lower())
code, out = run(SCH, "verify", cwd=str(proj).lower())
print("\n".join(l for l in out.splitlines() if "project" in l.lower() or "npmrc" in l)[:3000])
for shell in ("powershell", "pwsh"):
    low = str(proj).lower()
    print(shell, run(shell, "-NoProfile", "-Command", f"Set-Location {low}; cmd /c cd; $j = & {SCH} verify --json | ConvertFrom-Json; $j.project_files | ForEach-Object path"))
print("cmd", run("cmd", "/c", f"cd /d {str(proj).lower()} & cd & {SCH} verify --json | findstr /c:npmrc"))

print("===== 2. home drive")
os.makedirs(r"C:\shared\company")
print(run("icacls", r"C:\shared", "/inheritance:r", "/grant:r", f"{env['USERNAME']}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"))
ps(r"New-SmbShare -Name shared -Path C:\shared -FullAccess Everyone | Out-Null")
print(run("net", "use", "Z:", r"\\localhost\shared"))
company = dict(HOMEDRIVE="Z:", HOMEPATH=r"\company")
usual = dict(HOMEDRIVE=str(HOME)[:2], HOMEPATH=str(HOME)[2:])
for name, more in (("usual", usual), ("company", company)):
    print("--", name)
    print(run("ruby", "-e", "puts ENV['HOME'], Dir.home, Gem.user_home, Gem::ConfigFile.new([]).config_file_name", **more))
    print(run("cmd", "/c", "bundle config list", **more))
    print(run("cmd", "/c", "bundle config get cooldown", **more))
    verify(name, pick=("bundler", "env ", "npm age"), **more)
print(run(SCH, "remove", **company)[0])
code, out = run(SCH, "apply", **company)
print("apply in the company's session", code, [l for l in out.splitlines() if "bundle" in l or "gemrc" in l or "HOME" in l or "Ruby" in l])
print(run("cmd", "/c", "bundle config get cooldown", **company))
os.makedirs(r"Z:\company\.bundle")
Path(r"Z:\company\.bundle\config").write_text('---\nBUNDLE_COOLDOWN: "0"\n')
print(run("cmd", "/c", "bundle config get cooldown", **company))
verify("company, with a config there", **company)
print(run(SCH, "remove", **company)[0])

print("===== 3. a share that is away")
os.makedirs(r"Z:\home")
print(run(SCH, "apply", HOME=r"Z:\home", CARGO_HOME=r"Z:\cargo")[0], os.listdir("Z:\\"))
record = HOME / ".config/supply-chain-hardening/record.json"
files = lambda: sorted(f for f in json.loads(record.read_text())["files"] if f.startswith("/Z/")) if record.exists() else None
print("record", files())
print(run("net", "use", "Z:", "/delete", "/y"))
code, out = run(SCH, "apply")
print("apply without the drive and the variables", code, "\n".join(out.splitlines()[-6:]))
print("record", files())
code, out = run(SCH, "apply", HOME=r"Z:\home", CARGO_HOME=r"Z:\cargo")
print("apply without the drive, with the variables", code, "\n".join(out.splitlines()[-6:]))
print("record", files())
print(run("net", "use", "Z:", r"\\localhost\shared"))
ps("Stop-Service LanmanServer -Force; Get-Service LanmanServer | Out-String")
t = time.time()
code, out = run(SCH, "remove")
print("remove while the server is off", code, time.time() - t, "\n".join(l for l in out.splitlines() if "Z:" in l or l.startswith("sch:")))
print("record", files())
code, out = run(SCH, "apply")
print("apply while the server is off", code, "\n".join(out.splitlines()[-6:]))
print("record", files())
ps("Start-Service LanmanServer; Get-SmbShare | Out-String")
print(run("net", "use", "Z:", "/delete", "/y"), run("net", "use", "Z:", r"\\localhost\shared"))
code, out = run(SCH, "remove")
print("remove", code, "\n".join(out.splitlines()[-4:]))
print([os.path.join(a, f) for a, _, fs in os.walk("Z:\\") for f in fs])
