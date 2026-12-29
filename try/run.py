import json
import os
import re
import subprocess
from pathlib import Path

SCH = r"C:\sch\sch.exe"
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}


def run(*cmd, cwd=None, **more):
    p = subprocess.run(cmd, cwd=cwd or "C:\\away", env={k: v for k, v in {**env, **more}.items() if v is not None}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    return p.returncode, (p.stdout + p.stderr).strip()


def rows(**more):
    return {r["protection"]: r for r in json.loads(run(SCH, "verify", "--json", **more)[1])["rows"]}


os.makedirs(r"C:\away")
print(run("cmd", "/c", "npm install -g --no-audit --no-fund --loglevel=error npm@12.2.3"))
print(run("cmd", "/c", "gem install bundler -v 4.1.4 --no-document"))
os.makedirs(r"C:\shared\home2")
print(run("icacls", r"C:\shared", "/inheritance:r", "/grant:r", f"{env['USERNAME']}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"))
print(run("powershell", "-NoProfile", "-Command", r"New-SmbShare -Name shared -Path C:\shared -FullAccess Everyone | Out-Null", PSMODULEPATH=None))
for title, more in (("usual", {}), ("HOME on a share", {"HOME": r"\\localhost\shared\home2"}), ("HOME on a share, slashes", {"HOME": "//localhost/shared/home2"})):
    print("=====", title)
    code, out = run(SCH, "apply", **more)
    print("apply", code, [l for l in out.splitlines() if "no settings for" in l])
    found = rows(**more)
    for r, v in found.items():
        if any(x in r for x in ("npm", "bundler", "env ")):
            print("  ", v["status"], r, "|", v["detail"][:400])
    print("  bundler says", run("cmd", "/c", "bundle config get cooldown", **more))
    print("  npm says", run("cmd", "/c", "npm config get min-release-age & npm config get ignore-scripts", **more))
    print("  text:", [l for l in run(SCH, "verify", "--verbose", **more)[1].splitlines() if "bundler" in l][:4])
    print("remove", run(SCH, "remove", **more)[0])
