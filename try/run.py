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


def verify(cwd):
    d = json.loads(run(SCH, "verify", "--json", cwd=cwd)[1])
    return d, {r["protection"]: r for r in d["rows"]}


os.makedirs(r"C:\away")
print(run("cmd", "/c", "npm install -g --no-audit --no-fund --loglevel=error npm@12.2.3 yarn@1.22.22"))
(HOME / ".npmrc").write_text("registry=https://npm.company.example/\nproxy=http://proxy.company.example:8080\n")
os.makedirs(HOME / ".yarn" / "releases", exist_ok=True)
(HOME / ".yarn" / "releases" / "yarn-3.8.7.cjs").write_text("console.log('3.8.7')\n")
(HOME / ".yarnrc.yml").write_text("yarnPath: .yarn/releases/yarn-3.8.7.cjs\n")
code, out = run(SCH, "apply", "--accept-user-overwrite")
print(code, "\n".join(l for l in out.splitlines() if "yarnrc" in l or "npmrc" in l or l.startswith("sch:")))
with open(HOME / ".yarnrc.yml", "a") as f:
    f.write("\nyarnPath: .yarn/releases/yarn-3.8.7.cjs\n")
proj = HOME / "src" / "proj"
os.makedirs(proj)
(proj / "package.json").write_text("{}\n")
(d1, usual), (d2, low) = verify(str(proj)), verify(str(proj).lower())
for name, d in (("usual", d1), ("typed small", d2)):
    print("==", name, [f["path"] for f in d.get("project_files") or []])
    print("   ", [(s.get("path"), s.get("kind"), s.get("host")) for s in d.get("project_sources") or []])
for r in usual:
    if (usual[r]["status"], usual[r]["detail"]) != (low.get(r, {}).get("status"), low.get(r, {}).get("detail")):
        print("ROW", r, "\n  usual:", usual[r]["status"], usual[r]["detail"], "\n  small:", low.get(r))
print(run(SCH, "verify", cwd=str(proj).lower())[1][-2500:])
for shell in ("powershell",):
    print(shell, run(shell, "-NoProfile", "-Command", f"cd c:\\users\\{env['USERNAME'].lower()}\\src\\proj; (Get-Location).Path; & {SCH} verify", PSMODULEPATH=None)[1][-1800:])
