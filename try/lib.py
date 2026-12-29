"""Helpers: install tools in a folder, run sch and tools with a chosen environment."""
import json, os, re, shutil, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SCH = r"C:\sch\sch.exe"
HOME = Path(os.environ["USERPROFILE"])
ROAMING, LOCAL = HOME / "AppData/Roaming", HOME / "AppData/Local"
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|DriverData|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}


def install(root, tool, version):
    root = Path(root) / f"{tool}-{version}"
    root.mkdir(parents=True, exist_ok=True)
    if tool in ("pip", "uv", "poetry"):
        cmds = [[sys.executable, "-m", "venv", str(root)], [str(root / "Scripts/python.exe"), "-m", "pip", "install", "-q", f"{tool}=={version}"]]
        folder = root / "Scripts"
        if tool != "pip":
            folder = root / "program"
    elif tool == "bundler":
        cmds, folder = [[shutil.which("gem"), "install", "bundler", "-v", version, "--no-document"]], None
    else:
        name = "@yarnpkg/cli-dist" if tool == "yarn" and version > "2" else tool
        cmds, folder = [[shutil.which("npm"), "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(root), f"{name}@{version}"]], root
    for cmd in cmds:
        p = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True, errors="replace", timeout=400)
        if p.returncode:
            print(f"cannot install {tool} {version}: " + (p.stdout + p.stderr)[-600:])
            return None
    if tool in ("uv", "poetry"):
        folder.mkdir(exist_ok=True)
        shutil.copy(root / f"Scripts/{tool}.exe", folder)
    return str(folder) if folder else None


def installs(root, spec):
    with ThreadPoolExecutor(4) as pool:
        out = list(pool.map(lambda s: install(root, *s.split("=")), spec.split()))
    folders = [f for f in out if f]
    env["PATH"] = os.pathsep.join(folders + [env["PATH"]])
    return folders


def run(cmd, e=None, cwd=None, shell=False, n=3000, show=True, timeout=300):
    try:
        p = subprocess.run(cmd, cwd=cwd or HOME, env=e or env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, shell=shell)
        out = f"[exit {p.returncode}] " + (p.stdout + p.stderr).strip()
        code = p.returncode
    except Exception as x:
        out, code = "[failed] " + str(x), -1
    if show:
        print(f"$ {cmd if isinstance(cmd, str) else ' '.join(map(str, cmd))}\n  " + out[:n].replace("\n", "\n  "), flush=True)
    return code, out


def rows(e=None, cwd=None):
    p = subprocess.run([SCH, "verify", "--json"], cwd=cwd or HOME, env=e or env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    try:
        j = json.loads(p.stdout)
    except Exception:
        print("NO JSON", p.returncode, p.stdout[:800], p.stderr[:800])
        return {}
    return {r["protection"]: r for r in j["rows"]}


def show(found, only="", base=None, n=500):
    for name, r in found.items():
        if r["status"] == "N/A" and not only:
            continue
        if only and not re.search(only, name):
            continue
        if base is not None and name in base and base[name]["status"] == r["status"] and base[name]["detail"] == r["detail"]:
            continue
        old = f"(was {base[name]['status']}) " if base is not None and name in base else ("(new) " if base is not None else "")
        print(f"  {r['status']:5} {old}{name}: {r['detail'][:n]}", flush=True)
    if base is not None:
        for name in base.keys() - found.keys():
            print("  gone:", name)


def title(t):
    print("\n######## " + t, flush=True)
