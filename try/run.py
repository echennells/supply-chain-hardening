"""How long verify takes in a deep project, and what it says of Corepack's variables."""
import json, os, re, shutil, subprocess, sys, time
SCH = r"C:\sch\sch.exe"
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERNAME|USERPROFILE|windir)"
env = {k: v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}


def verify(cwd, **more):
    t = time.time()
    p = subprocess.run([SCH, "verify", "--json"], cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return json.loads(p.stdout), time.time() - t


print(subprocess.run([SCH, "apply"], env=env, capture_output=True, text=True, encoding="utf-8", errors="replace").returncode, "apply")
for depth in ():
    d = "C:\\" + "\\".join(["d"] * depth)
    os.makedirs(d, exist_ok=True)
    rep, took = verify(d)
    print(f"depth {depth}: {took:.1f} s, files {rep['project_files']}, {rep['project_sources']}")
root = r"C:\cp"
os.makedirs(root)
os.makedirs(r"C:\homes")
corepack = shutil.which("corepack")
print("corepack", corepack)
for cmd in ([corepack, "enable", "--install-directory", root, "yarn", "pnpm"], [corepack, "install", "-g", "yarn@4.19.0"], [corepack, "install", "-g", "pnpm@11.29.1"]):
    p = subprocess.run(cmd, env=env, capture_output=True, text=True)
    print(cmd[1:], p.returncode, (p.stdout + p.stderr)[-200:])
env["PATH"] = root + ";" + env["PATH"]
base = None
for more in ({}, {"COREPACK_HOME": r"C:\other"}, {"COREPACK_NPM_REGISTRY": "https://example.test"}, {"COREPACK_INTEGRITY_KEYS": "0"}, {"COREPACK_ENV_FILE": "x"}, {"COREPACK_ENABLE_UNSAFE_CUSTOM_URLS": "1"}, {"XDG_CACHE_HOME": r"C:\other"}, {"LOCALAPPDATA": r"C:\other"}):
    rep, took = verify(r"C:\homes", **more)
    rows = {r["protection"]: (r["status"], r["detail"][:260]) for r in rep["rows"]}
    print("===", list(more), rep["result"])
    for k, v in rows.items():
        if base is None and ("yarn" in k or "pnpm" in k) or base is not None and base.get(k) != v:
            print("  ", v[0], k, "|", v[1])
    base = base or rows
