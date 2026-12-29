import ctypes, hashlib, json, os, re, shutil, stat, subprocess, sys, threading, time
from ctypes import wintypes as w
from pathlib import Path
SCH = r"C:\sch\sch.exe"
HOME = Path(os.environ["USERPROFILE"]); ROAM = HOME / "AppData/Roaming"; LOC = HOME / "AppData/Local"
REC = HOME / ".config/supply-chain-hardening/record.json"; MARK = HOME / ".sch-apply-pending"
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = w.HANDLE
k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
k.GetFileAttributesW.argtypes = [w.LPCWSTR]; k.GetFileAttributesW.restype = w.DWORD
BAD = w.HANDLE(-1).value
READ, WRITE, DEL = 1, 2, 4
def hold(p, share=READ | WRITE, access=0x80000000):
    h = k.CreateFileW(str(p), access, share, None, 3, 0x02000000, None)
    return None if h == BAD else h
def close(h): k.CloseHandle(w.HANDLE(h))
def attrs(p): return hex(k.GetFileAttributesW(str(p)))
def run(*a, **kw):
    p = subprocess.run([str(x) for x in a], capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)
    return p.returncode, (p.stdout + p.stderr).strip()
def icacls(p, *a):
    c, o = run("icacls", p, *a)
    if c: print("   icacls", p, a, o)
def sch(*a, env=None, show=True, only=None, cwd=None):
    c, o = run(SCH, *a, env=env, cwd=cwd)
    if show:
        print(f"--- sch {' '.join(a)}  (exit {c})")
        for l in o.splitlines():
            if only is None or re.search(only, l): print("    " + l[:900])
    return c, o
def sddl(p):
    e = {k_: v for k_, v in os.environ.items() if k_.upper() != "PSMODULEPATH"}
    return run("powershell", "-NoProfile", "-Command", f"(Get-Acl -LiteralPath '{p}').Sddl", env=e)[1]
FILES = [HOME/".npmrc", HOME/".yarnrc.yml", HOME/".bunfig.toml", HOME/".gemrc", HOME/".sch-config-location", MARK]
DIRS = [HOME/".bundle", HOME/".config", HOME/".m2", HOME/".gradle/init.d", LOC/"pnpm/config", ROAM/"pip", ROAM/"uv", ROAM/"pypoetry", ROAM/"Composer", ROAM/"go", ROAM/"NuGet", ROAM/"npm/etc"]
def rm(p):
    p = Path(p)
    if p.is_dir() and not p.is_symlink():
        for r, ds, fs in os.walk(p):
            for f in fs: os.chmod(os.path.join(r, f), stat.S_IWRITE)
        shutil.rmtree(p, ignore_errors=True)
    elif os.path.lexists(p):
        os.chmod(p, stat.S_IWRITE); p.unlink()
def reset():
    for p in FILES + DIRS: rm(p)
    for p in list(HOME.glob(".*sch-tmp*")) + list(HOME.glob(".*~")) + [q for q in (HOME/".cargo").glob("*") if q.is_file() and (q.suffix == ".toml" or q.name.endswith("~") or "sch-tmp" in q.name)]: rm(p)
def tree():
    out = {}
    for p in FILES + list(HOME.glob(".*sch-tmp*")) + list(HOME.glob(".*~")) + [q for q in (HOME/".cargo").glob("*") if q.is_file()] + [q for d in DIRS if d.exists() for q in d.rglob("*") if q.is_file()]:
        if p.exists(): out[str(p.relative_to(HOME))] = hashlib.sha256(p.read_bytes()).hexdigest()[:12]
    return out
def leftovers(): return sorted(x for x in tree() if "sch-tmp" in x or x.endswith("~") or "pending" in x)
def put(p, text):
    p = Path(p); p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(text.encode() if isinstance(text, str) else text)
def title(t): print("\n######## " + t, flush=True)
