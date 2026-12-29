import ctypes, hashlib, os, re, shutil, subprocess, sys, threading, time
from ctypes import wintypes as w
from pathlib import Path

SCH = r"C:\sch\sch.exe"
REAL = Path(os.environ["USERPROFILE"])
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = w.HANDLE
k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
k.CloseHandle.argtypes = [w.HANDLE]
k.GetFileAttributesW.argtypes = [w.LPCWSTR]
k.GetFileAttributesW.restype = w.DWORD
DROP = ("HOME", "CARGO_HOME", "COMPOSER_HOME", "GRADLE_USER_HOME", "XDG_CONFIG_HOME")


def envfor(h, **more):
    env = {n.upper(): v for n, v in os.environ.items() if n.upper() not in DROP and not n.upper().startswith("NPM_CONFIG_")}
    env.update(USERPROFILE=str(h), APPDATA=str(h / "AppData/Roaming"), LOCALAPPDATA=str(h / "AppData/Local"),
               HOMEDRIVE=h.drive, HOMEPATH=str(h)[2:])
    env.update(more)
    return env


def home(name, base=None):
    h = (base or REAL) / ("t-" + name)
    shutil.rmtree(h, ignore_errors=True)
    (h / "AppData/Roaming").mkdir(parents=True)
    (h / "AppData/Local").mkdir(parents=True)
    return h, envfor(h)


def put(p, text):
    p = Path(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode() if isinstance(text, str) else text)
    return p


USER = {".npmrc": "//registry.example.com/:_authToken=abc\n", ".yarnrc.yml": "enableTelemetry: false\n",
        ".gemrc": "---\n:verbose: false\n", "AppData/Roaming/pip/pip.ini": "[global]\ntimeout = 30\n",
        "AppData/Roaming/NuGet/NuGet.Config": "<configuration />\n"}


def userfiles(h):
    for n, t in USER.items():
        put(h / n, t)


def state(h):
    out = {}
    for root, _, files in os.walk(h):
        for f in files:
            p = Path(root) / f
            try:
                out[str(p.relative_to(h)).replace("\\", "/")] = hashlib.sha256(p.read_bytes()).hexdigest()[:10]
            except OSError as e:
                out[str(p.relative_to(h))] = "unreadable"
    return out


def odd(h):
    return sorted(n for n in state(h) if "sch-tmp" in n or n.endswith("~") or "pending" in n or n.endswith("record.json"))


def run(env, *args, exe=None, show=True, keep=r"refused|^\S*\d+ files|record|pending|unfinished|TRACE|sch:", limit=8, cwd=None):
    if args[0] in ("apply", "preflight"):  # the files of the account are copied and replaced
        args = args + ("--accept-user-overwrite",)
    p = subprocess.run([exe or SCH, *args], env=env, cwd=cwd or env["USERPROFILE"], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=300)
    out = (p.stdout + p.stderr).splitlines()
    if show:
        print(f"--- sch {' '.join(args)} (exit {p.returncode})")
        hits = [l for l in out if re.search(keep, l, re.I)]
        if len(hits) > limit:
            hits = hits[:limit - 3] + [f"... {len(hits) - limit} more"] + hits[-3:]
        for l in hits:
            print("    " + l.replace(str(REAL), "~")[:420])
    return p.returncode, "\n".join(out)


def title(t):
    print("\n######## " + t, flush=True)
