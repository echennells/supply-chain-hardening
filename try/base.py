"""Settings of one's own in places where sch does not write, and folders that are away for a while."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import traceback
import winreg
from pathlib import Path

import account

SCH = sys.argv[1]
REAL = os.environ["USERPROFILE"]
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
NODE = r"C:\Program Files\nodejs"
env["PATH"] = NODE + r";C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0;" + os.path.dirname(shutil.which("cargo") or "C:\\")
os.makedirs(r"C:\elsewhere", exist_ok=True)


def run(*cmd, cwd=r"C:\elsewhere", input=None, **more):
    p = subprocess.run(cmd, cwd=cwd, env={k: v for k, v in {**env, **more}.items() if v is not None}, input=input, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    return p.returncode, p.stdout + p.stderr


def must(*cmd, **more):
    code, out = run(*cmd, **more)
    if code:
        raise SystemExit(f"{cmd}: {code}\n{out}")
    return out


def own(folder):
    must("icacls", folder, "/inheritance:r", "/remove", "*S-1-1-0", "*S-1-5-11", "*S-1-5-32-545", "*S-1-3-0", "/grant:r", f"{env['USERNAME']}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")


def fresh(name):
    home = rf"C:\homes\{name}"
    os.makedirs(home)
    own(home)
    roaming, local = home + r"\AppData\Roaming", home + r"\AppData\Local"
    os.makedirs(roaming)
    os.makedirs(local + r"\Temp")
    return home, {"USERPROFILE": home, "APPDATA": roaming, "LOCALAPPDATA": local, "TEMP": local + r"\Temp", "TMP": local + r"\Temp", "HOMEDRIVE": None, "HOMEPATH": None}


def stored():
    return {k: v[1].decode("utf-16-le").rstrip("\0") for k, v in account.stored().items() if k.upper() in {n.upper() for n in account.OF_SCH}}


def files(*tops):
    out = {}
    for top in tops:
        for d, _, fs in os.walk(top):
            for f in fs:
                if r"\Temp" not in d and "npm-cache" not in d and "_logs" not in d:
                    p = os.path.join(d, f)
                    out[p] = hashlib.sha256(Path(p).read_bytes()).hexdigest()[:12]
    return out


os.makedirs(r"C:\homes", exist_ok=True)
own(r"C:\homes")


def show(what, out, *words):
    lines = [l for l in out.splitlines() if any(re.search(w, l, re.I) for w in words)]
    print(f"  [{what}]")
    for l in lines[:14]:
        print("    " + l[:420])


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    Path(path).write_text(text, newline="")


def disk(name):
    file = rf"C:\{name}.vhdx"
    must("diskpart", input=f'create vdisk file="{file}" maximum=300 type=expandable\nselect vdisk file="{file}"\nattach vdisk\ncreate partition primary\nformat fs=ntfs quick\nassign letter=T\n')
    return file


def attach(file, on):
    must("diskpart", input=f'select vdisk file="{file}"\n{"attach" if on else "detach"} vdisk\n')


def part(f):
    print(f"\n=== {f.__name__}: {f.__doc__}", flush=True)
    try:
        f()
    except BaseException:
        traceback.print_exc(file=sys.stdout)
    for k in account.stored():
        if k.upper() in {n.upper() for n in account.OF_SCH}:
            print("  left in the registry:", k, stored().get(k))
            account.delete(k)
    sys.stdout.flush()


