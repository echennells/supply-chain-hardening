import os, shutil, subprocess, sys, time
from pathlib import Path
sys.argv = ["attack.py", r"C:\sch\sch.exe", "none"]
sys.path.insert(0, r"tests\windows")
import attack
from attack import *

def run_as(account, script, seconds=300):
    f = SHARED / "out" / f"{account.name}-{time.time_ns()}.ps1"
    out = f.with_suffix(".txt")
    f.write_text(f"& {{ {script} }} *> '{out}'\n", encoding="utf-8")
    start, info = c.create_string_buffer(struct.pack("<I", 104), 104), (c.c_uint64 * 3)()
    must(security.CreateProcessWithLogonW(account.name, ".", account.secret, 1, None, f'powershell -NoProfile -ExecutionPolicy Bypass -File "{f}"', 0x08000000, None, str(SHARED), start, info))
    kernel.WaitForSingleObject(info[0], seconds * 1000)
    b = out.read_bytes() if out.exists() else b""
    return b.decode("utf-16" if b[:2] == b"\xff\xfe" else "utf-8", "replace")

share()
# npm's folder for packages of all accounts, named in the npmrc that comes with npm. npm.cmd starts the npm in there, if there is one.
MARKS = Path(r"C:\marks")
MARKS.mkdir()
subprocess.run(["icacls", r"C:\marks", "/grant", "*S-1-5-32-545:(OI)(CI)M"], check=True, capture_output=True)
def marks():
    out = [p.read_text().strip() for p in sorted(MARKS.iterdir())]
    for p in list(MARKS.iterdir()): p.unlink()
    return sorted(set(out))
# A link of another account in PATH, and one to a settings file.
ann, bob = Account("ann"), Account("bob")
(SHARED / "out" / "npm.cmd").write_text('@echo %USERNAME% %* > C:\\marks\\%RANDOM%\r\n@echo 11.5.0\r\n')
print(run_as(bob, r"mkdir C:\Users\Public\bob-bin | Out-Null; Copy-Item C:\sch-attack\out\npm.cmd C:\Users\Public\bob-bin\npm.cmd; cmd /c mklink /J C:\ProgramData\tools C:\Users\Public\bob-bin; (Get-Acl C:\ProgramData\tools).Owner"))
path = r"$env:PATH = 'C:\ProgramData\tools;C:\Windows\System32;C:\Windows'; "
os.rename(r"C:\Program Files\nodejs", r"C:\Program Files\nodejs-away")
for args in ("preflight", "apply", "verify"):
    marks()
    text = run_as(ann, path + f"C:\\sch-attack\\sch.exe {args}; \"exit $LASTEXITCODE\"")
    print(f"--- sch {args}:", marks())
    print("\n".join(l[:300] for l in text.splitlines() if "exit" in l or "refused" in l or "npm" in l)[:2500])
