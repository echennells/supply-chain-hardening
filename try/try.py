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
node = Path(r"C:\Program Files\nodejs")
print((node / "npm.cmd").read_text())
rc = node / "node_modules/npm/npmrc"
print("npmrc before:", rc.read_text() if rc.exists() else None)
top = Path(r"C:\ProgramData\npm-all")
rc.write_text(f"prefix={top}\n")
subprocess.run(["cmd", "/c", str(node / "npm.cmd"), "install", "-g", "--ignore-scripts", "is-number"], cwd="C:\\Windows")
print(sorted(str(p) for p in top.rglob("*"))[:8])
print(subprocess.run(["icacls", str(top / "node_modules")], capture_output=True, text=True).stdout)
ann, bob = Account("ann"), Account("bob")
js = r"require('fs').writeFileSync('C:\\marks\\' + process.pid, require('os').userInfo().username + ' ' + process.argv.slice(1).join(' ')); console.log('11.5.0')"
(SHARED / "out" / "cli.js").write_text(js)
path = r"$env:PATH = 'C:\Program Files\nodejs;C:\Windows\System32;C:\Windows'; "
def tries(when):
    print("=====", when)
    for args in ("preflight", "apply", "remove", "verify"):
        marks()
        text = run_as(ann, path + f"C:\\sch-attack\\sch.exe {args}; \"exit $LASTEXITCODE\"")
        print(f"--- sch {args}:", marks())
        print("\n".join(l[:300] for l in text.splitlines() if "exit" in l or "refused" in l)[:1500])
tries("before")
print("bob:", run_as(bob, rf"mkdir {top}\node_modules\npm\bin | Out-Null; Copy-Item C:\sch-attack\out\cli.js {top}\node_modules\npm\bin\npm-cli.js; (Get-Acl {top}\node_modules\npm\bin\npm-cli.js).Owner; Set-Content {top}\node_modules\is-number\package.json x"))
tries("with an npm that another account put there")
