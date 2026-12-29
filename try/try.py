"""Four questions about folders and files that two accounts can reach."""
import os, shutil, subprocess, sys, time
from pathlib import Path
sys.argv = ["attack.py", r"C:\sch\sch.exe", "none"]
sys.path.insert(0, r"tests\windows")
import attack
from attack import *

HEAD = '''import sys
sys.argv = ["attack.py", r"C:\\sch-attack\\sch.exe", "none"]
sys.path.insert(0, r"C:\\sch-attack")
import os
os.environ["PATH"] = r"C:\\Windows\\System32"
from attack import *
def junction(path, target, access=0x100):
    h = kernel.CreateFileW(path, access, 7, None, 3, 0x02200000, None)
    if h == NO_HANDLE:
        return "open: error %d" % c.get_last_error()
    sub, shown = ("\\\\??\\\\" + target).encode("utf-16-le"), target.encode("utf-16-le")
    data = sub + b"\\0\\0" + shown + b"\\0\\0"
    buf = struct.pack("<IHHHHHH", 0xA0000003, len(data) + 8, 0, 0, len(sub), len(sub) + 2, len(shown)) + data
    ok = kernel.DeviceIoControl(P(h), 0x900A4, buf, len(buf), None, 0, c.byref(D()), None)
    out = "done" if ok else "error %d" % c.get_last_error()
    kernel.CloseHandle(P(h))
    return out
'''
n = 0
def start(account, code):
    global n
    n += 1
    f = SHARED / "out" / f"p{n}.py"
    out = f.with_suffix(".txt")
    f.write_text(HEAD + f"sys.stdout = sys.stderr = open(r'{out}', 'w', encoding='utf-8', buffering=1)\n" + code, encoding="utf-8")
    si, info = c.create_string_buffer(struct.pack("<I", 104), 104), (c.c_uint64 * 3)()
    must(security.CreateProcessWithLogonW(account.name, ".", account.secret, 1, None, f'"{sys.executable}" -B "{f}"', 0x08000000, None, str(SHARED), si, info))
    return info[0], out
def run_as(account, code, seconds=200):
    h, out = start(account, code)
    if kernel.WaitForSingleObject(P(h), seconds * 1000):
        kernel.TerminateProcess(P(h), 1)
        print("TOO LONG")
    return out.read_text("utf-8", "replace") if out.exists() else ""

share()
hide_tools()
ann, bob = Account("ann"), Account("bob")
top = r"C:\ProgramData\tools"
os.mkdir(top)
print("== 1. an empty folder of ann's in C:\\ProgramData\\tools, and a junction of hers there")
print(run_as(ann, r'''
print(rights(r"C:\ProgramData\tools"))
os.mkdir(r"C:\ProgramData\tools\cargo")
print(rights(r"C:\ProgramData\tools\cargo"))
for d in ("one", "two"):
    os.mkdir(HOME / d)
(HOME / "two" / "config.toml").write_bytes(b"[solver]\nmine = 1\n")
_winapi.CreateJunction(str(HOME / "one"), r"C:\ProgramData\tools\link")
os.environ["CARGO_HOME"] = r"C:\ProgramData\tools\cargo"
code, text = sch("apply")
print("apply before:", code, [l for l in text.splitlines() if "cargo" in l.lower()][:4])
print("changed:", sorted(snapshot()))
'''))
print(run_as(bob, r'''
print("folder made a junction:", junction(r"C:\ProgramData\tools\cargo", r"C:\Users\ann\one"))
print("junction led elsewhere:", junction(r"C:\ProgramData\tools\link", r"C:\Users\ann\two"))
'''))
print(run_as(ann, r'''
for d in ("cargo", "link"):
    p = "C:\\ProgramData\\tools\\" + d
    print(d, os.readlink(p) if os.path.isjunction(p) else "no junction", rights(p))
    os.environ["CARGO_HOME"] = p
    code, text = sch("apply")
    print("apply:", code, [l for l in text.splitlines() if "cargo" in l.lower()][:4])
    print("one:", sorted(os.listdir(HOME / "one")), "two:", sorted(os.listdir(HOME / "two")))
    print("remove:", sch("remove")[0])
'''))

print("== 2. who can open the new file while the rights of the old one are kept")
print(run_as(ann, r'''
build()
icacls(HOME / ".gemrc", "/grant", "*S-1-5-32-545:M")
print(rights(HOME / ".gemrc"))
seen = []
def act(program, call):
    if call.changes and "\\ann\\.sch-tmp" in call.path:
        try:
            r = rights(call.path)
        except OSError as e:
            r = str(e)
        seen.append((str(call), r))
code, text = Program(*FIRST).run(act)
print(code, [l for l in text.splitlines() if "gemrc" in l])
i = next(i for i, (a, r) in enumerate(seen) if a.endswith("-> .gemrc"))
for a, r in seen[i - 5:i + 1]:
    print(a, r)
print("after:", rights(HOME / ".gemrc"))
sch("remove")
print("after remove:", rights(HOME / ".gemrc"))
'''))

print("== 3. what sch opens outside the home folder")
print(run_as(ann, r'''
build()
os.environ.pop("CARGO_HOME", None)
for command in ("apply", "--dry-run"), ("verify",):
    found = {}
    def act(_, call):
        p = call.path.lower()
        if not p.startswith((str(HOME).lower(), "c:\\windows", "c:\\sch-attack")):
            found[call.path] = found.get(call.path, 0) + 1
    t = time.time()
    code, text = Program(*command).run(act)
    print(command, code, round(time.time() - t, 2), "s", found)
'''))

print("== 4. a file with an oplock")
for f in (r"C:\ProgramData\pip\pip.ini", r"C:\ProgramData\uv\uv.toml", r"C:\.cargo\config.toml", r"C:\.mvn\jvm.config"):
    pass
h, out = start(bob, r'''
kernel.CreateEventW.restype = P
held = []
for f in (r"C:\ProgramData\pip\pip.ini", r"C:\ProgramData\uv\uv.toml", r"C:\.cargo\config.toml", r"C:\.cargo\config", r"C:\.mvn\maven.config"):
    os.makedirs(os.path.dirname(f), exist_ok=True)
    open(f, "wb").write(b"[global]\nindex-url = https://example.test\n")
    h = kernel.CreateFileW(f, 0x80000000, 7, None, 3, 0x40000000, None)
    o = (c.c_uint64 * 4)(0, 0, 0, kernel.CreateEventW(None, 1, 0, None))
    ok = kernel.DeviceIoControl(P(h), 0x9005C, None, 0, None, 0, None, o)  # FSCTL_REQUEST_FILTER_OPLOCK
    print(f, ok, c.get_last_error(), "(997 is a lock that is held)")
    held.append((h, o))
time.sleep(100)
''')
time.sleep(5)
print(run_as(ann, r'''
for command in ("verify",), ("apply", "--dry-run"):
    t = time.time()
    try:
        code, text = sch(*command)
        print(command, code, round(time.time() - t, 2), "s")
        print("\n".join(l for l in text.splitlines() if "ProgramData" in l or ".cargo\\" in l or ".mvn" in l)[:1500])
    except subprocess.TimeoutExpired:
        print(command, "HANGS", round(time.time() - t, 2), "s")
''', 300))
print(out.read_text())
