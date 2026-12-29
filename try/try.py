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
ann = Account("ann")
print(run_as(ann, r"""
for mark in "PARAI", "P":
    build()
    folder = HOME / ".cargo"
    own = rights(HOME / ".cargo/config.toml").split("D:")[0][2:]
    sd = P()
    must(security.ConvertStringSecurityDescriptorToSecurityDescriptorW(f"D:{mark}(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{own})(A;OICI;0x1200a9;;;BU)", 1, c.byref(sd), None))
    must(security.SetFileSecurityW(str(folder), 4, sd))
    f = folder / "config.toml"
    data = f.read_bytes(); f.unlink(); f.write_bytes(data)
    print("==", mark)
    print("folder ", rights(folder))
    print("before ", rights(f))
    print(sch(*FIRST)[0]); print("apply  ", rights(f), rights(folder / "cooldown.toml"))
    print(sch(*FIRST, "--hours", "72")[0]); print("again  ", rights(f))
    print(sch("remove")[0]); print("remove ", rights(f))
"""))
