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
print(subprocess.run(["powershell", "-NoProfile", "-Command", "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, IoavProtectionEnabled | Format-List"], capture_output=True, text=True).stdout.strip())
ann = Account("ann")
print(run_as(ann, r"""
import cProfile, pstats, io
def timed(what, f):
    t = time.perf_counter(); r = f(); print(what, round((time.perf_counter() - t) * 1000), "ms", flush=True); return r
for _ in range(2):
    timed("build", build)
    timed("snapshot", snapshot)
    timed("apply", lambda: sch(*FIRST))
    timed("verify", lambda: sch("verify"))
    timed("remove", lambda: sch("remove"))
    timed("version", lambda: sch("version"))
    timed("dry run", lambda: sch("apply", "--dry-run"))
    count = [0]
    def act(p, call): count[0] += 1
    timed("apply, debugger", lambda: Program(*FIRST).run(act)); print(count)
    sch("remove")
    timed("apply, debugger, late", lambda: Program(*FIRST).run(lambda p, call: None, late=True))
    timed("remove, debugger", lambda: Program("remove").run(act))
for command in (FIRST, ("verify",)):
    build()
    found = {}
    def act(_, call):
        p = call.path.lower()
        if not p.startswith((str(HOME).lower(), "c:\\windows", "c:\\sch-attack")):
            found[call.path] = found.get(call.path, 0) + 1
    Program(*command).run(act)
    print(command, found)
build()
pr = cProfile.Profile(); pr.enable()
Program(*FIRST).run(lambda p, call: None)
pr.disable()
o = io.StringIO(); pstats.Stats(pr, stream=o).sort_stats("tottime").print_stats(14); print(o.getvalue())
"""))
