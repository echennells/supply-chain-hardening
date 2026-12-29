"""Stop sch at many moments of an apply and of a remove; then a remove has to put the variables back."""
import ctypes, json, os, subprocess, sys, tempfile, time, winreg
from pathlib import Path
sys.path.insert(0, "tests/windows")
import account
SCH, HOME = r"C:\sch\sch.exe", Path(os.environ["USERPROFILE"])
MARK = HOME / ".sch-apply-pending"
sys.stdout.reconfigure(encoding="utf-8")
account.store("NPM_CONFIG_MIN_RELEASE_AGE", winreg.REG_SZ, "1")
account.store("PNPM_CONFIG_MINIMUM_RELEASE_AGE", winreg.REG_EXPAND_SZ, "%NUMBER_OF_PROCESSORS%")
account.store("COMPOSER_POLICY_COOLDOWN_BLOCK", winreg.REG_DWORD, bytes([7, 0, 0, 0]))
start = account.stored()
def sch(*a):
    p = subprocess.run([SCH, *a], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr
def killed(delay, *a):
    p = subprocess.Popen([SCH, *a], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    now = account.stored()
    while p.poll() is None and account.stored() == now: pass
    t = time.perf_counter()
    while time.perf_counter() - t < delay: pass
    p.kill(); p.wait()
    return sum(1 for k, v in account.stored().items() if now.get(k) != v)
for name, before in ("apply", []), ("remove", ["apply"]):
    seen, bad, refused = [], 0, 0
    for i in range(30):
        for a in before: sch(a)
        seen.append(killed(i * 0.0004, name))
        code, out = sch("remove")
        if code and "pending" in out:
            refused += 1
            if refused == 1: print(out[-900:])
            MARK.unlink()
            code, out = sch("remove")
        if account.stored() != start:
            bad += 1; print("NOT AS BEFORE", i, code, out[-700:], account.stored())
            for n in account.stored():
                if n not in start: account.delete(n)
            for n, v in start.items(): account.store(n, *v)
    print(name, "stopped 30 times; variables changed at that moment:", seen, "; refused until the mark was gone:", refused, "; not as before:", bad)
# one for all accounts
k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", 0, winreg.KEY_ALL_ACCESS)
winreg.SetValueEx(k, "POETRY_SOLVER_MIN_RELEASE_AGE", 0, winreg.REG_SZ, "30"); winreg.SetValueEx(k, "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", 0, winreg.REG_SZ, "1 hour")
code, out = sch("apply"); print("\n".join(l for l in out.splitlines() if " variable  " in l))
new = account.new_session(); print("new session:", account.of_sch(new))
p = subprocess.run([SCH, "verify", "--json"], capture_output=True, text=True, encoding="utf-8", env=new)
print([(r["status"], r["detail"]) for r in json.loads(p.stdout)["rows"] if r["protection"] in ("env layer propagation", "cargo publish-age gate")])
winreg.DeleteValue(k, "POETRY_SOLVER_MIN_RELEASE_AGE"); winreg.DeleteValue(k, "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE")
print("remove", sch("remove")[0], account.stored() == start)
# a program that listens, and four that do not answer
helper = Path(tempfile.gettempdir()) / "window.py"
helper.write_text(HELPER := '''
import ctypes, sys, time
from ctypes import wintypes as W
u = ctypes.WinDLL("user32"); u.CreateWindowExW.restype = W.HWND
if sys.argv[1] == "hung":
    print(bool(u.CreateWindowExW(0, "STATIC", "x", 0x10CF0000, 0, 0, 50, 50, None, None, None, None)), flush=True); time.sleep(300)
P = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, W.HWND, ctypes.c_uint, W.WPARAM, W.LPARAM)
u.DefWindowProcW.argtypes = [W.HWND, ctypes.c_uint, W.WPARAM, W.LPARAM]; u.DefWindowProcW.restype = ctypes.c_ssize_t
def proc(h, m, w, l):
    if m == 0x1A: print("WM_SETTINGCHANGE", w, ctypes.wstring_at(l) if l else None, flush=True)
    return u.DefWindowProcW(h, m, w, l)
keep = P(proc)
class C(ctypes.Structure): _fields_ = [("style", W.UINT), ("proc", P), ("a", ctypes.c_int), ("b", ctypes.c_int), ("inst", W.HINSTANCE), ("icon", W.HANDLE), ("cur", W.HANDLE), ("bg", W.HANDLE), ("menu", W.LPCWSTR), ("name", W.LPCWSTR)]
c = C(proc=keep, name="Listen"); u.RegisterClassW(ctypes.byref(c))
print(bool(u.CreateWindowExW(0, "Listen", "x", 0x10CF0000, 0, 0, 50, 50, None, None, None, None)), flush=True)
m = W.MSG()
while u.GetMessageW(ctypes.byref(m), None, 0, 0) > 0: u.DispatchMessageW(ctypes.byref(m))
''')
open_ = lambda w: (lambda p: (p.stdout.readline(), p)[1])(subprocess.Popen([sys.executable, "-u", str(helper), w], stdout=subprocess.PIPE, text=True))
l = open_("listen")
t = time.time(); code, _ = sch("apply"); print(f"apply with a program that listens: exit {code}, {time.time() - t:.1f} s, it got:", l.stdout.readline().strip())
hung = [open_("hung") for _ in range(8)]
t = time.time(); code, _ = sch("remove"); print(f"remove beside 8 windows that do not answer: exit {code}, {time.time() - t:.1f} s", account.stored() == start)
for p in [l, *hung]: p.kill()
