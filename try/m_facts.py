import ctypes, os, re, shutil, subprocess, sys, tempfile, time, winreg
from ctypes import wintypes as W
from pathlib import Path
sys.stdout.reconfigure(encoding="utf-8")
u32, k32, adv, uenv = (ctypes.WinDLL(n, use_last_error=True) for n in ("user32", "kernel32", "advapi32", "userenv"))
USER = winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_ALL_ACCESS)
MACHINE = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", 0, winreg.KEY_ALL_ACCESS)

def names(key):
    out, i = [], 0
    while True:
        try: out.append(winreg.EnumValue(key, i)); i += 1
        except OSError: return out

def block(inherit=False):
    k32.GetCurrentProcess.restype = W.HANDLE
    token = W.HANDLE()
    assert adv.OpenProcessToken(W.HANDLE(k32.GetCurrentProcess()), 0xF01FF, ctypes.byref(token))
    p = ctypes.c_void_p()
    assert uenv.CreateEnvironmentBlock(ctypes.byref(p), token, inherit)
    out, at = [], p.value
    while True:
        s = ctypes.wstring_at(at)
        if not s: break
        out.append(s); at += 2 * (len(s) + 1)
    return out
mine = lambda b: [x for x in b if re.match(r"(?i)sch_|pnpm_config", x)]

raw = adv.RegSetValueExW
def set_raw(key, name, kind, data): assert raw(W.HKEY(key.handle), name, 0, kind, data, len(data)) == 0
S = winreg.SetValueEx
print("names of this account before:", [(n, t) for n, _, t in names(USER)])
S(USER, "sch_Test_A", 0, winreg.REG_SZ, "1"); S(USER, "SCH_TEST_A", 0, winreg.REG_SZ, "2")
print("written twice, other case the second time:", [n for n in names(USER) if n[0].lower().startswith("sch_")])
winreg.DeleteValue(USER, "SCH_TEST_A"); S(USER, "SCH_TEST_A", 0, winreg.REG_SZ, "3")
print("deleted and written:", [n for n in names(USER) if n[0].lower().startswith("sch_")])
S(USER, "SCH_EMPTY", 0, winreg.REG_SZ, ""); S(USER, "SCH_EXPAND", 0, winreg.REG_EXPAND_SZ, "%USERNAME%-%SCH_TEST_A%"); S(USER, "SCH_PLAIN", 0, winreg.REG_SZ, "%USERNAME%")
S(USER, "SCH_DWORD", 0, winreg.REG_DWORD, 7); S(USER, "SCH_MULTI", 0, winreg.REG_MULTI_SZ, ["a", "b"])
set_raw(USER, "SCH_NOEND", 1, "abc".encode("utf-16-le")); set_raw(USER, "SCH_NULS", 1, "ab\0cd\0".encode("utf-16-le")); set_raw(USER, "SCH_ODD", 1, b"a\0b\0c")
S(MACHINE, "SCH_BOTH", 0, winreg.REG_SZ, "machine"); S(USER, "sch_both", 0, winreg.REG_SZ, "account")
S(MACHINE, "SCH_ONLY_MACHINE", 0, winreg.REG_SZ, "machine"); S(MACHINE, "SCH_USER_EMPTY", 0, winreg.REG_SZ, "machine"); S(USER, "SCH_USER_EMPTY", 0, winreg.REG_SZ, "")
S(USER, "pnpm_config_minimum_release_age", 0, winreg.REG_SZ, "2880")
os.environ["SCH_BOTH"] = "parent"; os.environ["SCH_ONLY_PARENT"] = "parent"; os.environ["PNPM_CONFIG_MINIMUM_RELEASE_AGE"] = "1"
print("block of a new session:", mine(block()))
print("block over the variables of this process:", mine(block(True)))
b = block()
buf = "\0".join(b) + "\0\0"
def start(cmd):
    # Popen with env= sorts and keeps case
    env = dict(x.split("=", 1) if not x.startswith("=") else ("=" + x[1:].split("=", 1)[0], x[1:].split("=", 1)[1]) for x in b)
    env = {k: v for k, v in env.items() if not k.startswith("=")}
    return subprocess.run(cmd, env=env, capture_output=True, text=True, errors="replace").stdout
print("cmd:", [l for l in start(["cmd", "/d", "/c", "set"]).splitlines() if mine([l])])
print("Git Bash:", [l for l in start([r"C:\Program Files\Git\bin\bash.exe", "-lc", "env"]).splitlines() if mine([l])])
print("node in Git Bash:", start([r"C:\Program Files\Git\bin\bash.exe", "-lc", "node -p 'Object.keys(process.env).filter(k=>/^(sch_|pnpm_)/i.test(k)).join()'"]).strip())
print("PowerShell:", start(["powershell", "-NoProfile", "-Command", "(Get-ChildItem env: | ? Name -match '^(sch_|pnpm_)' | % { $_.Name + '=' + $_.Value }) -join ' | '"]).strip())
sid = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True).stdout.strip().split(",")[1].strip('"')
with winreg.OpenKey(winreg.HKEY_USERS, sid + r"\Environment") as k: print("HKEY_USERS\\SID\\Environment has them:", any(n[0] == "SCH_PLAIN" for n in names(k)))
for n, _, _ in names(USER):
    if re.match(r"(?i)sch_|pnpm_config", n): winreg.DeleteValue(USER, n)
for n, _, _ in names(MACHINE):
    if n.startswith("SCH_"): winreg.DeleteValue(MACHINE, n)
print("names of this account after:", [(n, t) for n, _, t in names(USER)])

# windows that do not answer
helper = Path(tempfile.gettempdir()) / "window.py"
helper.write_text('''
import ctypes, sys, time
from ctypes import wintypes as W
u = ctypes.WinDLL("user32")
if sys.argv[1] == "hung":
    u.CreateWindowExW.restype = W.HWND
    print(bool(u.CreateWindowExW(0, "STATIC", "sch test", 0x10CF0000, 0, 0, 50, 50, None, None, None, None)), flush=True)
    time.sleep(120)
P = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, W.HWND, ctypes.c_uint, W.WPARAM, W.LPARAM)
u.DefWindowProcW.argtypes = [W.HWND, ctypes.c_uint, W.WPARAM, W.LPARAM]; u.DefWindowProcW.restype = ctypes.c_ssize_t
def proc(h, m, w, l):
    if m == 0x1A: print("WM_SETTINGCHANGE", w, ctypes.wstring_at(l) if l else None, flush=True)
    return u.DefWindowProcW(h, m, w, l)
keep = P(proc)
class C(ctypes.Structure): _fields_ = [("style", W.UINT), ("proc", P), ("a", ctypes.c_int), ("b", ctypes.c_int), ("inst", W.HINSTANCE), ("icon", W.HANDLE), ("cur", W.HANDLE), ("bg", W.HANDLE), ("menu", W.LPCWSTR), ("name", W.LPCWSTR)]
c = C(proc=keep, name="SchListen"); u.RegisterClassW(ctypes.byref(c)); u.CreateWindowExW.restype = W.HWND
print(bool(u.CreateWindowExW(0, "SchListen", "sch listens", 0x10CF0000, 0, 0, 50, 50, None, None, None, None)), flush=True)
m = W.MSG()
while u.GetMessageW(ctypes.byref(m), None, 0, 0) > 0: u.DispatchMessageW(ctypes.byref(m))
''')
def tell(limit, flags=2):
    r = ctypes.c_size_t(); t = time.time(); ctypes.set_last_error(0)
    ok = u32.SendMessageTimeoutW(W.HWND(0xFFFF), 0x1A, W.WPARAM(0), ctypes.c_wchar_p("Environment"), flags, limit, ctypes.byref(r))
    return f"{time.time() - t:.2f} s, returned {ok}, error {ctypes.get_last_error()}"
open_ = lambda what: (lambda p: (p.stdout.readline(), p)[1])(subprocess.Popen([sys.executable, "-u", str(helper), what], stdout=subprocess.PIPE, text=True))
print("explorer runs:", "explorer.exe" in subprocess.run(["tasklist"], capture_output=True, text=True).stdout)
print("no helper windows, 1000 ms:", tell(1000))
l = open_("listen"); print("a window that answers, 1000 ms:", tell(1000)); print("  it got:", l.stdout.readline().strip())
hung = [open_("hung") for _ in range(4)]
print("4 windows that do not answer, 1000 ms:", tell(1000)); print("  the other one got:", l.stdout.readline().strip())
time.sleep(6)
print("the same after 6 s, 1000 ms:", tell(1000)); print("  the other one got:", l.stdout.readline().strip())
for p in hung + [l]: p.kill()
