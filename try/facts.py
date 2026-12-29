import ctypes
from ctypes import wintypes as w
from common import *
# 1. Where git looks for its settings.
os.makedirs(r"C:\shared\ann", exist_ok=True)
for p, who in ((HOME / ".gitconfig", "profile"), (Path(r"C:\shared\ann\.gitconfig"), "home drive"), (Path(r"C:\shared\.gitconfig"), "root of the share")):
    if not p.exists():
        p.write_text(f"[who]\n\tis = {who}\n")
    else:
        run("git", "config", "--file", str(p), "who.is", who)
git = shutil.which("git")
def ask(title, **e):
    print(title, "->", run(git, "config", "--global", "--show-origin", "who.is", cwd="C:\\", **e))
ask("usual")
ask("home drive", HOMEDRIVE="Z:", HOMEPATH="\\ann")
ask("home drive with a slash", HOMEDRIVE="Z:", HOMEPATH="\\ann\\")
ask("home drive root", HOMEDRIVE="Z:", HOMEPATH="\\")
ask("folder that is not there", HOMEDRIVE="Z:", HOMEPATH="\\none")
ask("drive that is not there", HOMEDRIVE="Q:", HOMEPATH="\\")
ask("HOME too", HOMEDRIVE="Z:", HOMEPATH="\\ann", HOME=str(HOME))
ask("HOMESHARE only", HOMESHARE=r"\\localhost\shared\ann", HOMEDRIVE=None, HOMEPATH=None)
# 2. What Windows says about the owner and the list of a file on each drive.
adv = ctypes.WinDLL("advapi32", use_last_error=True)
adv.GetNamedSecurityInfoW.argtypes = [w.LPCWSTR, ctypes.c_int, w.DWORD] + [ctypes.POINTER(ctypes.c_void_p)] * 5
adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [ctypes.c_void_p, w.DWORD, w.DWORD, ctypes.POINTER(w.LPWSTR), ctypes.c_void_p]
k = ctypes.WinDLL("kernel32", use_last_error=True)
for d in ("C:\\", "F:\\", "X:\\", "R:\\", "Z:\\", "S:\\", "C:\\mnt\\"):
    p = d + "f.txt"
    open(p, "w").write("x")
    for q in (d, p):
        o, g, a, s, sd = (ctypes.c_void_p() for _ in range(5))
        rc = adv.GetNamedSecurityInfoW(q, 1, 5, ctypes.byref(o), ctypes.byref(g), ctypes.byref(a), ctypes.byref(s), ctypes.byref(sd))
        t = w.LPWSTR()
        if rc == 0:
            adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 5, ctypes.byref(t), None)
        flags, name = w.DWORD(), ctypes.create_unicode_buffer(50)
        k.GetVolumeInformationW(d, None, 0, None, None, ctypes.byref(flags), name, 50)
        print(q, "rc", rc, "list", bool(a.value), t.value, name.value, hex(flags.value), "keeps lists:", bool(flags.value & 8), "drive type", k.GetDriveTypeW(d))
    os.remove(p)
