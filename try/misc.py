from common import *
import winreg
sch("apply")
base.update(rows()[1])
os.makedirs(r"C:\shared\ann", exist_ok=True)
usual = dict(HOMEDRIVE="Z:", HOMEPATH="\\ann", HOMESHARE=r"\\localhost\shared\ann")
show("home drive of a company", **usual)
show("home drive, HOMEPATH only a backslash", HOMEDRIVE="Z:", HOMEPATH="\\", HOMESHARE=r"\\localhost\shared")
show("HOMESHARE alone", HOMESHARE=r"\\localhost\shared")
show("home drive that is not there", HOMEDRIVE="Q:", HOMEPATH="\\")
sch("remove")
print("\n===== HOME on Z:, then Z: is gone")
sch("apply", HOME=r"Z:\ann", **usual)
show("with it", HOME=r"Z:\ann", **usual)
print(ps("Remove-SmbShare -Name shared -Force")[0])
t = time.time()
show("share gone", HOME=r"Z:\ann", **usual)
print("took", time.time() - t)
sch("apply", HOME=r"Z:\ann", **usual)
sch("remove", HOME=r"Z:\ann", **usual)
sch("remove")
print("left:", os.listdir(r"C:\shared\ann"), [p.name for p in HOME.iterdir() if p.is_file()])
print(ps(r"New-SmbShare -Name shared -Path C:\shared -FullAccess Everyone")[0])
print(run("net", "use", "Z:", "/delete", "/y"))
print(run("net", "use", "Z:", r"\\localhost\shared"))
sch("remove", HOME=r"Z:\ann", **usual)
sch("remove")
print("left:", os.listdir(r"C:\shared\ann"), [p.name for p in HOME.iterdir() if p.is_file()])
print("\n===== HOME is the profile under another name")
print(run("net", "use", "Y:", rf"\\localhost\C$\Users\{HOME.name}"))
print(run("subst", "T:", str(HOME)))
for h in ("Y:\\", "T:\\", rf"\\localhost\C$\Users\{HOME.name}", rf"\\?\{HOME}"):
    before = sorted(p.name for p in HOME.iterdir() if p.name.startswith("."))
    rc, out = sch("apply", HOME=h, HOMEDRIVE="Y:", HOMEPATH="\\")
    print(sum(l.startswith("created") for l in out.splitlines()), [l for l in out.splitlines() if ".npmrc" in l])
    show("HOME " + h, HOME=h)
    sch("remove", HOME=h)
    after = sorted(p.name for p in HOME.iterdir() if p.name.startswith("."))
    print("same:", before == after, set(after) ^ set(before))
print("\n===== sch.exe elsewhere")
for d in (r"Z:\exe", r"\\localhost\shared\exe2", r"F:\exe", r"X:\exe", r"R:\exe", r"C:\mnt\exe"):
    os.makedirs(d, exist_ok=True)
    shutil.copy(SCH, d)
    exe = d + r"\sch.exe"
    for a in (["preflight"], ["apply"], ["verify"], ["remove"]):
        rc, out = run(exe, *a)
        print(d, a, rc, out.splitlines()[-1][:200])
print("\n===== the account's home, as Windows has it")
sid = run("whoami", "/user", "/fo", "csv", "/nh")[1].split('","')[1].strip('"')
key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + sid, 0, winreg.KEY_ALL_ACCESS)
old = winreg.QueryValueEx(key, "ProfileImagePath")[0]
try:
    for d in (r"Z:\Users\eva", r"F:\Users\eva", r"\\localhost\shared\Users\fay", r"R:\Users\eva"):
        winreg.SetValueEx(key, "ProfileImagePath", 0, winreg.REG_EXPAND_SZ, d)
        os.makedirs(d + r"\AppData\Roaming", exist_ok=True)
        os.makedirs(d + r"\AppData\Local\Temp", exist_ok=True)
        e = {"USERPROFILE": d, "APPDATA": d + r"\AppData\Roaming", "LOCALAPPDATA": d + r"\AppData\Local", "TEMP": d + r"\AppData\Local\Temp", "TMP": d + r"\AppData\Local\Temp", "HOMEDRIVE": d[:2], "HOMEPATH": d[2:]}
        print("\n== profile", d)
        for a in (["preflight"], ["apply"], ["apply"]):
            sch(*a, **e)
        show("profile " + d, d, **e)
        sch("remove", **e)
        print("left:", [str(p) for p in Path(d).rglob("*") if p.is_file()][:20])
        e = {"USERPROFILE": None}
        print("without USERPROFILE:")
        sch("preflight", **e)
finally:
    winreg.SetValueEx(key, "ProfileImagePath", 0, winreg.REG_EXPAND_SZ, old)
