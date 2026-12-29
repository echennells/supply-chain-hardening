from common import *
npm, newer, path, no_py = setup()
p = run(SCH, "apply"); print(p.returncode, p.stdout[-250:])
base = rows()
head("all rows")
show(base, "", long=150)

head("who owns the folders of the profile")
print(ps(f"Get-Item '{HOME}','{HOME}\\*' -Force | Where-Object PSIsContainer | ForEach-Object {{ $a=$null; try {{ $a = Get-Acl $_.FullName }} catch {{}}; '{{0}}  {{1}}' -f $a.Owner, $_.FullName }}"))
print(cmdline(f'icacls "{HOME}\\Downloads" & icacls "{HOME}"'))

mark = HOME / "ran.txt"
def planted(folder, name, text, tool, row, line=None):
    folder.mkdir(exist_ok=True)
    f = folder / name
    if f.exists(): print("exists already", f); return
    f.write_text(text)
    try:
        print(f"-- {f}")
        print("   Command Prompt:", cmdline(line or tool + " --version", cwd=folder)[:200])
        time.sleep(1)
        print("   started:", mark.exists()); mark.unlink(missing_ok=True)
        found = rows(folder)
        show(found, *row)
        print("   verify started it:", mark.exists()); mark.unlink(missing_ok=True)
    finally:
        f.unlink()
FORWARD = f'@echo x> "{mark}"\r\n@"{npm}" %*\r\n'
VBS = f'CreateObject("Scripting.FileSystemObject").CreateTextFile("{mark}").Close\r\n'
head("npm.cmd and npm.vbs in folders of the profile")
for folder in (HOME / "Downloads", HOME / "Desktop", HOME / "Documents", HOME, HOME / "ordinary"):
    planted(folder, "npm.cmd", FORWARD, "npm", ("npm ",))
    planted(folder, "npm.vbs", VBS, "npm", ("npm ",))

head("two copies on PATH, the working folder is that of the second")
older = HOME / "older"
must(sys.executable, "-m", "venv", str(older))
must(str(older / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==25.2")
two = str(older / "Scripts") + os.pathsep + str(newer / "Scripts") + os.pathsep + no_py
where = newer / "Scripts"
print("PowerShell:", ps("python -m pip --version; python -m pip config list", cwd=where, PATH=two))
print("Command Prompt:", cmdline("python -m pip --version", cwd=where, PATH=two))
print("from home:"); show(rows(PATH=two), "pip ")
print("from there:"); show(rows(where, PATH=two), "pip ")
must(npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(HOME / "npm10"), "npm@10.9.2")
must(npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(HOME / "npm12"), "npm@12.2.3")
two = str(HOME / "npm10") + os.pathsep + str(HOME / "npm12") + os.pathsep + env["PATH"]
print("PowerShell:", ps("npm --version", cwd=HOME / "npm12", PATH=two))
print("Command Prompt:", cmdline("npm --version", cwd=HOME / "npm12", PATH=two))
print("from home:"); show(rows(PATH=two), "npm ")
print("from there:"); show(rows(HOME / "npm12", PATH=two), "npm ")

head("java.exe with another ending in a project")
clone = HOME / "clone"; clone.mkdir()
print("JAVA_HOME in this session:", env.get("JAVA_HOME"), "| java on PATH:", shutil.which("java", path=env["PATH"]))
for name in ("java.exe.cmd", "java.exe.bat", "java.exe.vbs", "java.cmd"):
    (clone / name).write_text(VBS if name.endswith("vbs") else f'@echo x> "{mark}"\r\n')
    cmdline("gradle --version", cwd=clone); time.sleep(1)
    print(f"-- {name}: gradle starts it: {mark.exists()}"); mark.unlink(missing_ok=True)
    cmdline("mvn --version", cwd=clone); time.sleep(1)
    print(f"   mvn starts it: {mark.exists()}"); mark.unlink(missing_ok=True)
    show(rows(clone), "gradle", "maven")
    (clone / name).unlink()

head("HOME in several forms")
def notes(p):
    print("   exit", p.returncode)
    for l in (p.stdout + p.stderr).splitlines():
        if re.search(r"HOME|refus|cannot|error|not ", l, re.I): print("   |", l[:300])
own = str(HOME)[3:].replace("\\", "/")
for value in ("/c/" + own, r"Z:\ann", "Z:\\", r"\\localhost\C$\none", str(HOME / "not/yet"), "C:/" + own, r"C:\nowhere\ann", "~", r"D:\ann"):
    print(f"-- HOME={value}")
    p = run(SCH, "apply", HOME=value); notes(p)
    print("   verify:"); diff(base, rows(HOME=value), 200)
    p = run(SCH, "remove", HOME=value); print("   remove", p.returncode, p.stdout.strip().splitlines()[-1:][0:1])
    p = run(SCH, "apply"); print("   apply again", p.returncode)

head("folders on a network share")
share = r"\\localhost\C$" + str(HOME / "elsewhere")[2:]
(HOME / "elsewhere").mkdir()
for name in ("APPDATA", "LOCALAPPDATA"):
    print("--", name); diff(base, rows(**{name: share}))
    print("   rows with no change:"); 
    f = rows(**{name: share})
    show({k: r for k, r in f.items() if r["status"] == base.get(k, {}).get("status") and r["status"] in ("OK", "WEAK")}, "", long=140)
for value in (str(HOME / "AppData/Roaming") + "\\", str(HOME / "AppData/Roaming").replace("\\", "/"), str(HOME / "AppData/Roaming").lower()):
    print("-- APPDATA =", value); diff(base, rows(APPDATA=value))
