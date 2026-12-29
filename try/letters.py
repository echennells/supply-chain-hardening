import ctypes, json, os, re, shutil, subprocess, winreg
from pathlib import Path
HOME = Path(os.environ["USERPROFILE"])
EXE = {"earlier": r"C:\earlier\sch.exe", "sch": r"C:\sch\sch.exe", "changed": r"C:\changed\sch.exe"}
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
NODE = Path(r"C:\Program Files\nodejs")
me = f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}"
def run(*c, cwd=HOME, show=False, **more):
    p = subprocess.run([str(x) for x in c], cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    if show:
        print("$", *c, "->", p.returncode, (p.stdout[-500:] + p.stderr[-500:]).strip())
    return p
first = HOME / "first"
run(NODE / "npm.cmd", "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", first, "pnpm@11.29.1", "npm@12.2.3", show=True)
env["PATH"] = f"{first};{NODE};C:\\Windows\\System32;C:\\Windows"
k = ctypes.WinDLL("kernel32", use_last_error=True)
def device(letter):
    b = ctypes.create_unicode_buffer(1000)
    k.QueryDosDeviceW(letter, b, 1000)
    return b.value
def grep(p, what, most=6):
    for l in [l for l in (p.stdout + p.stderr).splitlines() if re.search(what, l)][:most]:
        print("       ", l[:330])

print("==== apply with a folder on a letter of subst")
below = str(HOME)[3:]
for made in ("C:\\", "C:\\Users"):
    run("subst", "X:", made, show=True)
    print("X: is", device("X:"))
    base = "X:\\" + (below if made == "C:\\" else below.split("\\", 1)[1])
    print("there:", os.path.exists(base))
    for exe in EXE:
        p = run(EXE[exe], "apply", CARGO_HOME=base + "\\cargo-x")
        print(f"  {exe}: CARGO_HOME={base}\\cargo-x: apply {p.returncode}, file there: {(HOME / 'cargo-x/config.toml').exists()}")
        grep(p, r"(?i)refused|X:")
        p = run(EXE[exe], "remove", CARGO_HOME=base + "\\cargo-x")
        print("    remove", p.returncode)
        p = run(EXE[exe], "apply", USERPROFILE=base, HOMEDRIVE="X:", HOMEPATH=base[2:], APPDATA=base + r"\AppData\Roaming", LOCALAPPDATA=base + r"\AppData\Local")
        print(f"  {exe}: the home folder is {base}: apply {p.returncode}")
        grep(p, r"(?i)refused|^sch: ", 4)
        p = run(EXE[exe], "remove", USERPROFILE=base, HOMEDRIVE="X:", HOMEPATH=base[2:], APPDATA=base + r"\AppData\Roaming", LOCALAPPDATA=base + r"\AppData\Local")
        print("    remove", p.returncode)
    run("subst", "X:", "/D")

run(EXE["sch"], "apply")
with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
    for i in range(winreg.QueryInfoKey(key)[1]):
        n, v, _ = winreg.EnumValue(key, i)
        if re.match(r"(?i)npm_|pnpm_|cargo_|composer_|poetry_", n):
            env[n] = v
def verify(exe, cwd=HOME, **more):
    p = run(EXE[exe], "verify", "--json", cwd=cwd, **more)
    d = json.loads(p.stdout)
    return {r["protection"]: r for r in d["rows"]}, d
base = {exe: verify(exe)[0] for exe in EXE}
def ask(title, cwd=HOME, **more):
    print("==", title)
    for exe in EXE:
        r, d = verify(exe, cwd, **more)
        diff = {n: f"{base[exe].get(n, {}).get('status')}->{x['status']}" for n, x in r.items() if x["status"] != base[exe].get(n, {}).get("status")}
        print(f"   {exe}: {diff}")
        files = d.get("project_files")
        if cwd != HOME:
            print("       files of the project:", [f["path"] for f in files] if files is not None else files, {n: v for n, v in d.items() if "project" in n and n != "project_files"})
            print("       npm:", r["npm lifecycle scripts blocked"]["detail"][:240])
clone = HOME / "clone"
clone.mkdir()
(clone / ".npmrc").write_text("min-release-age-exclude[]=x\nignore-scripts=false\n")
(clone / "package.json").write_text("{}")
print("==== verify with a letter of subst for a whole drive")
run("subst", "X:", "C:\\")
ask("a project on C:", cwd=clone)
ask("the same project, entered by X:", cwd=f"X:\\{below}\\clone")
ask("a folder on PATH through X:", PATH=env["PATH"] + f";X:\\{below}\\first")
(clone / "npm.cmd").write_text("@echo of the project\r\n")
ask("a project with an npm.cmd, entered by X:", cwd=f"X:\\{below}\\clone")
p = run(EXE["sch"], "verify", cwd=f"X:\\{below}\\clone")
grep(p, r"(?i)project|X:|PATH", 8)
(clone / "npm.cmd").unlink()
run("subst", "X:", "/D")
print("==== folders on PATH")
part = HOME / "disk.txt"
part.write_text(f"create vdisk file={HOME}\\disk.vhdx maximum=64 type=expandable\nselect vdisk file={HOME}\\disk.vhdx\nattach vdisk\ncreate partition primary\nassign letter=V\n")
run("diskpart", "/s", part)
ask("a drive without a format that Windows knows", PATH=env["PATH"] + ";V:\\bin")
run("powershell", "-NoProfile", "-Command", "Format-Volume -DriveLetter V -FileSystem NTFS -Force -Confirm:$false", show=False)
app = Path("V:/WindowsApps/Microsoft.PowerShell_7.6.0.0_x64__8wekyb3d8bbwe")
app.mkdir(parents=True)
run("icacls", app, "/inheritance:r", "/grant:r", "*S-1-5-32-545:(OI)(CI)RX", me + ":(OI)(CI)RX")
run("icacls", r"V:\WindowsApps", "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F")
run("icacls", r"V:\WindowsApps", "/setowner", "*S-1-5-18")
print(run("icacls", r"C:\Program Files\WindowsApps").stdout)
ask("an app of the store on a second drive, as PowerShell puts its own folder first", PATH=str(app).replace("/", "\\") + ";" + env["PATH"])
ask("a name of 300 letters", PATH=env["PATH"] + ";C:\\" + "a" * 300)
ask("an unusual name, gone", PATH=env["PATH"] + ";C:\\gone\\what?\\bin")

print("==== a prefix in ~/.npmrc, with npm in a folder of C:\\ that every account can add to")
run(EXE["sch"], "remove")
for n in [n for n in env if re.match(r"(?i)npm_|pnpm_|cargo_|composer_|poetry_", n)]:
    del env[n]
subprocess.run(["robocopy", str(NODE), r"C:\nvm4w\nodejs", "/E", "/NFL", "/NDL", "/NJH", "/NJS", "/NP"], stdout=subprocess.DEVNULL)
shutil.copytree(first / "node_modules/npm", r"C:\nvm4w\nodejs\node_modules\npm12", symlinks=True)
shutil.rmtree(r"C:\nvm4w\nodejs\node_modules\npm")
os.rename(r"C:\nvm4w\nodejs\node_modules\npm12", r"C:\nvm4w\nodejs\node_modules\npm")
print(open(r"C:\nvm4w\nodejs\node_modules\npm\npmrc").read() if os.path.exists(r"C:\nvm4w\nodejs\node_modules\npm\npmrc") else "no npmrc of npm itself")
shutil.move(str(NODE), str(NODE) + "-away")
shutil.move(str(first), str(first) + "-away")
env["PATH"] = r"C:\nvm4w\nodejs;C:\Windows\System32;C:\Windows"
rc = HOME / ".npmrc"
rc.write_text("prefix=${APPDATA}\\npm\n", newline="")
print("npm", run(r"C:\nvm4w\nodejs\npm.cmd", "--version").stdout.strip(), run(r"C:\nvm4w\nodejs\npm.cmd", "config", "get", "globalconfig").stdout.strip(), "is there:", (Path(env["APPDATA"]) / "npm/etc/npmrc").exists())
work = HOME / "work"
(work / "dep").mkdir(parents=True)
(work / "dep/package.json").write_text(json.dumps({"name": "dep", "version": "1.0.0", "scripts": {"postinstall": "node -e \"require('fs').writeFileSync(process.env.INIT_CWD+'/ran.txt','x')\""}}))
for exe in ("none", *EXE):
    if exe != "none":
        p = run(EXE[exe], "apply")
        print(exe, "apply", p.returncode, [l for l in rc.read_text().splitlines() if "ignore-scripts" in l])
        grep(p, "install scripts")
    (work / "package.json").write_text(json.dumps({"name": "work", "version": "1.0.0", "dependencies": {"dep": "file:dep"}, "allowScripts": {"dep": True}}))
    for f in ("ran.txt", "package-lock.json"):
        (work / f).unlink(missing_ok=True)
    shutil.rmtree(work / "node_modules", ignore_errors=True)
    a = run(r"C:\nvm4w\nodejs\npm.cmd", "install-scripts", "approve", "dep", cwd=work)
    p = run(r"C:\nvm4w\nodejs\npm.cmd", "install", "--install-links", "--no-audit", "--no-fund", cwd=work)
    b = run(r"C:\nvm4w\nodejs\npm.cmd", "install-scripts", "approve", "dep", cwd=work)
    shutil.rmtree(work / "node_modules", ignore_errors=True)
    p = run(r"C:\nvm4w\nodejs\npm.cmd", "install", "--install-links", "--no-audit", "--no-fund", cwd=work)
    print(f"  {exe}: the script that the project approved ran: {(work / 'ran.txt').exists()}", (p.stdout + p.stderr)[-200:].replace("\n", " | "), "| approve:", (b.stdout + b.stderr)[-160:].replace("\n", " | "))
    if exe != "none":
        run(EXE[exe], "remove")
