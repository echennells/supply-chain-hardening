import ctypes, json, os, re, subprocess, sys
from pathlib import Path
HOME = Path(os.environ["USERPROFILE"])
ordinary = "ordinary" in sys.argv
WHERE = sys.argv[2] if ordinary else r"C:\sch"
EXE = {"sch": WHERE + r"\sch.exe", "earlier": r"C:\earlier\sch.exe"}
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
machine = env["PATH"]
NODE = r"C:\Program Files\nodejs"
me = f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}"
def run(*c, cwd=HOME, show=False, **more):
    p = subprocess.run([str(x) for x in c], cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    if show:
        print("$", *c, "->", p.returncode, (p.stdout[-500:] + p.stderr[-500:]).strip())
    return p
first = HOME / "first"
run(NODE + r"\npm.cmd", "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(first), "pnpm@11.29.1", "npm@12.2.3", show=True)
env["PATH"] = f"{first};{NODE};C:\\Windows\\System32;C:\\Windows"
run(WHERE + r"\sch.exe", "apply")
import winreg
with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
    for i in range(winreg.QueryInfoKey(k)[1]):
        n, v, _ = winreg.EnumValue(k, i)
        if re.match(r"(?i)npm_|pnpm_|cargo_|composer_|poetry_", n):
            env[n] = v
def rows(exe, cwd=HOME, **more):
    p = run(EXE[exe], "verify", "--json", cwd=cwd, **more)
    try:
        return {r["protection"]: r for r in json.loads(p.stdout)["rows"]}
    except Exception:
        return {"?": {"status": "?", "detail": (p.stdout + p.stderr)[-300:]}}
base = {exe: rows(exe) for exe in ("earlier", "sch")}
for exe in base:
    print(exe, "usual:", {n: r["status"] for n, r in base[exe].items() if r["status"] != "N/A"})
def ask(title, path=None, cwd=HOME, **more):
    if path is not None:
        more["PATH"] = path
    said = []
    for exe in ("earlier", "sch"):
        r = rows(exe, cwd, **more)
        said.append({n: (base[exe].get(n, {}).get("status"), x["status"], x["detail"][-160:]) for n, x in r.items() if x["status"] != base[exe].get(n, {}).get("status")})
    short = lambda d: {n: f"{a}->{b}" for n, (a, b, _) in d.items()}
    print("==", title, "| the same in both" if short(said[0]) == short(said[1]) else "| DIFFERENT")
    print("   earlier:", short(said[0]))
    if short(said[0]) != short(said[1]):
        print("   sch:    ", short(said[1]))
        for n, v in list(said[1].items())[:2]:
            print("       ", n, v[2])
def attributes(p):
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.GetFileAttributesW.restype = ctypes.c_uint32
    a = k.GetFileAttributesW(p)
    return hex(a) if a != 0xffffffff else f"error {ctypes.get_last_error()}"
def end(title, entry):
    print("  ", entry[:100], "attributes:", attributes(entry[:300]))
    ask(title + ", at the end", env["PATH"] + ";" + entry)

usual = [r"C:\Windows\System32\config\systemprofile\AppData\Local\Microsoft\WindowsApps", r"C:\Users\runneradmin\.cargo\bin", r"C:\Users\runneradmin\AppData\Local\Microsoft\WindowsApps",
         str(HOME / r"AppData\Local\Microsoft\WindowsApps"), r"C:\Users\runneradmin\.dotnet\tools", r"C:\Program Files\WindowsApps", r"C:\System Volume Information", r"C:\Windows\System32\config", r"C:\Windows\System32\config\systemprofile"]
store = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-AppxPackage | Where-Object InstallLocation -like '*WindowsApps*' | Select-Object -First 2).InstallLocation"], capture_output=True, text=True).stdout.split("\n")
usual += [s.strip() for s in store if s.strip()]
for e in usual:
    end("a folder that PATH can have", e)
print("== the whole PATH of the machine")
ask("the machine's PATH behind", env["PATH"] + ";" + machine)
for title, e in (("a folder that is gone", r"C:\gone\bin"), ("a drive that is not there", r"Q:\bin"), ("quotes", f'"{NODE}"'), ("a variable that is not set", r"%NOWHERE%\bin"),
                 ("a dot at the end", NODE + "."), ("a space at the end", NODE + " "), ("a trailing backslash", NODE + "\\"), ("a file", NODE + r"\node.exe"),
                 ("a name of 300 letters", "C:\\" + "a" * 300), ("a path of 5000 letters", "C:\\" + "\\".join(["abcdefgh"] * 555)), ("only a drive", "C:"), ("the top", "C:\\")):
    end(title, e)
ask("a PATH of 30000 letters", env["PATH"] + ";" + ";".join(f"C:\\gone\\folder-{i:04}" for i in range(1350)))

if not ordinary:
    def share():
        (HOME / "shared").mkdir(exist_ok=True)
        run("net", "share", f"tools={HOME}\\shared", "/grant:everyone,full", show=True)
        run("net", "use", "Z:", r"\\localhost\tools", "/persistent:yes", show=True)
    share()
    end("a share that is there", "Z:\\")
    end("a folder that is not on the share", "Z:\\bin")
    run("net", "share", "tools", "/delete", "/y", show=True)
    end("a share that is no longer given", "Z:\\bin")
    end("a share that is no longer given", "Z:\\")
    share()
    run("powershell", "-NoProfile", "-Command", "Stop-Service LanmanServer -Force", show=True)
    end("a share of a machine that does not answer", "Z:\\bin")
    run("powershell", "-NoProfile", "-Command", "Start-Service LanmanServer", show=True)
    run("net", "use", "Z:", "/delete", "/y", show=True)
    part = HOME / "disk.txt"
    part.write_text(f"create vdisk file={HOME}\\disk.vhdx maximum=64 type=expandable\nselect vdisk file={HOME}\\disk.vhdx\nattach vdisk\ncreate partition primary\nassign letter=V\n")
    run("diskpart", "/s", part, show=True)
    end("a drive without a format", "V:\\bin")
    run("subst", "X:", "C:\\")
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    def device(letter):
        b = ctypes.create_unicode_buffer(1000)
        k.QueryDosDeviceW(letter, b, 1000)
        return b.value
    print("X:", device("X:"))
    end("a letter of subst for a whole drive", r"X:\Program Files\nodejs")
    run("subst", "X:", "/D")
    for flags, target in ((0, "C:"), (0, "C:\\"), (0, "C:\\Program Files"), (1, device("C:")), (1, r"\GLOBAL??\C:"), (1, r"\??\GLOBALROOT" + device("C:"))):
        print("define", flags, target, k.DefineDosDeviceW(flags, "X:", target), device("X:"), "there:", os.path.exists(r"X:\Program Files\nodejs\node.exe"), os.path.exists(r"X:\nodejs\node.exe"))
        end("a letter for " + target, r"X:\nodejs" if "Files" in target else r"X:\Program Files\nodejs")
        ask("the first folder on PATH behind that letter", (r"X:" + str(first)[2:]) + ";" + env["PATH"])
        k.DefineDosDeviceW(2, "X:", None)

print("== a project with programs of its own, in different places")
names = "npm pnpm yarn pip python py uv bundle gem cargo go composer poetry deno bun mvn gradle dotnet node ruby php java".split()
def project(d):
    d.mkdir(parents=True, exist_ok=True)
    for n in names:
        (d / f"{n}.cmd").write_text("@echo of the project\r\n")
def left(title, cwd=HOME, **more):
    for exe in ("earlier", "sch"):
        r = rows(exe, cwd, **more)
        print("==", title, exe, "still OK:", [n for n, x in r.items() if x["status"] == "OK"])
        print("     others:", {n: x["status"] for n, x in r.items() if x["status"] in ("WEAK", "GAP")})
        if n_ := r.get("npm lifecycle scripts blocked"):
            print("     npm:", n_["detail"][:300])
closed = HOME / "closed"
project(closed / "project")
run("icacls", closed / "project", "/inheritance:r", "/grant:r", me + ":(OI)(CI)F")
run("icacls", closed, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F")
run("icacls", closed, "/setowner", "*S-1-5-18")
print("closed:", run("cmd", "/d", "/c", "dir", str(closed)).returncode, "npm there:", run("cmd", "/d", "/c", "npm --version", cwd=closed / "project").stdout.strip())
left("a project below a closed folder", closed / "project")
left("the same first on PATH", HOME, PATH=str(closed / "project") + ";" + env["PATH"])
left("the same second on PATH", HOME, PATH=str(first) + ";" + str(closed / "project") + ";" + env["PATH"])
plain = HOME / "plain"
project(plain)
left("a usual project", plain)
for n in names:
    run("icacls", plain / f"{n}.cmd", "/deny", me + ":(RC)")
print("npm there:", run("cmd", "/d", "/c", "npm --version", cwd=plain).stdout.strip())
left("programs whose access list sch may not read", plain)
print("== a settings file that the tool reads and sch cannot look at")
if not ordinary:
    for n in names:
        (plain / f"{n}.cmd").rename(plain / f"real-{n}.txt")
        prev = f"real-{n}.txt"
        for i in range(41):
            os.symlink(prev, plain / f"{n}-{i}")
            prev = f"{n}-{i}"
        os.symlink(prev, plain / f"{n}.cmd")
    print("npm there:", run("cmd", "/d", "/c", "npm --version", cwd=plain).stdout.strip())
    left("programs behind 42 links", plain)
    left("such a folder first on PATH", HOME, PATH=str(plain) + ";" + env["PATH"])
