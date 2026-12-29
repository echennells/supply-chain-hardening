"""drives.py SCH PART...: a home folder, a tool's folder, a project and sch itself on other drives.

It makes a network share, disks with FAT32, exFAT and ReFS, a Dev Drive and a
volume that lies in a folder and has no letter. Where sch can keep settings, it
must write them, the tools must read them, and sch remove must put all back.
Where it cannot, it must say why and change nothing, and verify must not say OK
for settings that a tool does not read. For a machine that is thrown away, with
an administrator.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SCH = str(Path(sys.argv[1]).resolve())
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
NPM, PNPM, PIP = "npm age gate", "pnpm age gate", "pip native age gate"
SHARE = r"\\localhost\shared"
NO_PERMISSIONS = "on a drive without permissions, as FAT32 and exFAT are"
REFS, DEV = "-FileSystem ReFS", "-DevDrive"
ELSEWHERE = r"C:\elsewhere"  # to run in: a folder of no project and above no home folder
failures = []


def check(ok, what, found=None):
    print(("ok      " if ok else "FAILED  ") + what, flush=True)
    if not ok:
        failures.append(what)
        if found:
            print("   ", str(found)[:3000])


def run(*cmd, cwd=None, input=None, **more):
    p = subprocess.run(cmd, cwd=cwd or ELSEWHERE, env={k: v for k, v in {**env, **more}.items() if v is not None}, input=input,
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    return p.returncode, p.stdout + p.stderr


def must(*cmd, **more):
    code, out = run(*cmd, **more)
    if code:
        sys.exit(f"{cmd}: exit {code}\n{out}")
    return out


def powershell(text):
    # PowerShell 7 hands over its own module folders, which are not for this one.
    return must("powershell", "-NoProfile", "-Command", "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; " + text, PSMODULEPATH=None)


def disk(letter, megabytes, how):
    file = rf"C:\{letter}.vhdx"
    must("diskpart", input=f'create vdisk file="{file}" maximum={megabytes} type=expandable\nselect vdisk file="{file}"\nattach vdisk\ncreate partition primary\nassign letter={letter}\n')
    # Windows 10 Pro makes no ReFS and knows no Dev Drive. The drive is NTFS then, and left out below.
    code, out = run("powershell", "-NoProfile", "-Command", f"$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; Format-Volume -DriveLetter {letter} {how} -Force -Confirm:$false", PSMODULEPATH=None)
    if code and how not in (REFS, DEV):
        sys.exit(out)
    if code:
        print(f"left out: this Windows does not do {how}: {' '.join(out.split())[:200]}")
        powershell(f"Format-Volume -DriveLetter {letter} -FileSystem NTFS -Force -Confirm:$false")
    return not code


def own(folder):
    must("icacls", folder, "/inheritance:r", "/remove", "*S-1-1-0", "*S-1-5-11", "*S-1-5-32-545", "*S-1-3-0",
         "/grant:r", f"{env['USERNAME']}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")


def tree(*tops):
    """What is in these folders and where Java looks, with the access lists."""
    found = {}
    for top in map(str, (*tops, HOME / ".m2", HOME / ".gradle/init.d")):
        temp = Path(top, "AppData", "Local", "Temp")  # npm and pip leave something there
        for left in temp.iterdir() if temp.is_dir() else ():
            if "sch" in left.name:
                found[str(left)] = "left by sch"
            shutil.rmtree(left) if left.is_dir() else left.unlink()
        for folder, _, files in os.walk(top):
            found[folder] = "folder"
            for f in files:
                found[os.path.join(folder, f)] = hashlib.sha256(Path(folder, f).read_bytes()).hexdigest()
        found[top + " rights"] = run("icacls", top, "/T", "/C", "/Q")[1]
    return found


def same(before, tops, what, below=""):
    before, after = ({k: v for k, v in found.items() if k.startswith(below)} for found in (before, tree(*tops)))
    lines = {name: {f"{k}: {line}" for k, v in tree.items() for line in v.splitlines()} for name, tree in (("gone", before), ("new", after))}
    check(before == after, what, {"gone": sorted(lines["gone"] - lines["new"]), "new": sorted(lines["new"] - lines["gone"])})


def sch(*args, exe=SCH, **more):
    return run(exe, *args, **more)


def rows(exe=SCH, **more):
    code, out = run(exe, "verify", "--json", **more)
    if not out.startswith("{"):
        return {}, {}, out
    d = json.loads(out)
    return d, {r["protection"]: r for r in d["rows"]}, out


def honest(what, found, tools=(), **more):
    """Where verify says OK, the tool itself must report the setting in this session. These tools must do so in any case."""
    for row, command, want in ((NPM, "npm config get min-release-age", "2"), (PNPM, "pnpm config get minimumReleaseAge", "2880"), (PIP, "pip config get global.uploaded-prior-to", "P2D")):
        if row in tools or found.get(row, {}).get("status") == "OK":
            said = run("cmd", "/c", command, **{**more, "NPM_CONFIG_CACHE": ELSEWHERE + r"\cache"})[1].strip()  # npm keeps a log there
            check(said == want, f"{what}: {row} is {found.get(row, {}).get('status')}, and the tool has the setting", said)


def person(home):
    """A home folder with settings of its own, and what a session there has."""
    roaming, local = os.path.join(home, "AppData", "Roaming"), os.path.join(home, "AppData", "Local")
    os.makedirs(os.path.join(roaming, "go"))
    os.makedirs(os.path.join(local, "Temp"))
    Path(home, ".npmrc").write_text("fund=false\r\n", newline="")
    Path(roaming, "go", "telemetry").write_text("off\n", newline="")
    return {"USERPROFILE": home, "APPDATA": roaming, "LOCALAPPDATA": local, "TEMP": local + r"\Temp", "TMP": local + r"\Temp", "HOMEDRIVE": None, "HOMEPATH": None}


def fresh(name):
    home = rf"C:\homes\{name}"
    os.makedirs(home)
    own(home)
    return home, person(home)


def works(what, tops, before, **more):
    code, out = sch("apply", **more)
    check(code == 0, f"{what}: apply ends well", out)
    code, out = sch("apply", **more)
    check(code == 0 and "created" not in out and "replaced" not in out, f"{what}: a second apply changes nothing", out)
    _, found, out = rows(**more)
    check(all(found.get(r, {}).get("status") == "OK" for r in (NPM, PNPM, PIP)), f"{what}: npm, pnpm and pip are OK", [found.get(r) for r in (NPM, PNPM, PIP)] or out)
    honest(what, found, (NPM, PNPM, PIP), **more)
    code, out = sch("remove", **more)
    check(code == 0, f"{what}: remove ends well", out)
    same(before, tops, f"{what}: all is as before")


os.makedirs(ELSEWHERE)
own(ELSEWHERE)
disk("F", 300, "-FileSystem FAT32")
disk("X", 300, "-FileSystem exFAT")
refs, dev = disk("R", 3000, REFS), disk("V", 60000, DEV)
disk("N", 300, "-FileSystem NTFS")
own("N:\\")
os.makedirs(r"C:\volume")
own(r"C:\volume")  # others could lead the folder elsewhere: apply refuses one that is open to them
powershell(r"$p = Get-Partition -DriveLetter N; Add-PartitionAccessPath -DiskNumber $p.DiskNumber -PartitionNumber $p.PartitionNumber -AccessPath C:\volume; Remove-PartitionAccessPath -DiskNumber $p.DiskNumber -PartitionNumber $p.PartitionNumber -AccessPath N:\ ")
for folder in ("C:\\shared", "C:\\homes", "C:\\substituted"):
    os.makedirs(folder)
    own(folder)
# A folder with the rights that Windows gives on a new drive.
os.makedirs(r"V:\as-usual\cargo")
must("icacls", r"V:\as-usual", "/inheritance:d")
for folder in ("R:\\", "V:\\"):
    own(folder)
powershell(r"New-SmbShare -Name shared -Path C:\shared -FullAccess Everyone")
must("net", "use", "Z:", SHARE)
must("subst", "S:", r"C:\substituted")
KEEPS = {"a mapped share": "Z:\\", **({"ReFS": "R:\\"} if refs else {}), **({"a Dev Drive": "V:\\"} if dev else {}), "a drive of subst": "S:\\", "a volume in a folder": "C:\\volume\\"}
KEEPS_NONE = {"FAT32": "F:\\", "exFAT": "X:\\"}

newer = r"C:\newer"
must(sys.executable, "-m", "venv", newer)
must(newer + r"\Scripts\python.exe", "-m", "pip", "install", "-q", "pip==26.3.1")
must(shutil.which("npm"), "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", r"C:\programs", "npm@12.2.3", "pnpm@11.29.1")
own(newer)
own(r"C:\programs")
env["PATH"] = os.pathsep.join([newer + r"\Scripts", r"C:\programs"] + [d for d in env["PATH"].split(os.pathsep) if d.rstrip("\\").lower() != r"c:\windows"])


def homes():
    for name, top in KEEPS.items():
        home = top + "ann"
        more = person(home)
        works(f"the home folder on {name}", [home], tree(home), **more)
    for name, top in KEEPS_NONE.items():
        home = top + "ann"
        more = person(home)
        before = tree(home)
        code, out = sch("apply", **more)
        check(code == 1 and NO_PERMISSIONS in out and "another account" not in out, f"the home folder on {name}: apply is refused and says why", out)
        same(before, [home], f"the home folder on {name}: apply changed nothing")
        _, found, out = rows(**more)
        check(all(found.get(r, {}).get("status") in ("GAP", "WEAK") for r in (NPM, PNPM, PIP)), f"the home folder on {name}: verify says that nothing protects", [found.get(r) for r in (NPM, PNPM, PIP)] or out)
        code, out = sch("remove", **more)
        same(before, [home], f"the home folder on {name}: remove changed nothing")
    home = SHARE + r"\bob"
    more = person(home)
    before = tree(home)
    for command in ("apply", "verify", "remove"):
        code, out = sch(command, **more)
        check(code != 0 and "network share" in out, f"the home folder on a share: {command} is refused and says why", out)
    same(before, [home], "the home folder on a share: nothing changed")


def variables():
    # npm, Bundler and RubyGems take HOME before USERPROFILE.
    home, more = fresh("ann")
    for name, top in KEEPS.items():
        other = top + "home"
        person(other)
        works(f"HOME on {name}", [home, other], tree(home, other), HOME=other, **more)
    for name, top in {**KEEPS_NONE, "a share": SHARE + "\\"}.items():
        other = top + "home2"
        person(other)
        before = tree(home, other)
        code, out = sch("apply", HOME=other, **more)
        check(code == 0 and "no settings for npm, Bundler and RubyGems" in out, f"HOME on {name}: apply says what is left out", out)
        same(before, [other], f"HOME on {name}: nothing changed there", below=other)
        honest(f"HOME on {name}", rows(HOME=other, **more)[1], HOME=other, **more)
        check(sch("remove", HOME=other, **more)[0] == 0, f"HOME on {name}: remove ends well")
        same(before, [home, other], f"HOME on {name}: all is as before")

    # The drive for the home folders of a company, which is away with its network.
    code, out = sch("apply", **more)
    check(code == 0, "apply ends well", out)
    usual = rows(**{**more, "HOMEDRIVE": "C:", "HOMEPATH": r"\homes\ann"})[1]
    os.makedirs(r"Z:\company")
    for what, drive, path, fine in (("a company's drive", "Z:", r"\company", True), ("a drive that is away", "Q:", "\\", True), ("a drive without permissions", "F:", "\\", False), ("a folder that is not there", "C:", r"\none", False)):
        found = rows(**{**more, "HOMEDRIVE": drive, "HOMEPATH": path})[1]
        lower = [r for r in usual if (usual[r]["status"], found[r]["status"]) == ("OK", "WEAK")]
        check(bool(lower) != fine, f"HOMEDRIVE on {what} {'lowers no row' if fine else 'lowers rows'}", lower)
    check(sch("remove", **more)[0] == 0, "remove ends well")

    # The share is gone while the settings lie on it.
    other = "Z:\\home"
    before = tree(home, other)
    check(sch("apply", HOME=other, **more)[0] == 0, "apply ends well")
    # The letter is there, and the machine with the share does not answer.
    powershell("Stop-Service LanmanServer -Force")
    code, out = sch("remove", HOME=other, **more)
    check(code == 1 and rf"Z:\home\.npmrc: cannot be reached: Z:\ is not there now" in out and "connect it and run sch remove again" in out and "by hand" not in out, "remove says so when the server is away, and what to do", out)
    powershell("Start-Service LanmanServer")
    must("net", "use", "Z:", "/delete", "/y")
    code, out = sch("remove", HOME=other, **more)
    check(code == 1 and all(rf"Z:\home\{f}: cannot be reached: Z:\ is not there now" in out for f in (".npmrc", ".gemrc", r".bundle\config")), "remove without the share names what it cannot reach", out)
    must("net", "use", "Z:", SHARE)
    code, out = sch("remove", HOME=other, **more)
    check(code == 0, "remove ends well when the share is back", out)
    same(before, [home, other], "all is as before")


def folders():
    home, more = fresh("ann")
    base = rows(**more)[1]
    settings = {"CARGO_HOME": "cargo", "GRADLE_USER_HOME": "Gradle", "COMPOSER_HOME": "Composer", "XDG_CONFIG_HOME": "pnpm"}
    for name, top in KEEPS.items():
        there = {n: rf"{top}tools\{n}" for n in (*settings, "APPDATA", "LOCALAPPDATA")}
        for d in there.values():
            os.makedirs(d)
        before = tree(home, top + "tools")
        code, out = sch("apply", **{**more, **there})
        check(code == 0, f"tools' folders on {name}: apply ends well", out)
        for f in (r"CARGO_HOME\config.toml", r"GRADLE_USER_HOME\init.d\supply-chain-security.gradle", r"XDG_CONFIG_HOME\pnpm\config.yaml", r"APPDATA\uv\uv.toml", r"APPDATA\go\env"):
            check(Path(top, "tools", f).is_file(), f"tools' folders on {name}: {f} is written", out)
        found = rows(**{**more, **there})[1]
        # sch does not vouch for a session with these variables, so no row is OK.
        check(all(found[r]["status"] != "OK" for r in (NPM, PNPM, PIP)) and found[NPM]["status"] == "WEAK", f"tools' folders on {name}: verify finds the settings and names the variables", [found[r] for r in (NPM, PNPM, PIP)])
        honest(f"tools' folders on {name}", found, (NPM, PNPM, PIP), **{**more, **there})
        code, out = sch("remove", **{**more, **there})
        check(code == 0, f"tools' folders on {name}: remove ends well", out)
        same(before, [home, top + "tools"], f"tools' folders on {name}: all is as before")
    for name, top in KEEPS_NONE.items():
        for n in (*settings, "APPDATA", "LOCALAPPDATA"):
            os.makedirs(rf"{top}tools\{n}")
            before = tree(home, top + "tools")
            code, out = sch("apply", **{**more, n: rf"{top}tools\{n}"})
            # The record itself would lie below XDG_CONFIG_HOME.
            unchanged = "user files left alone" if n == "XDG_CONFIG_HOME" else "nothing was changed"
            check(code == 1 and NO_PERMISSIONS in out and unchanged in out, f"{n} on {name}: apply is refused and says why", out)
            same(before, [home, top + "tools"], f"{n} on {name}: nothing changed")
        caches = {n: rf"{top}cache\{n}" for n in ("UV_CACHE_DIR", "NPM_CONFIG_CACHE", "PIP_CACHE_DIR")}
        check(sch("apply", **more, **caches)[0] == 0, f"caches on {name} stop no apply")
        check(sch("remove", **more, **caches)[0] == 0, f"caches on {name} stop no remove")
    # On a new drive every account can change what another one makes there.
    print(must("icacls", r"V:\as-usual"))
    before = tree(home, r"V:\as-usual")
    code, out = sch("apply", CARGO_HOME=r"V:\as-usual\cargo", **more)
    check(code == 1 and "which other accounts can change" in out and "nothing was changed" in out, "CARGO_HOME in a folder that others can change: apply is refused and says why", out)
    same(before, [home, r"V:\as-usual"], "CARGO_HOME in a folder that others can change: nothing changed")
    before = tree(home)
    for n, tool in settings.items():
        far = {**more, n: rf"{SHARE}\tools\{n}"}
        code, out = sch("apply", **far)
        check(code == 0 and re.search(rf"no settings for .*{tool}.*{n}", out), f"{n} on a share: apply says what is left out", out)
        found = rows(**far)[1]
        honest(f"{n} on a share", found, **far)
        row = {"CARGO_HOME": "cargo publish-age gate", "GRADLE_USER_HOME": "gradle HTTPS-only repos", "COMPOSER_HOME": "composer plugin execution blocked", "XDG_CONFIG_HOME": PNPM}[n]
        check(found[row]["status"] == "GAP" or base[row]["status"] == "N/A", f"{n} on a share: verify shows a GAP for {tool}", found[row])
        check(sch("remove", **far)[0] == 0, f"{n} on a share: remove ends well")
        same(before, [home], f"{n} on a share: all is as before")


def projects():
    home, more = fresh("ann")
    code, out = sch("apply", **more)
    check(code == 0, "apply ends well", out)
    base = rows(**more)[1]
    for name, top in {"the usual drive": "C:\\homes\\", **KEEPS, **KEEPS_NONE, "a share": SHARE + "\\far-"}.items():
        project = top + "project"
        os.makedirs(project + r"\sub")
        d, found, out = rows(cwd=project, **more)
        lower = [r for r in base if ORDER[found.get(r, base[r])["status"]] > ORDER[base[r]["status"]]]
        check(d and not lower, f"a project on {name} changes no row by its place", [found.get(r) for r in lower] or out)
        Path(project, ".npmrc").write_text("min-release-age=0\nregistry=https://other.example.test/\n")
        d, found, out = rows(cwd=project + r"\sub", **more)
        text = sch("verify", cwd=project + r"\sub", **more)[1]
        if name == "a share":
            check(d.get("project_files") is None and "did not look for one" in text, f"a project on {name}: verify says that it did not look", text)
            continue
        check([f["path"] for f in d.get("project_files") or []] != [] and "other.example.test" in text, f"a project on {name}: verify names its settings", text)
        Path(project, "npm.cmd").write_text(f"@echo ran > {project}\\ran\r\n")
        found = rows(cwd=project, **more)[1]
        check(found[NPM]["status"] == "GAP" and not Path(project, "ran").exists(), f"a project on {name}: its npm.cmd is seen and not run", found[NPM])
    # Tools look above the link through which a folder was entered.
    os.makedirs(r"C:\homes\way")
    os.makedirs(r"R:\place\project")
    Path(r"C:\homes\way\.npmrc").write_text("min-release-age=0\n")
    Path(r"R:\place\.npmrc").write_text("fund=false\n")
    must("cmd", "/c", "mklink", "/J", r"C:\homes\way\link", r"R:\place\project")
    said = run("cmd", "/c", "npm config get min-release-age", cwd=r"C:\homes\way\link", **more)[1].strip()
    found = [f["path"] for f in rows(cwd=r"C:\homes\way\link", **more)[0].get("project_files") or []]
    check(found == [r"C:\homes\way\.npmrc"], f"a project behind a link: verify names the settings above the link (npm says {said})", found)


def program():
    home, more = fresh("ann")
    for name, top in {**KEEPS, **KEEPS_NONE, "a share": SHARE + "\\"}.items():
        exe = top + "sch.exe"
        shutil.copy(SCH, exe)
        before = tree(home)
        for command in (["preflight"], ["apply"], ["verify", "--json"], ["remove"]):
            code, out = run(exe, *command, **more)
            check(code == 0 or command[0] == "verify" and out.startswith("{"), f"sch.exe on {name}: {command[0]} works", out)
        same(before, [home], f"sch.exe on {name}: all is as before")


ORDER = {"OK": 0, "WEAK": 1, "GAP": 2, "N/A": 3}
for part in sys.argv[2:]:
    {"homes": homes, "variables": variables, "folders": folders, "projects": projects, "program": program}[part]()
print(f"\n{len(failures)} failed")
sys.exit(bool(failures))
