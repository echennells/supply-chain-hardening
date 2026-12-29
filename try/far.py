import json, os, re, subprocess, winreg
from pathlib import Path
HOME = Path(os.environ["USERPROFILE"])
SCH = r"C:\sch\sch.exe"
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
def run(*c, cwd=HOME, show=False, **more):
    p = subprocess.run([str(x) for x in c], cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    if show:
        print("$", *c, "->", p.returncode, (p.stdout[-900:] + p.stderr[-900:]).strip())
    return p
def notes(p, what):
    for l in (p.stdout + p.stderr).splitlines():
        if re.search(what, l):
            print("      ", l[:420])
roam, data = HOME / "roam", HOME / "localdata"
for d in (roam / "Composer", roam / "pypoetry", data / "pnpm/config"):
    d.mkdir(parents=True)
(roam / "Composer/config.json").write_text('{"config": {"policy": {"cooldown": {"period": 2592000, "block": true}}}}')
(roam / "pypoetry/config.toml").write_text("[solver]\nmin-release-age = 30\n")
(data / "pnpm/config/config.yaml").write_text("minimumReleaseAge: 43200\n")
far = lambda p: r"\\localhost\C$" + str(p)[2:]
W = r"(?i)network share|cannot read your settings|COMPOSER_POLICY_COOLDOWN_PERIOD|POETRY_SOLVER|pnpm_config_minimum_release_age=|refused|longer"
def values(p):
    return re.findall(r"(?m)variable +((?:COMPOSER_POLICY_COOLDOWN_PERIOD|POETRY_SOLVER_MIN_RELEASE_AGE|pnpm_config_minimum_release_age|CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE|NPM_CONFIG_MIN_RELEASE_AGE)=.*)", p.stdout)
def case(title, **more):
    print("==", title, more)
    p = run(SCH, "apply", **more)
    print("    apply", p.returncode, values(p))
    notes(p, W)
    q = run(SCH, "verify", **more)
    notes(q, r"(?i)composer publish|poetry|pnpm age")
    print("    remove", run(SCH, "remove", **more).returncode)
case("the folders on C:", APPDATA=str(roam), LOCALAPPDATA=str(data))
case("COMPOSER_HOME on a share", COMPOSER_HOME=far(roam / "Composer"))
case("APPDATA on a share", APPDATA=far(roam))
case("LOCALAPPDATA on a share", LOCALAPPDATA=far(data))
print("== what the tools take, with APPDATA on that share")
composer = subprocess.run(["where", "composer"], capture_output=True, text=True).stdout.splitlines()
print(composer)
for more in ({}, {"COMPOSER_POLICY_COOLDOWN_PERIOD": "172800"}):
    p = run(os.environ["COMSPEC"], "/d", "/c", "composer config --global policy", APPDATA=far(roam), **more)
    print("   composer", more, p.stdout.strip()[-200:], p.stderr.strip()[-300:])
venv = HOME / "venv"
run(os.sys.executable, "-m", "venv", venv)
run(venv / "Scripts/python.exe", "-m", "pip", "install", "-q", "poetry", show=True)
poetry = venv / "Scripts/poetry.exe"
print("== the Roaming folder of the account moved to a share, as companies do")
KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
run("net", "share", f"roam={roam}", "/grant:everyone,full", show=True)
with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_ALL_ACCESS) as k:
    was = winreg.QueryValueEx(k, "AppData")
    winreg.SetValueEx(k, "AppData", 0, winreg.REG_EXPAND_SZ, r"\\localhost\roam")
try:
    print("Windows says", run("powershell", "-NoProfile", "-Command", "[Environment]::GetFolderPath('ApplicationData')").stdout.strip())
    more = {"APPDATA": r"\\localhost\roam"}
    print("poetry:", run(poetry, "--version", **more).stdout.strip(), "the wait of the person:", run(poetry, "config", "solver.min-release-age", **more).stdout.strip(),
          "| with the variable of sch:", run(poetry, "config", "solver.min-release-age", POETRY_SOLVER_MIN_RELEASE_AGE="2", **more).stdout.strip())
    case("a moved Roaming folder", **more)
finally:
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_ALL_ACCESS) as k:
        winreg.SetValueEx(k, "AppData", 0, was[1], was[0])

print("== a volume in a folder, whose disk is taken away")
mount = HOME / "mounted"
mount.mkdir()
part = HOME / "disk.txt"
part.write_text(f"create vdisk file={HOME}\\disk.vhdx maximum=64 type=expandable\nselect vdisk file={HOME}\\disk.vhdx\nattach vdisk\ncreate partition primary\nformat fs=ntfs quick label=second\nassign mount={mount}\n")
run("diskpart", "/s", part)
me = f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}"
(mount / "ann/cargo").mkdir(parents=True)
run("icacls", mount / "ann", "/inheritance:r", "/grant:r", me + ":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F")
more = {"CARGO_HOME": str(mount / "ann/cargo")}
p = run(SCH, "apply", **more); print("apply", p.returncode, (mount / "ann/cargo/config.toml").exists()); notes(p, "refused")
part.write_text(f"select vdisk file={HOME}\\disk.vhdx\ndetach vdisk\n"); run("diskpart", "/s", part)
print("still a link:", os.path.lexists(mount), os.path.exists(mount))
p = run(SCH, "remove"); print("remove", p.returncode); notes(p, "(?i)cargo|mounted")
part.write_text(f"select vdisk file={HOME}\\disk.vhdx\nattach vdisk\n"); run("diskpart", "/s", part)
print("back:", os.path.exists(mount / "ann"))
p = run(SCH, "remove"); print("remove", p.returncode); notes(p, "(?i)cargo|mounted|^sch:")
print("left:", list((mount / "ann/cargo").glob("*")) if mount.exists() else None)
