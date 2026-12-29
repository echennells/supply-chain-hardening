"""places.py SCH: settings and programs in places where another account can reach them, or where a path has two readings.

Links that others can change, links with "..", drives made with subst, mounted
volumes, a second drive as Windows 11 formats it, programs in C:\\ProgramData,
encrypted files and access lists. For a machine that is thrown away, as an
administrator.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SCH = str(Path(sys.argv[1]).resolve())
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|" \
       r"PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
CARGO = "cargo publish-age gate"
WAIT = '[registry]\nglobal-min-publish-age = "2 days"\n'
USERS, SIGNED_IN = "*S-1-5-32-545", "*S-1-5-11"
failures = []


def check(ok, what, found=None):
    print(("ok      " if ok else "FAILED  ") + what, flush=True)
    if not ok:
        failures.append(what)
        if found:
            print("   ", str(found)[-3000:])


def run(*cmd, **more):
    p = subprocess.run([str(c) for c in cmd], cwd=HOME, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    return p.returncode, p.stdout + p.stderr


def must(*cmd):
    code, out = run(*cmd)
    if code:
        sys.exit(f"{cmd}: {out}")
    return out


def cargo(**more):
    code, out = run(SCH, "verify", "--json", **more)
    return {r["protection"]: r for r in json.loads(out[out.index("{"):out.rindex("}") + 1])["rows"]}[CARGO]


def listed(path):
    return must("icacls", path)


def folder(path):
    path.mkdir(parents=True, exist_ok=True)
    return path


def private(path):
    folder(path)
    must("icacls", path, "/inheritance:r", "/grant:r", f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
    for who in (USERS, SIGNED_IN, "*S-1-3-0"):
        must("icacls", path, "/remove:g", who)
    return path


def junction(link, target):
    must("cmd", "/c", "mklink", "/J", link, target)


def apply(cargo_home, want, what):
    """apply with this CARGO_HOME writes its file there, or changes nothing at all"""
    code, out = run(SCH, "apply", CARGO_HOME=str(cargo_home))
    there = (Path(cargo_home) / "config.toml").exists()
    if want:
        check(code == 0 and there, what, out)
        run(SCH, "remove", CARGO_HOME=str(cargo_home))
    else:
        check(code != 0 and not there and "writable by others" in out and not (HOME / ".npmrc").exists(), what, out)


must("sc", "config", "EFS", "start=", "demand")

print("== a program in a folder where every account can add a file")
for name, starts in ((Path(env["PROGRAMDATA"]) / "marked", False), (Path(env["PROGRAMFILES"]) / "marked", True)):
    folder(name)
    marker = HOME / "marker.txt"
    marker.unlink(missing_ok=True)
    (name / "npm.cmd").write_text(f"@echo x>>{marker}\n@echo 11.21.3\n")
    out = [run(SCH, do, PATH=f"{name};{env['PATH']}") for do in ("preflight", "apply")]
    check(marker.exists() == starts, f"preflight and apply {'start' if starts else 'do not start'} npm in {name}", out)
    run(SCH, "remove")
    shutil.rmtree(name)

print("== links that others can change")
real = private(HOME / "real-cargo")
junction(r"C:\moved", real)
must("cmd", "/c", "move", r"C:\moved", HOME / "moved")
apply(HOME / "moved", False, r"a junction that was made in C:\ and moved here is refused")
junction(HOME / "own", real)
apply(HOME / "own", True, "a junction that only the account can change is followed")

print("== a link with .. behind a junction")
for base in ("seen", "behind"):
    folder(HOME / base)
folder(HOME / "behind/cargo")
junction(HOME / "seen/cargo", HOME / "behind/cargo")
os.symlink(r"..\shared.toml", HOME / "behind/cargo/config.toml")
for wait, other, want in (("seen", "behind", "WEAK"), ("behind", "seen", "GAP")):
    (HOME / wait / "shared.toml").write_text(WAIT)
    (HOME / other / "shared.toml").write_text("# nothing\n")
    row = cargo(CARGO_HOME=str(HOME / "seen/cargo"))
    check(row["status"] == want, f"with the wait in the folder of the {'junction' if want == 'WEAK' else 'place where it leads'}, the row is {want}", row)

print("== a drive made with subst")
opened = folder(Path(r"C:\opened"))
private(opened / "mine")
folder(opened / "mine/cargo-home")
must("subst", "Q:", opened / "mine")
apply(Path(r"Q:\cargo-home"), False, r"the folders above it count: C:\opened is open to every account")
must("subst", "Q:", "/D")
must("subst", "Q:", must("mountvol", "C:", "/L").strip() + r"opened\mine")
apply(Path(r"Q:\cargo-home"), False, "also where the letter stands for the long name of the volume")
must("subst", "Q:", "/D")
folder(HOME / "mine/cargo-home")
must("subst", "Q:", "C:\\")
apply("Q:" + str(HOME / "mine/cargo-home")[2:], True, "one for a whole drive is used as that drive is")
must("subst", "Q:", "/D")
must("subst", "Q:", HOME / "mine")
apply(Path(r"Q:\cargo-home"), True, "one for a private folder is used")
# Windows takes the folder for the letter first, and then follows the links in it.
real, wrong = private(Path(r"C:\topside")), folder(HOME / "mine/topside")
beside = folder(HOME / "beside")
os.symlink(r"\topside", HOME / "mine/top", True)
os.symlink(r"..\beside", HOME / "mine/up", True)
for name, leads, other in (("top", real, wrong), ("up", beside, None)):
    code, out = run(SCH, "apply", CARGO_HOME="Q:\\" + name)
    check(code == 0 and (leads / "config.toml").exists() and not (other and (other / "config.toml").exists()), f"apply follows the link {name} on it to {leads}, as Windows does", out)
    run(SCH, "remove", CARGO_HOME="Q:\\" + name)
must("subst", "Q:", "/D")

print("== a second volume")
part = HOME / "disk.txt"
mount = folder(HOME / "mounted")
part.write_text(f"""create vdisk file={HOME}\\disk.vhdx maximum=128 type=expandable
select vdisk file={HOME}\\disk.vhdx
attach vdisk
create partition primary
format fs=ntfs quick label=second
assign letter=V
assign mount={mount}
""")
must("diskpart", "/s", part)
# As Windows 10 and 11 format a drive, and as Windows Server does.
must("icacls", "V:\\", "/grant", SIGNED_IN + ":M", SIGNED_IN + ":(OI)(CI)(IO)M")
must("icacls", "V:\\", "/grant", USERS + ":(CI)(AD)", USERS + ":(CI)(IO)(WD)")
print(must("icacls", "V:\\"))
folder(private(Path("V:/ann")) / "cargo-home")
apply(Path(r"V:\ann\cargo-home"), True, "a private folder on a drive as Windows 11 formats it")
apply(mount / "ann/cargo-home", True, "the same where the volume is mounted in a folder")
folder(Path("V:/open/cargo-home"))
apply(mount / "open/cargo-home", False, "a folder on it that every account can change is refused")
code, out = run(SCH, "apply", CARGO_HOME=r"V:\open\cargo-home")
check(r'icacls "V:\open"' in out, "and the message says how to see who can", out)
me = f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}"
must("icacls", r"V:\open\cargo-home", "/inheritance:r", "/grant", me + ":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
must("icacls", r"V:\open", "/inheritance:d")
must("icacls", r"V:\open", "/remove:g", SIGNED_IN, USERS)
must("icacls", r"V:\open", "/grant", USERS + ":(OI)(CI)RX")
apply(Path(r"V:\open\cargo-home"), True, "after the commands of the guide it is used")
check(me.lower() + ":(oi)(ci)(f)" in listed(r"V:\open\cargo-home").lower(), "and its account can still write there", listed(r"V:\open\cargo-home"))
apply(mount, False, "and so is its top folder")

must("powershell", "-NoProfile", "-Command", "Format-Volume -DriveLetter V -FileSystem NTFS -Force -Confirm:$false | Out-Null; icacls V:\\ /setowner *S-1-5-20")
folder(private(Path("V:/ann")) / "cargo-home")
apply(Path(r"V:\ann\cargo-home"), True, "a drive that belongs to NETWORK SERVICE, as Format-Volume leaves it")

print("== access lists and encryption")
home = private(HOME / "listed")
must("icacls", home, "/grant", USERS + ":(OI)(CI)RX")
config, npmrc = home / "config.toml", HOME / ".npmrc"
config.write_text("[net]\nretry = 3\n")
npmrc.write_text("//registry.npmjs.org/:_authToken=0123\n")
must("icacls", npmrc, "/grant", USERS + ":M")
for f in (npmrc, config):
    must("cipher", "/e", f)
before = listed(config)
encrypted = lambda p: bool(os.stat(p).st_file_attributes & 0x4000)
check(encrypted(npmrc) and encrypted(config), "the test's own files are encrypted")
code, out = run(SCH, "apply", "--accept-user-overwrite", CARGO_HOME=str(home))
check(code == 0 and "global-min-publish-age" in config.read_text(), "apply", out)
check(listed(config) == before, "a file with the list of its folder has the same list", listed(config))
check(not re.search(r"Users:.*[MFW]", must("icacls", npmrc)), ".npmrc is no longer open to others", must("icacls", npmrc))
copies = list(home.glob("config.toml.*~"))
check(encrypted(npmrc) and encrypted(config) and copies and all(map(encrypted, copies)), "encrypted files stay so, and a copy is", copies)
# Python shares no deletion of a file that it reads.
record = HOME / ".config/supply-chain-hardening/record.json"
kept = npmrc.read_bytes()
with open(record):
    code, out = run(SCH, "remove", CARGO_HOME=str(home))
    check(code != 0 and "nothing was changed" in out and npmrc.read_bytes() == kept, "while a program has the record open, remove changes nothing", out)
    code, out = run(SCH, "apply", "--release-age-hours", "72", CARGO_HOME=str(home))
    check(code != 0 and "nothing was changed" in out and npmrc.read_bytes() == kept, "nor does apply", out)
    check("Open a new terminal" not in out, "and it does not speak of new variables", out)
check(not (HOME / ".sch-apply-pending").exists(), "and neither leaves its marker")
code, out = run(SCH, "remove", CARGO_HOME=str(home))
check(code == 0 and listed(config) == before and encrypted(npmrc) and encrypted(config) and npmrc.read_text() == "//registry.npmjs.org/:_authToken=0123\n", "remove leaves it so", out)

print(f"{len(failures)} failed")
sys.exit(bool(failures))
