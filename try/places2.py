"""Settings of one's own in places where sch does not write, and folders that are away for a while."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import traceback
import winreg
from pathlib import Path

import account

SCH = sys.argv[1]
REAL = os.environ["USERPROFILE"]
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
NODE = r"C:\Program Files\nodejs"
env["PATH"] = NODE + r";C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0;" + os.path.dirname(shutil.which("cargo") or "C:\\")
os.makedirs(r"C:\elsewhere", exist_ok=True)


def run(*cmd, cwd=r"C:\elsewhere", input=None, **more):
    p = subprocess.run(cmd, cwd=cwd, env={k: v for k, v in {**env, **more}.items() if v is not None}, input=input, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    return p.returncode, p.stdout + p.stderr


def must(*cmd, **more):
    code, out = run(*cmd, **more)
    if code:
        raise SystemExit(f"{cmd}: {code}\n{out}")
    return out


def own(folder):
    must("icacls", folder, "/inheritance:r", "/remove", "*S-1-1-0", "*S-1-5-11", "*S-1-5-32-545", "*S-1-3-0", "/grant:r", f"{env['USERNAME']}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")


def fresh(name):
    home = rf"C:\homes\{name}"
    os.makedirs(home)
    own(home)
    roaming, local = home + r"\AppData\Roaming", home + r"\AppData\Local"
    os.makedirs(roaming)
    os.makedirs(local + r"\Temp")
    return home, {"USERPROFILE": home, "APPDATA": roaming, "LOCALAPPDATA": local, "TEMP": local + r"\Temp", "TMP": local + r"\Temp", "HOMEDRIVE": None, "HOMEPATH": None}


def stored():
    return {k: v[1].decode("utf-16-le").rstrip("\0") for k, v in account.stored().items() if k.upper() in {n.upper() for n in account.OF_SCH}}


def files(*tops):
    out = {}
    for top in tops:
        for d, _, fs in os.walk(top):
            for f in fs:
                if r"\Temp" not in d and "npm-cache" not in d and "_logs" not in d:
                    p = os.path.join(d, f)
                    out[p] = hashlib.sha256(Path(p).read_bytes()).hexdigest()[:12]
    return out


os.makedirs(r"C:\homes")
own(r"C:\homes")


def show(what, out, *words):
    lines = [l for l in out.splitlines() if any(re.search(w, l, re.I) for w in words)]
    print(f"  [{what}]")
    for l in lines[:14]:
        print("    " + l[:420])


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    Path(path).write_text(text, newline="")


def disk(name):
    file = rf"C:\{name}.vhdx"
    must("diskpart", input=f'create vdisk file="{file}" maximum=300 type=expandable\nselect vdisk file="{file}"\nattach vdisk\ncreate partition primary\nformat fs=ntfs quick\nassign letter=T\n')
    return file


def attach(file, on):
    must("diskpart", input=f'select vdisk file="{file}"\n{"attach" if on else "detach"} vdisk\n')


def part(f):
    print(f"\n=== {f.__name__}: {f.__doc__}", flush=True)
    try:
        f()
    except BaseException:
        traceback.print_exc(file=sys.stdout)
    for k in account.stored():
        if k.upper() in {n.upper() for n in account.OF_SCH}:
            print("  left in the registry:", k, stored().get(k))
            account.delete(k)
    sys.stdout.flush()


def own_wait_in_home():
    "a longer wait of one's own in the .npmrc where HOME leads, and in the usual one"
    tools = r"C:\homes\tools"
    os.makedirs(tools)
    own(tools)
    print("  npm:", must("cmd", "/c", "npm", "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", tools, "npm@11.21.3", "pnpm@11.29.1", NPM_CONFIG_CACHE=r"C:\elsewhere\cache").strip())
    path = tools + ";" + env["PATH"]
    home, e = fresh("usual")
    write(home + r"\.npmrc", "min-release-age=14\n")
    code, out = run(SCH, "apply", **e)
    print("  control, ~/.npmrc has 14 days:", code, stored().get("NPM_CONFIG_MIN_RELEASE_AGE"))
    print("  remove", run(SCH, "remove", **e)[0], stored())
    home, e = fresh("withhome")
    other = r"C:\homes\h-drive"
    os.makedirs(other)
    own(other)
    write(other + r"\.npmrc", "min-release-age=14\n")
    e["HOME"] = other
    npm = tools + r"\npm.cmd"
    ask = lambda **more: run("cmd", "/c", npm, "config", "get", "min-release-age", **{**e, "PATH": path, **more})[1].strip()
    print("  npm in this session before apply:", ask())
    code, out = run(SCH, "apply", **e)
    print("  apply:", code, "variable:", stored().get("NPM_CONFIG_MIN_RELEASE_AGE"))
    show("apply", out, r"npmrc", r"MIN_RELEASE", r"note:.*(npm|wait)")
    print("  the file now:", [l for l in Path(other, ".npmrc").read_text().splitlines() if "min-release" in l])
    print("  npm in a new session, without the variables:", ask())
    print("  npm in a new session, with them:            ", ask(**stored()))
    _, out = run(SCH, "verify", "--verbose", **{**e, "PATH": path, **stored()})
    show("verify", out, r"npm age gate")
    print("  remove", run(SCH, "remove", **e)[0], stored())


def own_wait_on_share():
    "longer waits of one's own in folders on a share, where sch does not write"
    os.makedirs(r"C:\homes\share")
    own(r"C:\homes\share")
    must("net", "share", "own=C:\\homes\\share", f"/grant:{env['USERNAME']},full")
    home, e = fresh("shares")
    write(r"C:\homes\share\cargo\config.toml", "[registry]\nglobal-min-publish-age = \"14 days\"\n")
    write(r"C:\homes\share\xdg\pnpm\config.yaml", "minimumReleaseAge: 20160\n")
    e.update({"CARGO_HOME": r"\\localhost\own\cargo", "XDG_CONFIG_HOME": r"\\localhost\own\xdg"})
    pnpm = r"C:\homes\tools\pnpm.cmd"
    ask = lambda **more: run("cmd", "/c", pnpm, "config", "get", "minimumReleaseAge", **{**e, **more})[1].strip()
    print("  pnpm before apply:", ask())
    code, out = run(SCH, "apply", **e)
    print("  apply:", code, {k: v for k, v in stored().items() if "CARGO" in k or "pnpm" in k})
    show("apply", out, r"no settings for", r"variable", r"CARGO_", r"pnpm_config_minimum_release_age=")
    print("  pnpm in a new session:", ask(**stored()))
    print("  remove", run(SCH, "remove", **e)[0], stored())


def volume_away():
    "a volume in a folder, and a folder that is a junction to another drive, are away during remove"
    file = disk("one")
    os.makedirs(r"T:\cargo")
    os.makedirs(r"T:\other")
    for d in ("T:\\", r"T:\cargo", r"T:\other"):
        own(d)
    os.makedirs(r"C:\mnt\dev")
    own(r"C:\mnt")
    own(r"C:\mnt\dev")
    must("mountvol", r"C:\mnt\dev", must("mountvol", "T:", "/L").strip())
    home, e = fresh("volume")
    must("cmd", "/c", "mklink", "/J", home + r"\.bundle", r"T:\other")
    e["CARGO_HOME"] = r"C:\mnt\dev\cargo"
    before = files(home, "T:\\")
    code, out = run(SCH, "apply", **e)
    print("  apply:", code, sorted(set(files("T:\\")) - set(before)))
    show("apply", out, "refused")
    attach(file, False)
    print("  T: there:", os.path.exists("T:\\"), " mount point there:", os.path.lexists(r"C:\mnt\dev"))
    for n in ("remove --dry-run", "remove"):
        code, out = run(SCH, *n.split(), **e)
        print(f"  {n} while they are away: exit {code}")
        show(n, out, r"cargo", r"bundle", r"record", r"sch: ")
    attach(file, True)
    print("  T: there again:", os.path.exists("T:\\"), "left there:", sorted(set(files("T:\\")) - set(before)))
    code, out = run(SCH, "remove", **e)
    print("  remove once more:", code)
    show("remove", out, r"cargo", r"bundle", r"record", r"sch: ")
    print("  left there:", sorted(set(files("T:\\")) - set(before)))


def letter_away():
    "a drive letter is away: remove, apply without it, then the drive is back and remove"
    os.makedirs(r"C:\homes\letter\cargo")
    own(r"C:\homes\letter")
    must("subst", "S:", r"C:\homes\letter")
    home, e = fresh("letter-user")
    write(home + r"\.npmrc", "fund=false\n")
    write(r"C:\homes\letter\cargo\config.toml", "")
    os.remove(r"C:\homes\letter\cargo\config.toml")
    before = files(home, r"C:\homes\letter")
    c = {**e, "CARGO_HOME": r"S:\cargo", "HOME": "S:\\"}
    account.store("NPM_CONFIG_MIN_RELEASE_AGE", winreg.REG_SZ, "1")
    old = account.stored()
    print("  apply:", run(SCH, "apply", **c)[0], len(stored()))
    must("subst", "S:", "/d")
    code, out = run(SCH, "apply", **c)
    print("  a second apply without the drive:", code)
    show("apply", out, "refused", r"sch: ", r"note:.*S:")
    code, out = run(SCH, "remove", **c)
    print("  remove without the drive:", code, stored())
    show("remove", out, "refused", r"sch: ")
    code, out = run(SCH, "apply", **e)
    print("  apply in a session without CARGO_HOME:", code, len(stored()))
    show("apply", out, "refused", r"sch: ")
    must("subst", "S:", r"C:\homes\letter")
    code, out = run(SCH, "apply", **c)
    print("  apply with the drive again:", code)
    show("apply", out, "refused", r"sch: ")
    code, out = run(SCH, "remove", **c)
    print("  remove with the drive again:", code)
    show("remove", out, "refused", r"sch: ")
    after = files(home, r"C:\homes\letter")
    print("  files as before:", after == before, sorted(set(after.items()) ^ set(before.items())))
    print("  variables as before:", account.stored() == old)
    account.delete("NPM_CONFIG_MIN_RELEASE_AGE")
    must("subst", "S:", "/d")


def two_records():
    "one installation in the home folder and one with XDG_CONFIG_HOME outside, with another wait"
    home, e = fresh("two")
    os.makedirs(r"C:\homes\xdg")
    own(r"C:\homes\xdg")
    x = {**e, "XDG_CONFIG_HOME": r"C:\homes\xdg"}
    for what, args, session in (("apply", ["apply"], e), ("apply --home-only", ["apply", "--home-only"], e), ("apply with XDG, 168 h", ["apply", "--release-age-hours=168"], x),
                                ("remove in the first", ["remove"], e), ("remove with XDG", ["remove"], x)):
        code, out = run(SCH, *args, **session)
        print(f"  {what}: exit {code}", {k: v for k, v in stored().items() if "npm" in k.lower()})
        if code:
            show(what, out, "refused", "sch: ")
    print("  left:", stored(), [f for f in files(home, r"C:\homes\xdg")])


def other_names():
    "the home folder by a link and by a short name: apply, apply by its own name, remove"
    for kind in ("link", "short"):
        home, e = fresh("somebody with a long name " + kind)
        if kind == "link":
            name = r"C:\homes\by-link"
            must("cmd", "/c", "mklink", "/J", name, home)
        else:
            must("fsutil", "8dot3name", "set", "0")
            must("fsutil", "file", "setshortname", home, "SOMEBO~7")
            name = r"C:\homes\SOMEBO~7"
        write(home + r"\.npmrc", "fund=false\n")
        write(home + r"\src\project\.npmrc", "min-release-age=0\n")
        before = files(home)
        n = {k: v.replace(home, name) if v else v for k, v in e.items()}
        for what, args, session in (("apply by the other name", ["apply"], n), ("apply by its own", ["apply"], e), ("apply by the other again", ["apply"], n)):
            code, out = run(SCH, *args, **session)
            print(f"  {kind}: {what}: exit {code}")
            show(what, out, "refused", "sch: ")
        for typed in (home + r"\src\project", name + r"\src\project", name.lower() + r"\SRC\project", "\\\\?\\" + home + r"\src\project"):
            for session in (e, n):
                code, out = run(SCH, "verify", "--json", cwd=typed, **{**session, **stored()})
                try:
                    d = json.loads(out)
                    found = [f["path"] for k in d for f in (d[k] if isinstance(d[k], list) and d[k] and isinstance(d[k][0], dict) and "tools" in d[k][0] else []) if "npmrc" in f["path"]]
                except ValueError:
                    found = out[:200]
                if typed.startswith("\\\\?") and session is e:
                    show("verify there", run(SCH, "verify", cwd=typed, **{**session, **stored()})[1], r"npm age", r"project", r"folder", r"npmrc")
                print(f"    verify in {typed} with home {session['USERPROFILE']}: {found}")
        code, out = run(SCH, "remove", **e)
        print(f"  {kind}: remove: exit {code}")
        show("remove", out, "refused", "sch: ")
        after = files(home)
        print("  files as before:", after == before, sorted(set(after) ^ set(before)))


def scripts_off():
    "npm 12, and ignore-scripts=true in the global file of a prefix of one's own, in a folder made in C:\\"
    must("cmd", "/c", "npm", "pack", "npm@12", "--loglevel=error", cwd=r"C:\elsewhere", NPM_CONFIG_CACHE=r"C:\elsewhere\cache")
    pack = next(Path(r"C:\elsewhere").glob("npm-12*.tgz"))
    must("tar", "-xf", str(pack), cwd=r"C:\elsewhere")
    shutil.rmtree(NODE + r"\node_modules\npm")
    shutil.copytree(r"C:\elsewhere\package", NODE + r"\node_modules\npm")
    write(NODE + r"\node_modules\npm\npmrc", "prefix=${APPDATA}\\npm\n")
    print("  npm", run("cmd", "/c", "npm", "--version")[1].strip())
    for where, exe in ((r"C:\npm-global", SCH), (r"C:\homes\npm-global", SCH), (r"C:\npm-global", r"C:\without\sch.exe")):
        if not os.path.exists(where):
            os.makedirs(where)
            write(where + r"\etc\npmrc", "ignore-scripts=true\n")
        home, e = fresh("scripts" + str(len(os.listdir(r"C:\homes"))))
        write(home + r"\.npmrc", f"prefix={where}\n")
        e["PATH"] = where + ";" + env["PATH"]
        ask = lambda: run("cmd", "/c", "npm", "config", "get", "ignore-scripts", **e)[1].strip()
        print(f"  prefix {where}, {exe}: ignore-scripts before apply: {ask()}")
        code, out = run(exe, "apply", **e)
        print(f"    apply {code}; after it: {ask()}")
        show("apply", out, r"install scripts", "refused")
        _, out = run(SCH, "verify", "--verbose", **{**e, **stored()})
        show("verify", out, r"npm lifecycle")
        run(SCH, "remove", **e)


for f in (own_wait_in_home, own_wait_on_share, volume_away, letter_away, two_records, other_names, scripts_off):
    part(f)
print("=== done")
