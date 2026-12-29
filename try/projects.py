"""Folders that count as a project, and folders that do not."""
from common import *

ME = os.environ["USERNAME"]
mark = marker()
usual = env["PATH"]
npm_dir = Path(shutil.which("npm")).parent
print(run(NEW, "apply").stdout[-200:])


def folder(path, *grants, owner="SYSTEM", programs=("deno.exe", "java.exe"), closed=False):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    for p in programs:
        shutil.copy(mark, path / p)
    if closed:
        run("icacls", str(path), "/inheritance:r", "/grant", "SYSTEM:(OI)(CI)F", "/grant", "Administrators:(OI)(CI)F", "/grant", "Users:(OI)(CI)RX")
    for g in grants:
        must("icacls", str(path), "/grant", g)
    must("icacls", str(path), "/setowner", owner, "/T")
    return path


def given():
    "a folder that an administrator made, and what the account may do there"
    must("net", "localgroup", "makers", "/add")
    base = Path(r"C:\Program Files")
    cases = [
        ("the account may change it", folder(base / "work1", f"{ME}:(OI)(CI)M"), {}),
        ("a folder in it", folder(base / "work1/sub"), {}),
        ("the account may change the files in it only", folder(base / "work2", f"{ME}:(OI)(IO)M"), {}),
        ("a group may change it", folder(base / "work3", "makers:(OI)(CI)M"), {}),
        ("nobody but administrators", folder(base / "work4"), {}),
        ("below Windows", folder(r"C:\Windows\Temp\work5", f"{ME}:(OI)(CI)M"), {}),
        ("elsewhere, nobody but administrators", folder(r"C:\work6", closed=True), {}),
        ("elsewhere, the account may change it", folder(r"C:\work7", f"{ME}:(OI)(CI)M", closed=True), {}),
        ("the account may add files", folder(base / "work8", f"{ME}:(OI)(CI)(RX,WD)"), {}),
        ("the account owns the program", folder(base / "work9"), {}),
    ]
    must("icacls", str(base / "work9/deno.exe"), "/setowner", ME)
    must("icacls", str(base / "work9/deno.exe"), "/grant", f"{ME}:F")
    for what, cwd, more in cases:
        both(f"{what}: {cwd}", DENO, GRADLE, cwd=cwd, **more)
    print("  ", run("icacls", str(base / "work2/deno.exe")).stdout.strip()[:400])
    both("short name of Program Files", DENO, cwd=r"C:\PROGRA~1\work1")
    both("the folder is on PATH as well", DENO, cwd=base / "work1", PATH=str(base / "work1") + ";" + usual)
    both("a folder below the working folder is on PATH", DENO, cwd=base / "work1", PATH=str(base / "work1/sub") + ";" + usual)
    both("elsewhere, a folder below it on PATH", DENO, cwd=r"C:\work6", PATH=str(folder(r"C:\work6\bin")) + ";" + usual, NODEFAULTCURRENTDIRECTORYINEXEPATH="1")


def home():
    "the home folder is on PATH, and the terminal is there"
    short = run(env["COMSPEC"], "/d", "/c", f'for %I in ("{HOME}") do @echo %~sI').stdout.strip()
    for name in (str(HOME), str(HOME) + "\\", str(HOME).upper(), short, f'"{HOME}"'):
        shutil.copy(mark, HOME / "deno.exe")
        both(f"{name} first on PATH, with deno.exe", DENO, NPM, cwd=HOME, PATH=name + ";" + usual)
        (HOME / "deno.exe").unlink()
    both("home not on PATH, nothing in it", NPM, cwd=HOME)
    last = usual + ";" + str(HOME)
    for f, row in (("npm.cmd", NPM), ("npm.vbs", NPM), ("node.exe", NPM), ("java.exe", GRADLE), ("gradle.vbs", GRADLE)):
        if f.endswith(".exe"):
            shutil.copy(mark, HOME / f)
        elif f.endswith(".vbs"):
            (HOME / f).write_text(f'CreateObject("Scripting.FileSystemObject").CreateTextFile("{MARK}").Close\r\n')
        else:
            (HOME / f).write_text(f"@type nul > {MARK}\r\n")
        MARK.unlink(missing_ok=True)
        run(env["COMSPEC"], "/d", "/c", ("gradle" if row == GRADLE else "npm") + " --version", cwd=HOME, PATH=last)
        time.sleep(1.5)
        ran = MARK.exists()
        both(f"home last on PATH, with {f}; the Command Prompt runs it: {ran}", row, PNPM, cwd=HOME, PATH=last)
        (HOME / f).unlink()


def names():
    "the folder of npm under other names on PATH"
    short = run(env["COMSPEC"], "/d", "/c", f'for %I in ("{npm_dir}") do @echo %~sI').stdout.strip()
    joined = HOME / "node"
    run(env["COMSPEC"], "/d", "/c", f'mklink /J "{joined}" "{npm_dir}"')
    for name in (str(npm_dir), short, str(joined), str(npm_dir).lower() + "\\"):
        for cwd in (npm_dir, Path(short), joined):
            both(f"{name} on PATH, in {cwd}", NPM, cwd=cwd, PATH=usual.replace(str(npm_dir) + "\\", str(npm_dir)).replace(str(npm_dir), name))


def usual_places():
    "folders in which people open a terminal: only rows that differ"
    clone = HOME / "clone"
    (clone / ".git").mkdir(parents=True)
    npm_own = HOME / "AppData/Roaming/npm"
    npm_own.mkdir(parents=True, exist_ok=True)
    base = {n: r["status"] for n, r in rows(OLD, HOME).items()}
    for cwd in ("C:\\", "D:\\", r"C:\Users", r"C:\Users\Public", r"C:\Program Files", r"C:\Program Files\Git", r"C:\Program Files\Git\cmd", str(npm_dir), r"C:\Windows", r"C:\ProgramData",
                r"C:\ProgramData\chocolatey", r"C:\ProgramData\chocolatey\bin", r"C:\Program Files (x86)", r"C:\Windows\System32\WindowsPowerShell\v1.0", str(npm_own), str(clone)):
        if not Path(cwd).exists():
            print("   not there:", cwd)
            continue
        out = both(cwd, cwd=cwd)
        for n, r in out["new"].items():
            if r["status"] != base.get(n):
                print(f"   other than at home: {n}: {base.get(n)} -> {r['status']}: {r['detail'][:180]}")


for f in (given, home, names, usual_places):
    part(f)
