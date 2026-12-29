from common import *
npm = shutil.which("npm")
newer, older = HOME / "newer", HOME / "older"
for d, v in ((newer, "26.3.1"), (older, "25.0.1")):
    run(sys.executable, "-m", "venv", d); run(d / "Scripts/python.exe", "-m", "pip", "install", "-q", "pip==" + v)
no_py = ";".join(d for d in env["PATH"].split(";") if d.rstrip("\\").lower() != r"c:\windows")
env["PATH"] = str(newer / "Scripts") + ";" + no_py
p = run(SCH, "apply"); say("apply", p.returncode, p.stdout[-300:], p.stderr[-500:])
base = rows()
say("base", {n: s for n, s in status(base).items() if s != "N/A"})
say("base.exe same:", diff(base, rows(exe=BASE)))
clone = HOME / "clone"; clone.mkdir()
away = r"\\localhost\C$"
there = lambda p: away + str(p)[2:]

say("== chain of links")
far = HOME / "far"; far.mkdir()
(far / "far.cmd").write_text("@echo of the project\r\n")
for n in (41, 63):
    c = HOME / f"chain{n}"; c.mkdir()
    (c / "x").mkdir()
    (c / "x/end.cmd").write_text("@echo of the project\r\n")
    (c / "x/end.rc").write_text("ignore-scripts=false\n")
    for name, end in (("npm.cmd", "end.cmd"), (".npmrc", "end.rc")):
        prev = f"x\\{end}"
        for i in range(n - 1):
            os.symlink(prev if i == 0 else f"{prev}", c / f"l{i}-{end}"); prev = f"l{i}-{end}"
        os.symlink(prev, c / name)
    ran = run(env["COMSPEC"], "/d", "/c", "npm --version", cwd=c).stdout.strip()
    r = report(c); f = {x["protection"]: x for x in r["rows"]}
    env2 = dict(NODEFAULTCURRENTDIRECTORYINEXEPATH="1")
    says = run(npm, "config", "get", "ignore-scripts", cwd=c, **env2).stdout.strip()
    say(n, "cmd runs:", ran, "| row", f[NPM]["status"], f[NPM]["detail"][:150], "| npm says ignore-scripts", says, "| files", [x["path"] for x in r["project_files"]])

say("== shapes of far links")
q = HOME / "shape"; q.mkdir()
link(q / "dirlink", there(far), "/D")
vol = run("mountvol", "C:", "/L").stdout.strip()
shapes = {"unc": there(far / "far.cmd"), "long unc": r"\\?\UNC\localhost\C$" + str(far / "far.cmd")[2:], "slashes": there(far / "far.cmd").replace("\\", "/"),
          "through a folder link": r"dirlink\far.cmd", "dot device": r"\\.\C:" + str(far / "far.cmd")[2:], "long local": r"\\?\C:" + str(far / "far.cmd")[2:],
          "volume": vol + str(far / "far.cmd")[3:], "globalroot": r"\\?\GLOBALROOT\DosDevices\C:" + str(far / "far.cmd")[2:], "drive relative": r"C:..\far\far.cmd",
          "rooted": str(far / "far.cmd")[2:], "up": r"..\far\far.cmd", "gone": there(far / "gone.cmd")}
for k, t in shapes.items():
    link(q / "npm.cmd", t)
    ran = run(env["COMSPEC"], "/d", "/c", "npm --version", cwd=q).stdout.strip()
    a, b = rows(q)[NPM], rows(q, exe=BASE)[NPM]
    say(k, "| cmd:", ran[:40], "| new", a["status"], "| old", b["status"])
    if os.path.lexists(q / "npm.cmd"): os.unlink(q / "npm.cmd")

say("== each program, local file and far link")
os.unlink(q / "dirlink") if os.path.lexists(q / "dirlink") else None
for name in "npm pnpm yarn bun deno pip pip3 python python3 py uv poetry bundle gem cargo composer php ruby go mvn gradle dotnet node java git".split():
    shutil.copy(far / "far.cmd", q / (name + ".cmd")); a = rows(q); os.unlink(q / (name + ".cmd"))
    link(q / (name + ".cmd"), there(far / "far.cmd")); b = rows(q); os.unlink(q / (name + ".cmd"))
    say(name, "local changes", {n: v[:2] for n, v in diff(base, a).items()}, "| far differs from local:", diff(a, b))
shutil.copy(r"C:\Windows\System32\whoami.exe", far / "far.exe")
for name in "java node python npm".split():
    shutil.copy(far / "far.exe", q / (name + ".exe")); a = rows(q); os.unlink(q / (name + ".exe"))
    link(q / (name + ".exe"), there(far / "far.exe")); b = rows(q); os.unlink(q / (name + ".exe"))
    say(name + ".exe", "local changes", {n: v[:2] for n, v in diff(base, a).items()}, "| far differs from local:", diff(a, b))

say("== drives made with subst")
import ctypes
dd = ctypes.windll.kernel32.DefineDosDeviceW
opened = Path(r"C:\opened"); (opened / "mine/cargo-home").mkdir(parents=True); 
me = os.environ["USERDOMAIN"] + "\\" + os.environ["USERNAME"]
say(run("icacls", opened / "mine", "/inheritance:r", "/grant:r", me + ":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F").stdout.strip())
say(run("icacls", opened).stdout)
run(SCH, "remove")
def tryit(what, letter="Q:", sub="cargo-home", var="CARGO_HOME"):
    q = ctypes.create_unicode_buffer(500); ctypes.windll.kernel32.QueryDosDeviceW(letter, q, 500)
    out = []
    for exe in (SCH, BASE):
        p = run(exe, "apply", **{var: letter + "\\" + sub})
        there_ = (opened / "mine/cargo-home/config.toml").exists()
        first = [l for l in (p.stdout + p.stderr).splitlines() if letter[0] + ":" in l or "refus" in l or "network" in l or letter[1:] in l and "cargo" in l][:2]
        out.append((p.returncode, there_, first))
        run(exe, "remove", **{var: letter + "\\" + sub})
    say(what, q.value, "\n   new", out[0], "\n   old", out[1])
for target in (r"C:\opened\mine", vol + r"opened\mine", r"\\?\GLOBALROOT\DosDevices\C:\opened\mine", r"\\localhost\C$\opened\mine", r"\\?\C:\opened\mine", r"\\.\C:\opened\mine"):
    p = run("subst", "Q:", target); say("subst Q:", target, "->", p.returncode, p.stdout.strip(), p.stderr.strip())
    if p.returncode:
        say("   by call:", dd(0, "Q:", target))
    tryit("Q: is")
    run("subst", "Q:", "/D"); dd(2, "Q:", None)
p = run("net", "use", "R:", r"\\localhost\C$\opened\mine"); say("net use", p.returncode, p.stdout.strip(), p.stderr.strip())
tryit("R: is", "R:")
run("net", "use", "R:", "/delete", "/y")

say("== settings on a letter for a share")
run(SCH, "apply")
(HOME / "ann/AppData/Roaming").mkdir(parents=True)
for how in ("subst", "net"):
    if how == "subst": run("subst", "X:", there(HOME))
    else: say(run("net", "use", "X:", there(HOME)).returncode)
    for var, v in (("HOME", r"X:\ann"), ("APPDATA", r"X:\ann\AppData\Roaming"), ("LOCALAPPDATA", r"X:\ann\local")):
        for exe in (SCH, BASE):
            p = run(exe, "apply", **{var: v})
            f = rows(exe=exe, **{var: v})
            say(how, var, "new" if exe == SCH else "old", "apply", p.returncode, [l[:300] for l in (p.stdout + p.stderr).splitlines() if "X:" in l or "share" in l][:3], "\n    rows", {n: v[:2] for n, v in diff(base, f).items()})
            p = run(exe, "remove", **{var: v}); say("    remove", p.returncode, (p.stdout + p.stderr)[-200:] if p.returncode else "")
            run(SCH, "apply")
    run("subst", "X:", "/D"); run("net", "use", "X:", "/delete", "/y")

say("== odd entries on PATH, at the end")
for e in (r"C:\Windows\System32\.", r"C:\gone.\bin", "C:", "D:", r"Z:\gone", "A:\\", r'C:\a"b', '""', " ", r"C:\Program Files\Git\cmd\ ", r"C:\x\..\Windows", r"\\?\C:\Windows", r"C:\Windows\\System32", r"C:/Windows/System32/", "C:\\", r"%USERPROFILE%\go\bin", r"C:\Program Files (x86)\x|y", r"C:\*", r"\\?\Volume{0}\x", r"C:\Windows;;;", r"C:\con", r"C:\nul\x", "$HOME/bin", "~/bin"):
    n, o = rows(PATH=env["PATH"] + ";" + e), rows(exe=BASE, PATH=env["PATH"] + ";" + e)
    say(repr(e), "| new", {k: v[1] for k, v in diff(base, n).items()}, "| old", {k: v[1] for k, v in diff(base, o).items()})

say("== a letter for a machine that does not answer")
dd(0, "W:", r"\\192.0.2.1\share")
for exe in (SCH, BASE):
    t = time.time(); p = run(exe, "verify", timeout=150, PATH=env["PATH"] + r";W:\bin"); say("new" if exe == SCH else "old", p.returncode, round(time.time() - t, 1), "s")
t = time.time(); p = run(env["COMSPEC"], "/d", "/c", "nosuchprogram", timeout=100, PATH=env["PATH"] + r";W:\bin"); say("cmd", round(time.time() - t, 1), "s")
dd(2, "W:", None)
