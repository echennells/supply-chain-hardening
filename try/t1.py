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
for n in (39, 41, 45, 60, 62, 64):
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
