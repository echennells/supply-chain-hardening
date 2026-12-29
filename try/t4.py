from common import *
import ctypes
npm = shutil.which("npm")
newer = HOME / "newer"
run(sys.executable, "-m", "venv", newer); run(newer / "Scripts/python.exe", "-m", "pip", "install", "-q", "pip==26.3.1")
no_py = ";".join(d for d in env["PATH"].split(";") if d.rstrip("\\").lower() != r"c:\windows")
env["PATH"] = str(newer / "Scripts") + ";" + no_py
run(SCH, "apply"); base = rows(); say(status(base)[NPM], status(base)[PIP])
say("== one link with a long target")
for word, times in (("a" * 200, 3), ("\u6f22" * 200, 3), ("\u6f22" * 200, 9), ("\u6f22" * 100, 15)):
    c = HOME / f"long{len(word)}-{ord(word[0])}-{times}"; (c / word).mkdir(parents=True)
    (c / "end.cmd").write_text("@echo of the project\r\n"); (c / "end.rc").write_text("ignore-scripts=false\n")
    for name, end in (("npm.cmd", "end.cmd"), (".npmrc", "end.rc")):
        t = (word + "\\..\\") * times + end
        try: os.symlink(t, c / name)
        except OSError as e: say("symlink", len(t), e)
    ran = run(env["COMSPEC"], "/d", "/c", "npm --version", cwd=c).stdout.strip()
    r = report(c); f = {x["protection"]: x for x in r["rows"]}
    say(len(t), "units,", len(t.encode()), "bytes | cmd runs:", ran, "| row", f[NPM]["status"], f[NPM]["detail"][:60], "| npm says ignore-scripts", run(npm, "config", "get", "ignore-scripts", cwd=c, NODEFAULTCURRENTDIRECTORYINEXEPATH="1").stdout.strip(), "| files", [x["path"][-20:] for x in r["project_files"]])
say("== git brings a chain of links")
s = HOME / "src"; s.mkdir(); (s / "l00").write_text("@echo of the project\r\n")
g = lambda *a, cwd=s: run("git", "-c", "core.symlinks=true", "-c", "user.name=a", "-c", "user.email=a@example.test", *a, cwd=cwd)
g("init", "-q")
for i in range(1, 42): os.symlink(f"l{i-1:02}", s / f"l{i:02}")
os.symlink("l41", s / "npm.cmd"); g("add", "-A"); g("commit", "-qm", "x"); g("clone", "-q", str(s), str(HOME / "cloned"), cwd=HOME)
say("cmd runs:", run(env["COMSPEC"], "/d", "/c", "npm --version", cwd=HOME / "cloned").stdout.strip(), "| row", rows(HOME / "cloned")[NPM]["status"], "| link:", os.path.islink(HOME / "cloned/npm.cmd"))
say("== odd entries on PATH, at the end")
for e in (r"C:\gone.\bin", "C:", "D:", r"Z:\gone", r'C:\a"b', r"C:\Program Files\Git\cmd\ ", r"\\?\C:\Windows", "C:\\", r"C:\*", "~/bin"):
    n, o = rows(PATH=env["PATH"] + ";" + e), rows(exe=BASE, PATH=env["PATH"] + ";" + e)
    say(repr(e), "| new", {k: v[1] for k, v in diff(base, n).items()}, "| old", {k: v[1] for k, v in diff(base, o).items()})
say("== a letter for a machine that does not answer")
dd = ctypes.windll.kernel32.DefineDosDeviceW
dd(0, "W:", r"\\192.0.2.1\share")
for exe in (BASE, SCH):
    t = time.time(); p = subprocess.Popen([exe, "verify", "--json"], cwd=HOME, env={**env, "PATH": env["PATH"] + r";W:\bin"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try: p.wait(180); say("new" if exe == SCH else "old", p.returncode, round(time.time() - t, 1), "s")
    except subprocess.TimeoutExpired: p.kill(); say("new" if exe == SCH else "old", "still running after 180 s")
dd(2, "W:", None)
