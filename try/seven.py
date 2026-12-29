from common import *

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
newer = HOME / "newer"
venv(newer, "26.3.1")
first = lambda *d: os.pathsep.join(str(x) for x in d)
env["PATH"] = first(newer / "Scripts", os.path.dirname(shutil.which("cargo")), os.path.dirname(shutil.which("mvn")), r"C:\Program Files\nodejs", r"C:\Windows\System32", r"C:\Program Files\Git\cmd")
print(run(NOW, "apply").returncode)
W = ("npm l", "pip n", "cargo", "maven", "env")
show("the usual session", W)
clone = HOME / "clone"
clone.mkdir()


def session():
    must("subst", "X:", there(HOME))
    print("there:", os.path.exists(r"X:\clone"), os.path.exists(r"X:\.cargo\config"), os.path.exists(r"X:\.mvn"))
    show(r"a project on X:, a share by subst", W, r"X:\clone")
    show(r"X:\tools at the end of PATH", W, PATH=env["PATH"] + r";X:\tools")
    print("npm.cmd of the project there")
    (clone / "npm.cmd").write_text("@echo of the project\r\n")
    print(shell("npm --version", r"X:\clone"))
    show(r"the same with an npm.cmd in the project", W, r"X:\clone")
    must("subst", "X:", "/D")
    print(run("net", "use", "Z:", AWAY).stdout.strip())
    show("the same on Z:, a network drive", W, "Z:" + str(clone)[2:])
    run("net", "use", "Z:", "/D", "/Y")
    show("the same by the name of the share", W, there(clone))


part(session)
