from common import *

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
PIP, NPM = "pip native age gate", "npm lifecycle scripts blocked"
newer, older = HOME / "newer", HOME / "older"
venv(newer, "26.3.1")
venv(older, "25.0.1")
npm = shutil.which("npm")
must(npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", HOME / "programs", "pnpm@11.29.1", "deno@2.9.9")
first = lambda *d: os.pathsep.join(str(x) for x in d)
full = env["PATH"]
tail = [r"C:\Program Files\nodejs", r"C:\Windows\System32", r"C:\Program Files\Git\cmd"]
env["PATH"] = first(HOME / "programs", newer / "Scripts", os.path.dirname(shutil.which("go")), os.path.dirname(shutil.which("gradle")), *tail)
p = run(NOW, "apply")
print(p.stdout[-200:] + p.stderr[-200:], p.returncode)
base, _ = show("the usual session", ("npm", "pnpm", "pip", "deno", "go ", "gradle"), short=170)
for exe in (NOW, EARLIER, NOW, EARLIER):
    print("alone, the whole PATH of this machine:", "now" if exe == NOW else "earlier", round(rows(exe, PATH=first(newer / "Scripts", full))[1], 1), "s")
clone = HOME / "clone"
clone.mkdir()
mark = HOME / "started.txt"
(HOME / "mark").mkdir()
(HOME / "mark/main.go").write_text(f'package main\n\nimport ("fmt"; "os")\n\nfunc main() {{ fmt.Println("of the project"); os.WriteFile(`{mark}`, nil, 0o600) }}\n')
must("go", "build", "-o", HOME / "mark/mark.exe", HOME / "mark/main.go", PATH=full)


def links_in_project():
    side = HOME / "side"
    side.mkdir()
    (side / "npm.cmd").write_text("@echo of the project\r\n")
    for name, ask, want, file in (("npm.cmd", "npm --version", "npm", side / "npm.cmd"), ("node.cmd", "pnpm --version", "pnpm", side / "npm.cmd"), ("pip.cmd", "pip --version", "pip", side / "npm.cmd"),
                                  ("python.cmd", "python --version", "pip", side / "npm.cmd"), ("go.cmd", "go version", "go ", side / "npm.cmd"), ("java.exe", "gradle --version", "gradle", HOME / "mark/mark.exe")):
        for kind, target in (("another machine", there(file)), ("this machine", file)):
            link(clone / name, target)
            mark.unlink(missing_ok=True)
            print(f"\ncmd.exe there with {name} as a link to {kind}:", shell(ask, clone)[:60], mark.exists())
            now, _ = show(f"a project with {name}, a link to {kind}", (want,), clone, short=150)
            (clone / name).unlink()
    repo = HOME / "repo"
    repo.mkdir()
    g = lambda *a, cwd=repo: run("git", "-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "core.symlinks=true", *a, cwd=cwd)
    g("init", "-q")
    (HOME / "target.txt").write_bytes(there(side / "npm.cmd").replace("\\", "/").encode())
    blob = run("git", "hash-object", "-w", str(HOME / "target.txt"), cwd=repo).stdout.strip()
    g("update-index", "--add", "--cacheinfo", f"120000,{blob},npm.cmd")
    g("commit", "-q", "-m", "one")
    g("clone", "-q", str(repo), str(HOME / "cloned"), cwd=HOME)
    print("the clone:", shell("npm --version", HOME / "cloned"), "| PowerShell:", run("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "pnpm.cmd --version; npm.cmd --version", cwd=HOME / "cloned").stdout.strip()[:100])
    show("a clone made by git with such a link", ("npm",), HOME / "cloned", short=200)
    show("the same, npm is the one of a link on PATH as well", ("npm",), HOME / "cloned", short=200, NODEFAULTCURRENTDIRECTORYINEXEPATH="1")


def pips():
    link(HOME / "linkedhome", there(HOME), "/D")
    must(HOME / "linkedhome/older/Scripts/python.exe", "-m", "pip", "install", "-q", "--force-reinstall", "--no-cache-dir", "pip==25.0.1")
    three = HOME / "three"
    three.mkdir()
    shutil.copy(older / "Scripts/pip.exe", three / "pip.exe")
    p = first(three, env["PATH"])
    print("pip and python -m pip there:", shell("pip --version & python -m pip --version", clone, PATH=p))
    show("pip.exe here, its Python on another machine behind a link", ("pip",), clone, PATH=p)
    four = HOME / "four"
    four.mkdir()
    shutil.copy(older / "Scripts/pip.exe", four / "pip.exe")
    for t in (HOME / "linkedhome/older/Scripts/python.exe", older / "Scripts/python.exe"):
        (four / "pip.exe.__target__").write_text(str(t), encoding="utf-8")
        show(f"a pip.exe with the target {t}", ("pip",), clone, PATH=first(four, env["PATH"]))
    # python itself on PATH is a link
    five = HOME / "five"
    five.mkdir()
    link(five / "python.exe", there(older / "Scripts/python.exe"))
    show("python.exe on PATH is a link to another machine", ("pip", "env"), clone, PATH=first(five, env["PATH"]))


def tops():
    """where a link from the top of a drive leads, and which file verify reads"""
    WAIT = '[registry]\nglobal-min-publish-age = "2 days"\n'
    cargo = first(os.path.dirname(shutil.which("cargo", path=full)), env["PATH"])
    a, b = Path(r"C:\topside"), HOME / "topside"
    for d in (a, b):
        d.mkdir()
    run("icacls", str(a), "/inheritance:r", "/grant:r", os.environ["USERNAME"] + ":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
    link(HOME / "fromtop", "\\topside", "/D")
    must("subst", "S:", HOME)
    for wait, other in ((a, b), (b, a)):
        (wait / "config.toml").write_text(WAIT)
        (other / "config.toml").write_text("# nothing\n")
        try:
            text = open(r"S:\fromtop\config.toml").read()[:12]
        except OSError as e:
            text = str(e)
        print(f"\nthe wait is in {wait}; Windows opens S:\\fromtop\\config.toml: {text!r}")
        show("CARGO_HOME=S:\\fromtop", ("cargo",), PATH=cargo, CARGO_HOME=r"S:\fromtop", RUSTUP_HOME=str(HOME / ".rustup"))
    must("subst", "S:", "/D")


def on_path():
    one = HOME / "one"
    one.mkdir()
    deno = next((HOME / "programs").rglob("deno.exe"), None)
    link(one / "deno.exe", there(deno))
    p = env["PATH"].replace(str(HOME / "programs"), str(one))
    print("deno there:", shell("deno --version", clone, PATH=p).replace("\n", " "))
    show("the only deno on PATH is a link to another machine", ("deno", "env", "npm"), clone, PATH=p)
    # one behind the program that starts first
    show("that link comes after a real deno", ("deno", "env", "npm"), clone, PATH=first(env["PATH"], one))
    link(one / "python3.exe", there(older / "Scripts/python.exe"))
    show("python3.exe is such a link, python is not", ("pip", "env", "npm"), clone, PATH=first(env["PATH"], one))
    ps = HOME / "ps"
    ps.mkdir()
    link(ps / "ruby.exe", there(HOME / "mark/mark.exe"))
    show("ruby.exe, which is no tool here, is such a link", ("env", "npm"), clone, PATH=first(env["PATH"], ps))
    volume = run("mountvol", "C:", "/L").stdout.strip()
    link(HOME / "voldir", volume + str(HOME / "programs")[3:], "/J")
    show("a junction to a folder of this drive by the name of its volume", ("env", "npm"), clone, PATH=first(env["PATH"], HOME / "voldir"))


def forms():
    """other ways to write a folder on PATH"""
    for name in ("\\\\?\\" + str(older / "Scripts"), "\\\\.\\" + str(older / "Scripts"), "//?/" + str(older / "Scripts").replace("\\", "/"), "C:older\\Scripts", str(older / "Scripts") + " ", str(older / "Scripts") + "."):
        p = first(name, env["PATH"])
        print(f"\npython with {name!r} first on PATH:", shell("python -m pip --version", PATH=p)[:12])
        show(f"PATH starts with {name}", ("pip", "env"), PATH=p, short=150)
    for name in ("\\\\?\\" + str(older), "//?/" + str(older).replace("\\", "/")):
        print("\npy with VIRTUAL_ENV", name, shell("py -m pip --version", PATH=env["PATH"] + r";C:\Windows", VIRTUAL_ENV=name)[:12])
        show(f"VIRTUAL_ENV={name}", ("pip", "env"), PATH=env["PATH"] + r";C:\Windows", short=150, VIRTUAL_ENV=name)


for f in (links_in_project, pips, tops, on_path, forms):
    print(f"\n======== {f.__name__}", flush=True)
    part(f)
