from common import *

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
PIP, NPM = "pip native age gate", "npm lifecycle scripts blocked"
newer, older = HOME / "newer", HOME / "older"
venv(newer, "26.3.1")
venv(older, "25.0.1")
npm = shutil.which("npm")
G = lambda folder, *names: must(npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", HOME / folder, *names)
G("programs", "pnpm@11.29.1", "bun@1.4.5", "deno@2.9.9", "@yarnpkg/cli-dist@4.19.0")
G("pnpm10", "pnpm@10.34.10")
print(must("gem.cmd", "install", "bundler", "-v", "4.1.2", "--no-document") if False else shell("gem install bundler -v 4.1.2 --no-document"))
usual = env["PATH"]
no_py = os.pathsep.join(d for d in usual.split(os.pathsep) if d.rstrip("\\").lower() != r"c:\windows")
env["PATH"] = os.pathsep.join([str(HOME / "programs"), str(newer / "Scripts"), no_py])
p = run(NOW, "apply")
print(p.stdout[-600:] + p.stderr[-600:], p.returncode)
base, _ = show("the usual session", ("npm", "pnpm", "bun", "yarn", "deno", "pip", "bundler", "uv", "go ", "cargo", "composer", "nuget", "maven", "gradle"), short=170)
clone = HOME / "clone"
clone.mkdir()


def home():
    far = HOME / "far"
    far.mkdir()
    (far / ".npmrc").write_text("ignore-scripts=false\nminimum-release-age=0\nblock-exotic-subdeps=false\n")
    (far / ".bundle").mkdir()
    (far / ".bundle/config").write_text('---\nBUNDLE_COOLDOWN: "0"\n')
    (far / ".gemrc").write_text("---\n:cooldown: 0\n")
    want = ("npm", "pnpm", "bun ", "yarn", "deno", "bundler")
    ten = str(HOME / "pnpm10") + ";" + env["PATH"]
    asks = {"npm": "npm config get ignore-scripts", "pnpm 11": "pnpm config get minimum-release-age", "bundler": "bundle config get cooldown"}
    for title, value in (("a share", there(far)), ("a share with /", there(far).replace("\\", "/")), ("a share as /\\", "/" + there(far)[1:])):
        for n, c in asks.items():
            print(f"{n} with HOME={value}:", shell(c, clone, HOME=value).replace("\n", " | "))
        show("HOME on " + title, want, clone, HOME=value)
    v = there(far)
    print("pnpm 10 usual:", shell("pnpm --version & pnpm config get minimum-release-age & pnpm config get ignore-scripts & pnpm config get block-exotic-subdeps", clone, PATH=ten).split())
    print("pnpm 10 with HOME on a share:", shell("pnpm --version & pnpm config get minimum-release-age & pnpm config get ignore-scripts & pnpm config get block-exotic-subdeps", clone, PATH=ten, HOME=v).split())
    show("pnpm 10, usual session", ("pnpm",), clone, PATH=ten)
    show("pnpm 10, HOME on a share", ("pnpm", "npm "), clone, PATH=ten, HOME=v)
    must("subst", "X:", there(HOME))
    show(r"HOME=X:\far, subst for a share", want, clone, HOME=r"X:\far")
    print("npm there:", shell("npm config get ignore-scripts & bundle config get cooldown", clone, HOME=r"X:\far"))
    must("subst", "X:", "/D")
    print(run("net", "use", "Z:", AWAY).stdout.strip())
    z = "Z:" + str(far)[2:]
    show("HOME on a network drive with a letter", want, clone, HOME=z)
    print("npm there:", shell("npm config get ignore-scripts & bundle config get cooldown", clone, HOME=z))
    link(HOME / "farlink", there(far), "/D")
    show("HOME is a link to a share", want, clone, HOME=str(HOME / "farlink"))
    # No HOME, but HOMEDRIVE and HOMEPATH as some companies set them.
    for d, q in (("Z:", str(far)[2:]), (AWAY, str(far)[2:])):
        print("bundler with HOMEDRIVE", d, q, ":", shell("bundle config get cooldown & ruby -e \"puts Dir.home\"", clone, HOMEDRIVE=d, HOMEPATH=q))
        show(f"HOMEDRIVE={d} HOMEPATH={q}, no HOME", ("npm", "bundler"), clone, HOMEDRIVE=d, HOMEPATH=q)
    run("net", "use", "Z:", "/D", "/Y")
    # Which other tools read something below HOME? Each file here stops the tool that reads it.
    bad = HOME / "bad"
    (bad / ".cargo").mkdir(parents=True)
    (bad / ".bunfig.toml").write_text("[[[\n")
    (bad / ".yarnrc.yml").write_text("a: [\n")
    (bad / ".npmrc").write_text("registry=http://127.0.0.1:9/\n")
    (bad / ".cargo/config.toml").write_text("[[[\n")
    q = HOME / "quiet"
    q.mkdir()
    (q / "package.json").write_text('{"name":"x","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}')
    (q / "x.js").write_text('import "npm:left-pad@1.3.0";\n')
    for n, c in {"bun": "bun install --dry-run", "yarn": "yarn config get npmMinimalAgeGate", "deno": "deno cache x.js", "cargo": "cargo search left-pad --limit 1"}.items():
        print(f"{n} with files that stop it below HOME:", shell(c, q, HOME=str(bad)).replace("\n", " | "))


def links_in_project():
    outside = HOME / "outside"
    outside.mkdir()
    (outside / "npm.cmd").write_text("@echo of the project\r\n")
    for name, ask, row in (("npm.cmd", "npm --version", "npm"), ("node.cmd", "pnpm --version", "pnpm"), ("pip.cmd", "pip --version", "pip"), ("python.cmd", "python --version", "pip"), ("py.cmd", "py --version", "pip"),
                           ("go.cmd", "go version", "go ")):
        link(clone / name, there(outside / "npm.cmd"))
        print(f"\ncmd.exe there with {name} as a link to another machine:", shell(ask, clone))
        now, _ = show(f"a project with {name}, a link to another machine", (row,), clone, short=200)
        changed(base, now, 120)
        (clone / name).unlink()
    # The same out of git.
    repo = HOME / "repo"
    repo.mkdir()
    g = lambda *a, cwd=repo: run("git", "-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "core.symlinks=true", *a, cwd=cwd)
    g("init", "-q")
    (HOME / "target.txt").write_bytes(there(outside / "npm.cmd").replace("\\", "/").encode())
    blob = run("git", "hash-object", "-w", str(HOME / "target.txt"), cwd=repo).stdout.strip()
    g("update-index", "--add", "--cacheinfo", f"120000,{blob},npm.cmd")
    g("commit", "-q", "-m", "one")
    print(g("clone", "-q", str(repo), str(HOME / "cloned"), cwd=HOME).stderr)
    print("the clone:", shell("dir npm.cmd | find \"npm\" & npm --version", HOME / "cloned"))
    show("a clone made by git with such a link", ("npm",), HOME / "cloned", short=200)
    link(clone / "java.exe", there(shutil.which("java") or Path(os.environ["JAVA_HOME"]) / "bin/java.exe"))
    print("gradle there:", shell("gradle --version", clone)[:200])
    show("a project with java.exe, a link to another machine", ("gradle", "maven"), clone, short=200)
    (clone / "java.exe").unlink()


def links_on_path():
    one = HOME / "one"
    one.mkdir()
    deno = next((HOME / "programs").rglob("deno.exe"), None)
    print("deno is", deno)
    without = os.pathsep.join([str(newer / "Scripts"), no_py])
    link(one / "deno.exe", there(deno))
    p = str(one) + ";" + without
    print("deno there:", shell("deno --version", clone, PATH=p).replace("\n", " "))
    now, _ = show("the only deno on PATH is a link to another machine", ("deno",), clone, PATH=p)
    changed(base, now, 150)
    now, _ = show("the only deno on PATH lies in a folder on another machine", ("deno",), clone, PATH=there(deno.parent) + ";" + without)
    changed(base, now, 150)
    # pip.exe of an environment on another machine, copied to a folder here
    link(HOME / "linkedhome", there(HOME), "/D")
    remote = HOME / "linkedhome/older/Scripts/python.exe"
    print(must(remote, "-c", "import sys; print(sys.executable)").strip())
    must(remote, "-m", "pip", "install", "-q", "--force-reinstall", "--no-cache-dir", "pip==25.0.1")
    three = HOME / "three"
    three.mkdir()
    shutil.copy(older / "Scripts/pip.exe", three / "pip.exe")
    p = str(three) + ";" + env["PATH"]
    print("pip and python -m pip there:", shell("pip --version & python -m pip --version", clone, PATH=p))
    show("pip.exe here, its Python on another machine", ("pip",), clone, PATH=p, VIRTUAL_ENV=str(newer))
    must("subst", "X:", there(HOME))
    must(r"X:\older\Scripts\python.exe", "-m", "pip", "install", "-q", "--force-reinstall", "--no-cache-dir", "pip==25.0.1")
    shutil.copy(older / "Scripts/pip.exe", three / "pip.exe")
    print("pip and python -m pip there:", shell("pip --version & python -m pip --version", clone, PATH=p))
    show("the same with the letter of a share made by subst", ("pip",), clone, PATH=p, VIRTUAL_ENV=str(newer))
    must("subst", "X:", "/D")


def volumes():
    volume = run("mountvol", "C:", "/L").stdout.strip()
    print("volume", volume)
    want = {}
    link(HOME / "voldir", volume + str(HOME)[3:], "/D")
    link(HOME / "voljunction", volume + str(HOME)[3:], "/J")
    link(HOME / "voltop", volume, "/D")
    link(HOME / "voltopj", volume, "/J")
    link(HOME / "longdir", "\\\\?\\" + str(HOME), "/D")
    link(HOME / "dotdir", "\\\\.\\" + str(HOME), "/D")
    link(HOME / "updir", r"\Users\..\Users", "/D")
    for n in ("voldir", "voljunction", "voltop", "voltopj", "longdir", "dotdir", "updir"):
        print(n, "exists:", (HOME / n).exists(), end=" ")
        now, _ = show(f"{n} at the end of PATH", (), clone, PATH=env["PATH"] + ";" + str(HOME / n))
        changed(base, now, 150)
    must("subst", "S:", HOME)
    link(HOME / "frombs", "\\newer", "/D")
    for n in (r"S:\newer\Scripts", r"S:\frombs\Scripts"):
        print(n, "exists:", os.path.exists(n))
        now, _ = show(f"{n} first on PATH and active", ("pip",), clone, PATH=n + ";" + env["PATH"], VIRTUAL_ENV=n[:-8])
        changed(base, now, 150)
    now, _ = show(r"a project on S:, a drive of subst", (), r"S:\clone")
    changed(base, now, 150)
    must("subst", "S:", "/D")
    must("subst", "X:", there(HOME))
    now, _ = show(r"a project on X:, a share of subst", (), r"X:\clone")
    changed(base, now, 150)
    must("subst", "X:", "/D")
    print(run("net", "use", "Z:", AWAY).stdout.strip())
    now, _ = show(r"a project on Z:, a network drive", (), "Z:" + str(clone)[2:])
    changed(base, now, 150)
    now, _ = show("a folder of Z: at the end of PATH", (), clone, PATH=env["PATH"] + ";Z:" + str(HOME)[2:])
    changed(base, now, 150)
    run("net", "use", "Z:", "/D", "/Y")
    now, _ = show("a drive that is not there, on PATH", (), clone, PATH=env["PATH"] + r";Z:\bin;Q:\bin")
    changed(base, now, 150)


for f in (home, links_in_project, links_on_path, volumes):
    print(f"\n======== {f.__name__}", flush=True)
    part(f)
