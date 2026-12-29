"""Links on Windows: what a tool reads, and what sch reads and writes."""
import json
import os
import shutil
import subprocess
from pathlib import Path

HOME = Path(os.environ["USERPROFILE"])
ROAMING = Path(os.environ["APPDATA"])
SCH, PROBE = r"C:\sch\sch.exe", r"C:\sch\probe.exe"


def run(*cmd, cwd=HOME, text_in=None, **more):
    p = subprocess.run(cmd, cwd=cwd, env={**os.environ, **more}, input=text_in, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    return p.returncode, p.stdout + p.stderr


def say(what):
    print("== " + what, flush=True)


def probe(*paths):
    print(run(PROBE, *map(str, paths))[1], end="", flush=True)


def verify(*names, cwd=HOME, **more):
    out = run(SCH, "verify", "--json", cwd=cwd, **more)[1]
    d = json.loads(out[out.index("{"):])
    for r in d["rows"]:
        if r["protection"] in names:
            print(f"   {r['status']} {r['protection']}: {r['detail'][:230]}", flush=True)
    return d


def junction(link, target):
    print("  ", run("cmd", "/c", "mklink", "/J", str(link), str(target))[1].strip())


def put(p, text):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def compile_six(cwd=HOME):
    code, out = run(shutil.which("uv"), "pip", "compile", "-", "--no-header", "--no-annotate", cwd=cwd, text_in="six\n")
    print(f"   uv pip compile six: exit {code}: {out.strip()[:300]}", flush=True)


def sch(*args, only=(), **more):
    code, out = run(SCH, *args, **more)
    print(f"   sch {' '.join(args)}: exit {code}")
    for l in out.splitlines():
        if any(o in l for o in only):
            print("     ", l)


say("1a. %APPDATA%\\uv is a junction to dotfiles\\uv, whose uv.toml is the relative link ..\\shared\\uv.toml")
dot = HOME / "dotfiles"
shutil.rmtree(ROAMING / "uv", ignore_errors=True)
(dot / "uv").mkdir(parents=True)
put(dot / "shared/uv.toml", 'exclude-newer = "2005-01-01"\n')
os.symlink(r"..\shared\uv.toml", dot / "uv/uv.toml")
junction(ROAMING / "uv", dot / "uv")
print("-- the file has a cutoff in 2005, so uv finds no version if it reads it")
compile_six()
print("-- the same file named with UV_CONFIG_FILE at its real place")
print("  ", run(shutil.which("uv"), "pip", "compile", "-", "--no-header", text_in="six\n", UV_CONFIG_FILE=str(dot / "uv/uv.toml"))[1].strip()[:200])
probe(ROAMING / "uv/uv.toml")
put(dot / "shared/uv.toml", 'exclude-newer = "48 hours"\n')
print("-- the file has the 48 hours")
verify("uv age gate")
put(dot / "shared/uv.toml", "")
print("-- the file is empty")
verify("uv age gate")
sch("apply", only=("uv.toml",))
print("   shared\\uv.toml now:", (dot / "shared/uv.toml").read_text(encoding="utf-8")[:300])
print("   %APPDATA%\\shared exists:", (ROAMING / "shared").exists())
verify("uv age gate")
say("1a, control: the same with a link that has no ..")
os.unlink(dot / "uv/uv.toml")
sch("remove", only=("uv.toml", "refus"))

say("1b. a project cloned with links; its uv.toml is the link s/../settings.toml, s a folder link to deep/deeper")
os.rmdir(ROAMING / "uv")
put(ROAMING / "uv/uv.toml", 'exclude-newer = "2005-01-01"\n')
src = HOME / "src-repo"
src.mkdir()
g = lambda *a, cwd=src, **k: run("git", "-c", "user.name=t", "-c", "user.email=t@example.test", *a, cwd=cwd, **k)
g("init", "-q")
put(src / "settings.toml", 'exclude-newer = "2099-01-01"\n')
put(src / "deep/deeper/keep", "")
g("add", "-A")
for name, target in (("s", "deep/deeper"), ("uv.toml", "s/../settings.toml"), (".npmrc", "s/../settings.npmrc")):
    blob = g("hash-object", "-w", "--stdin", text_in=target)[1].strip()
    print("  ", g("update-index", "--add", "--cacheinfo", f"120000,{blob},{name}")[1])
put(src / "settings.npmrc", "min-release-age=0\nignore-scripts=false\n")
g("add", "settings.npmrc")
print("  ", g("commit", "-qm", "x")[1])
print("   system core.symlinks:", run("git", "config", "--show-origin", "--get-all", "core.symlinks")[1].strip())
clone = HOME / "clone"
print("  ", run("git", "clone", "-q", "-c", "core.symlinks=true", str(src), str(clone))[1])
print(run("cmd", "/c", "dir", str(clone))[1])
probe(clone / "uv.toml", clone / ".npmrc")
print("-- your own uv.toml has a cutoff in 2005; the project's one in 2099")
print("   home:"); compile_six(HOME)
print("   project:"); compile_six(clone)
d = verify("uv age gate", "npm age gate", cwd=clone)
print("   verify names these files of the project:", [f["path"] for f in d.get("project_files") or []], "| sources:", d.get("project_sources"))
print("   npm config get min-release-age:", run(shutil.which("npm"), "config", "get", "min-release-age", cwd=clone)[1].strip(), "| ignore-scripts:", run(shutil.which("npm"), "config", "get", "ignore-scripts", cwd=clone)[1].strip())
print("-- control: uv.toml and .npmrc link to the same files without ..")
for name, target in (("uv.toml", "settings.toml"), (".npmrc", "settings.npmrc")):
    os.unlink(clone / name)
    os.symlink(target, clone / name)
d = verify("uv age gate", cwd=clone)
print("   verify names these files of the project:", [f["path"] for f in d.get("project_files") or []])

say("6. links whose stored target has a /")
put(dot / "bunfig.toml", '[install]\nregistry = "http://127.0.0.1:9/"\nminimumReleaseAge = 172800\n')
put(dot / "uv2.toml", 'exclude-newer = "2005-01-01"\n')
os.unlink(ROAMING / "uv/uv.toml")
(HOME / ".bunfig.toml").unlink(missing_ok=True)
os.symlink("dotfiles/bunfig.toml", HOME / ".bunfig.toml")
print("  ", run("cmd", "/c", "mklink", str(ROAMING / "uv" / "uv.toml"), "../../../dotfiles/uv2.toml")[1].strip())
probe(HOME / ".bunfig.toml", ROAMING / "uv/uv.toml")
compile_six()
bun = shutil.which("bun")
print("   bun:", bun)
if bun:
    proj = HOME / "bunproj"
    put(proj / "package.json", '{"name":"x","version":"1.0.0"}')
    code, out = run(bun, "add", "is-odd@3.0.1", cwd=proj)
    print(f"   bun add (its registry in .bunfig.toml answers nothing): exit {code}: {out.strip()[:400]}")
put(dot / "uv2.toml", 'exclude-newer = "48 hours"\n')
verify("bun install age gate", "uv age gate", "bun install scripts blocked")
print("-- control: the same link with \\")
os.unlink(HOME / ".bunfig.toml")
os.symlink("dotfiles\\bunfig.toml", HOME / ".bunfig.toml")
if bun:
    shutil.rmtree(HOME / "bunproj/node_modules", ignore_errors=True)
    code, out = run(bun, "add", "is-even@1.0.0", cwd=HOME / "bunproj")
    print(f"   bun add: exit {code}: {out.strip()[:300]}")

say("6, the rest: an absolute target with .., a folder link to a file")
b = HOME / "zzb"
put(b / "sub/x.txt", "in sub")
put(b / "x.txt", "in top")
os.symlink(str(b) + r"\sub\..\x.txt", b / "absdots")
os.symlink(str(b / "sub/x.txt"), b / "dirlink", target_is_directory=True)
probe(b / "absdots", b / "dirlink")

say("7. a target with half a pair")
for n, t in (("x\ud800", "half a pair"), ("x\ufffd", "the replacement sign")):
    (b / n).mkdir()
    (b / n / "f.txt").write_text(t)
os.symlink("x\ud800\\f.txt", b / "half")
probe(b / "half")

say("9. a target without a drive")
os.symlink(str(b / "x.txt")[2:], b / "rooted")
print("   stored:", os.readlink(b / "rooted"))
probe(b / "rooted")
print("-- as .cargo/config.toml in the home folder")
put(dot / "cargo.toml", "# mine\n")
(HOME / ".cargo").mkdir(exist_ok=True)
(HOME / ".cargo/config.toml").unlink(missing_ok=True)
os.symlink(str(dot / "cargo.toml")[2:], HOME / ".cargo/config.toml")
(HOME / ".npmrc").unlink(missing_ok=True)
sch("apply", only=("cargo", "nothing", "refused"))
print("   .npmrc written:", (HOME / ".npmrc").exists())

say("10. long names")
for ch, n in (("\u4e2d", 85), ("\u4e2d", 90), ("\u00e9", 140)):
    p = b / (ch * n)
    p.mkdir()
    put(p / ".npmrc", "min-release-age=0\n")
    probe(p / ".npmrc")
    d = verify("npm age gate", cwd=p)
    print(f"   {n} signs, {n * len(ch.encode())} bytes: project files:", len(d["project_files"]) if d.get("project_files") is not None else None)
    code, out = run(SCH, "verify", cwd=p)
    print("  ", [l for l in out.splitlines() if "roject" in l][:4])
