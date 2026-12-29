"""links behind subst, and a program that names a folder beside its own"""
import json, shutil
from common import *
sys.stdout.reconfigure(encoding="utf-8")
CARGO = "cargo publish-age gate"
WAIT = '[registry]\nglobal-min-publish-age = "2 days"\n'
def folder(p):
    p.mkdir(parents=True, exist_ok=True); return p
def row(exe, **more):
    code, out = run(exe, "verify", "--json", **more)
    r = {r["protection"]: r for r in json.loads(out[out.index("{"):out.rindex("}") + 1])["rows"]}[CARGO]
    return r["status"], r["detail"][:260]
def reads(p):
    try:
        return open(p).read().split("\n")[:2]
    except OSError as e:
        return e.strerror
BEFORE = r"C:\t\before\sch.exe"
q = HOME / "drive"; folder(q / "cargo"); folder(q / "top")
run("subst", "Q:", q)
(q / "shared.toml").write_text(WAIT)
os.symlink(r"\shared.toml", q / "cargo/config.toml")
print("Q:\\cargo\\config.toml is a link to \\shared.toml; Windows reads", reads(r"Q:\cargo\config.toml"))
for exe in (SCH, BEFORE):
    print("  ", exe, row(exe, CARGO_HOME=r"Q:\cargo"))
(HOME / "above.toml").write_text(WAIT)
os.symlink(r"..\above.toml", q / "config.toml")
print("Q:\\config.toml is a link to ..\\above.toml; Windows reads", reads(r"Q:\config.toml"))
for exe in (SCH, BEFORE):
    print("  ", exe, row(exe, CARGO_HOME="Q:\\"))
os.remove(q / "config.toml"); (q / "config.toml").write_text(WAIT)
print("a plain file there; Windows reads", reads(r"Q:\config.toml"))
for exe in (SCH, BEFORE):
    print("  ", exe, row(exe, CARGO_HOME="Q:\\"))
# a project on the drive whose .cargo\config.toml, a link above the top of the drive, turns the wait off
(HOME / "off.toml").write_text('[registry]\nglobal-min-publish-age = "0 days"\n')
folder(q / "work/.cargo"); os.symlink(r"..\..\..\off.toml", q / "work/.cargo/config.toml")
print("Q:\\work\\.cargo\\config.toml is a link to ..\\..\\..\\off.toml; Windows reads", reads(r"Q:\work\.cargo\config.toml"))
run(SCH, "apply")
for exe in (SCH, BEFORE):
    for cwd in (r"Q:\work", str(q / "work")):
        p = subprocess.run([exe, "verify", "--json"], cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8")
        r = {r["protection"]: r for r in json.loads(p.stdout)["rows"]}[CARGO]
        print("  ", exe, cwd, r["status"], r["detail"][:300])
run(SCH, "remove")
run("subst", "Q:", "/D")
print("== a private folder behind a junction in an open folder")
marker = HOME / "marker.txt"
priv = folder(HOME / "tool"); folder(priv / "bin"); folder(priv / "lib")
(priv / "bin/npm.cmd").write_text('@call "%~dp0..\\lib\\main.cmd"\n')
(priv / "lib/main.cmd").write_text(f"@echo own>>{marker}\n@echo 11.21.3\n")
opened = Path(env["PROGRAMDATA"]) / "open3"
folder(opened); run("cmd", "/c", "mklink", "/J", opened / "bin", priv / "bin")
open(r"C:\t\ready", "w").close()
while not (opened / "lib/main.cmd").exists():
    time.sleep(0.5)
time.sleep(1)
print(acl(opened / "bin")); print(run("cmd", "/c", "dir", "/q", opened)[1])
for exe in (SCH, BEFORE):
    marker.unlink(missing_ok=True)
    code, out = run(exe, "apply", PATH=f"{opened / 'bin'};{env['PATH']}")
    print(exe, "apply exit", code, "started:", marker.read_text().split() if marker.exists() else "nothing")
    run(exe, "remove")
