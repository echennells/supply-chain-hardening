"""Folder links on Windows: where a tool looks, and where sch writes."""
import io
import json
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

HOME = Path(os.environ["USERPROFILE"])
ROAMING = Path(os.environ["APPDATA"])
SCH, PROBE = r"C:\sch\sch.exe", r"C:\sch\probe.exe"


def run(*cmd, cwd=HOME, text_in=None, **more):
    p = subprocess.run(cmd, cwd=cwd, env={**os.environ, **more}, input=text_in, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    return p.returncode, p.stdout + p.stderr


def rows(name, cwd=HOME, **more):
    out = run(SCH, "verify", "--json", cwd=cwd, **more)[1]
    d = json.loads(out[out.index("{"):])
    for r in d["rows"]:
        if r["protection"] == name:
            print(f"   {r['status']} {name}: {r['detail'][:200]}", flush=True)
    return d


def apply(what, **more):
    code, out = run(SCH, "apply", **more)
    print(f"   sch apply: exit {code}")
    for l in out.splitlines():
        if what in l or "nothing was changed" in l:
            print("     ", l)


def files(d):
    print(f"   in {d}:", sorted(p.name for p in d.iterdir()) if d.is_dir() else "no such folder")


print("== CARGO_HOME is the folder link j\\..\\cargo-real, j a junction to far\\deep")
b = HOME / "z1"
(b / "far/deep").mkdir(parents=True)
(b / "cargo-real").mkdir()
(b / "far/cargo-real").mkdir()
print("  ", run("cmd", "/c", "mklink", "/J", str(b / "j"), str(b / "far/deep"))[1].strip())
os.symlink("j\\..\\cargo-real", b / "home", target_is_directory=True)
(b / "cargo-real/config.toml").write_text("[alias]\nzznear = 'version'\n")
print("   cargo zznear (an alias only in z1\\cargo-real):", run(shutil.which("cargo"), "zznear", CARGO_HOME=str(b / "home"))[1].strip()[:80])
(b / "cargo-real/config.toml").unlink()
apply("cargo", CARGO_HOME=str(b / "home"))
files(b / "cargo-real")
files(b / "far/cargo-real")
rows("cargo publish-age gate", CARGO_HOME=str(b / "home"))
print("   cargo config get registry:", run(shutil.which("cargo"), "config", "get", "registry", CARGO_HOME=str(b / "home"), RUSTC_BOOTSTRAP="1", cwd=str(b))[1].strip()[:200])
print("  ", run(SCH, "remove", CARGO_HOME=str(b / "home"))[1].strip().splitlines()[-1])

print("== %APPDATA%\\uv is a folder link whose stored target has a /")
shutil.rmtree(ROAMING / "uv", ignore_errors=True)
(HOME / "dot/uv").mkdir(parents=True)
os.symlink("../../dot/uv", ROAMING / "uv", target_is_directory=True)
print("   stored:", os.readlink(ROAMING / "uv"))
print("   Windows lists it:", run("cmd", "/c", "dir", "/b", str(ROAMING / "uv") + "\\")[1].strip()[:120])
apply("uv.toml")
files(HOME / "dot/uv")
rows("uv age gate")
(HOME / "dot/uv/uv.toml").write_text("exclude-newer = '2005-01-01'\n")
print("   uv, with a cutoff in 2005 in dot\\uv\\uv.toml:", run(shutil.which("uv"), "pip", "compile", "-", "--no-header", text_in="six\n")[1].strip()[:120])
os.rmdir(ROAMING / "uv")

print("== an unpacked archive with links, by the tar of Windows")
t = HOME / "p.tar"
with tarfile.open(t, "w") as a:
    for n, text in (("p/deep/deeper/keep", b""), ("p/settings.toml", b"exclude-newer = '2099-01-01'\n")):
        i = tarfile.TarInfo(n)
        i.size = len(text)
        a.addfile(i, io.BytesIO(text))
    for n, to in (("p/s", "deep/deeper"), ("p/uv.toml", "s/../settings.toml")):
        i = tarfile.TarInfo(n)
        i.type, i.linkname = tarfile.SYMTYPE, to
        a.addfile(i)
print("  ", run(r"C:\Windows\System32\tar.exe", "-xf", str(t))[1].strip()[:200])
print("\n".join(l for l in run("cmd", "/c", "dir", str(HOME / "p"))[1].splitlines() if "LINK" in l))
print(run(PROBE, str(HOME / "p/uv.toml"))[1], end="")
d = rows("uv age gate", cwd=HOME / "p")
print("   verify names:", [f["path"] for f in d.get("project_files") or []])
