"""The folder of npm, and the home folder, under other names on PATH."""
from common import *

mark = marker()
usual = env["PATH"]
npm_dir = Path(shutil.which("npm")).parent
run(NEW, "apply")


def short(p):
    return subprocess.run(f'for %I in ("{p}") do @echo %~sI', shell=True, capture_output=True, text=True).stdout.strip()


def npm():
    "the same npm by another name"
    joined = HOME / "node"
    subprocess.run(f'mklink /J "{joined}" "{npm_dir}"', shell=True, capture_output=True)
    at = short(npm_dir)
    rest = ";".join(d for d in usual.split(";") if d.rstrip("\\").lower() != str(npm_dir).lower())
    print("names:", at, joined)
    for name, cwd in ((at, npm_dir), (str(joined), npm_dir), (str(npm_dir), at), (str(npm_dir), joined)):
        both(f"{name} on PATH, in {cwd}", NPM, cwd=cwd, PATH=name + ";" + rest)


def home():
    "the home folder by its short name"
    shutil.copy(mark, HOME / "deno.exe")
    both(f"{short(HOME)} on PATH, in {HOME}", DENO, NPM, cwd=HOME, PATH=short(HOME) + ";" + usual)
    (HOME / "deno.exe").unlink()


for f in (npm, home):
    part(f)
