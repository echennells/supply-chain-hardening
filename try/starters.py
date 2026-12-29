import os, re, shutil, subprocess, sys, json
from pathlib import Path
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
LOCAL, ROAMING = Path(env["LOCALAPPDATA"]), Path(env["APPDATA"])
NODE = Path(r"C:\Program Files\nodejs")
SYSTEM = r"C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0"
def run(*c, cwd=HOME, show=False, **more):
    p = subprocess.run([str(x) for x in c], cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    if show or p.returncode and show is not None:
        print("$", *c, "->", p.returncode, (p.stdout[-600:] + p.stderr[-900:]).strip())
    return p
npm = str(NODE / "npm.cmd")
print("node", run(NODE / "node.exe", "--version").stdout.strip(), "npm", run(npm, "--version").stdout.strip())
run(npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(NODE), "npm@12.2.3", show=True)
print("npm now", run(npm, "--version").stdout.strip())

def compare(title, path, only=("npm", "pnpm", "yarn", "script", "bundle"), **more):
    print("=====", title)
    for exe in ("earlier", "sch"):
        rc = HOME / ".npmrc"
        had = rc.read_bytes() if rc.exists() else None
        p = run(f"C:\\sch\\{exe}.exe", "preflight", show=None, PATH=path, **more)
        a = run(f"C:\\sch\\{exe}.exe", "apply", show=None, PATH=path, **more)
        text = rc.read_text() if rc.exists() else ""
        block = [l for l in text.splitlines() if re.match(r"\s*(ignore-scripts|allow-git|min-release-age|before)", l)]
        print(f"--- {exe}: preflight {p.returncode} apply {a.returncode} .npmrc has {block}")
        for l in (p.stdout + p.stderr).splitlines():
            if re.search(r"(?i)script|version|does not run|not start|cannot read|withheld", l):
                print("     ", l[:420])
        r = run(f"C:\\sch\\{exe}.exe", "remove", show=None, PATH=path, **more)
        now = rc.read_bytes() if rc.exists() else None
        print(f"    remove {r.returncode}; .npmrc as before: {now == had}")

compare("npm 12 alone", f"{NODE};{SYSTEM}")
ph = LOCAL / "pnpm"
first = HOME / "first"
run(npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(first), "pnpm@11.29.1", show=True)
compare("npm 12, pnpm 11 that npm installed for the account", f"{first};{NODE};{SYSTEM}")
for v in ("11.29.1", "10.34.10"):
    if v != "11.29.1":
        run(npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(first), "pnpm@" + v, show=True)
    home = HOME / ("pnpm-home-" + v)
    home.mkdir()
    (home / "bin").mkdir()
    path = f"{home};{home}\\bin;{first};{NODE};{SYSTEM}"
    run(first / "pnpm.cmd", "add", "-g", "pnpm@11.29.1", "yarn@1.22.22", "npm@12.2.3", show=True, PATH=path, PNPM_HOME=str(home))
    for f in sorted([*home.glob("*.cmd"), *home.glob("bin/*.cmd")]):
        print("##", f)
        print(f.read_text(errors="replace"))
    places = f"{home}\\bin;{home};{NODE};{SYSTEM}"
    print("starts:", run("cmd", "/d", "/c", "pnpm --version", PATH=places, PNPM_HOME=str(home)).stdout.strip())
    compare(f"pnpm 11 and npm 12 that pnpm {v} installed with add -g", places, PNPM_HOME=str(home))
# pnpm's own folder with self-update
home = LOCAL / "pnpm"
home.mkdir(exist_ok=True)
run(first / "pnpm.cmd", "self-update", "11.29.1", show=True, PATH=f"{home};{home}\\bin;{first};{NODE};{SYSTEM}", PNPM_HOME=str(home))
for f in sorted([*home.glob("*.cmd"), *home.glob("bin/*.cmd")]):
    print("##", f)
    print(f.read_text(errors="replace"))
compare("after pnpm self-update", f"{home}\\bin;{home};{NODE};{SYSTEM}", PNPM_HOME=str(home))

print("== a starter with a full path in a remark, as scoop's shim add makes them")
shims = HOME / "shims"
shims.mkdir()
(shims / "npm.cmd").write_text('@rem C:\\Program Files\\nodejs\\npm.cmd\r\n@"C:\\Program Files\\nodejs\\npm.cmd" %*\r\n', newline="")
compare("npm 12 behind such a starter", f"{shims};{SYSTEM}")

print("== Ruby")
ruby = sorted(Path(r"C:\hostedtoolcache\windows\Ruby").glob("3*/x64"))[-1]
own = Path(r"C:\Program Files\Ruby")
subprocess.run(["robocopy", str(ruby), str(own), "/E", "/NFL", "/NDL", "/NJH", "/NJS", "/NP"], stdout=subprocess.DEVNULL)
for name in ("bundle.bat", "gem.cmd"):
    print("##", name); print((own / "bin" / name).read_text(errors="replace") if (own / "bin" / name).exists() else "none")
marker = HOME / "marker.txt"
script = own / "bin/bundle"
print("bundle there:", script.exists(), run("cmd", "/d", "/c", "bundle --version", PATH=f"{own}\\bin;{SYSTEM}").stdout.strip())
script.write_text(f"File.write('{str(marker).replace(chr(92), '/')}', 'x')\nputs 'Bundler version 4.0.1'\n")
for what in ("only administrators can write it", "every account can write it"):
    for exe in ("earlier", "sch"):
        marker.unlink(missing_ok=True)
        p = run(f"C:\\sch\\{exe}.exe", "preflight", show=None, PATH=f"{own}\\bin;{SYSTEM}")
        print(f"the file bundle beside bundle.bat, {what}: {exe} started it: {marker.exists()}", p.returncode)
    run("icacls", script, "/grant", "*S-1-5-32-545:M", show=True)

folders = [str(NODE), str(first), str(own / "bin"), str(ruby / "bin"), r"C:\ProgramData\ComposerSetup\bin", *[str(p) for p in Path(r"C:\ProgramData\chocolatey\lib").glob("*/*/*/bin")], *os.environ["PATH"].split(";")]
folders += [str(p) for p in (HOME / "pnpm-home-11.29.1", HOME / "pnpm-home-11.29.1/bin", home, home / "bin", shims)]
src = Path(os.environ["GITHUB_WORKSPACE"])
p = subprocess.run(["go", "test", "-count=1", "-run", "TestListStarters", "-v", "./internal/probe"], cwd=src, env={**os.environ, "STARTERS": ";".join(dict.fromkeys(folders))}, capture_output=True, text=True, encoding="utf-8", errors="replace")
print(p.stdout[-60000:], p.stderr[-3000:])

print("== an npm in a folder of C:\\ that every account can add to, and a prefix in ~/.npmrc")
open_ = Path(r"C:\nvm4w")
subprocess.run(["robocopy", str(NODE), str(open_ / "nodejs"), "/E", "/NFL", "/NDL", "/NJH", "/NJS", "/NP"], stdout=subprocess.DEVNULL)
shutil.move(str(NODE), str(NODE) + "-away")
rc = HOME / ".npmrc"
for text in (None, "prefix=${APPDATA}\\npm\n", "prefix=${USERPROFILE}/npm-global\n", f"prefix={ROAMING}\\npm\n", f"prefix={str(ROAMING).replace(chr(92), chr(92)*2)}\\\\npm\n", "prefix=~/npm-global\n", "globalconfig=${APPDATA}\\npm\\etc\\npmrc\n"):
    rc.unlink(missing_ok=True)
    if text:
        rc.write_text(text, newline="")
    print("npm says", run(open_ / "nodejs/npm.cmd", "config", "get", "globalconfig", PATH=f"{open_}\\nodejs;{SYSTEM}").stdout.strip())
    compare(f"~/.npmrc {text!r}", f"{open_}\\nodejs;{SYSTEM}")
rc.unlink(missing_ok=True)
