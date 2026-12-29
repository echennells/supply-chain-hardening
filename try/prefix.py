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

EXE = {"earlier": r"C:\earlier\sch.exe", "sch": r"C:\sch\sch.exe"}
def compare(title, path, only=("npm", "pnpm", "yarn", "script", "bundle"), **more):
    print("=====", title)
    for exe in ("earlier", "sch"):
        rc = HOME / ".npmrc"
        had = rc.read_bytes() if rc.exists() else None
        p = run(EXE[exe], "preflight", show=None, PATH=path, **more)
        a = run(EXE[exe], "apply", show=None, PATH=path, **more)
        text = rc.read_text() if rc.exists() else ""
        block = [l for l in text.splitlines() if re.match(r"\s*(ignore-scripts|allow-git|min-release-age|before)", l)]
        print(f"--- {exe}: preflight {p.returncode} apply {a.returncode} .npmrc has {block}")
        for l in (p.stdout + p.stderr).splitlines():
            if re.search(r"(?i)script|version|does not run|not start|cannot read|withheld", l):
                print("     ", l[:420])
        r = run(EXE[exe], "remove", show=None, PATH=path, **more)
        now = rc.read_bytes() if rc.exists() else None
        print(f"    remove {r.returncode}; .npmrc as before: {now == had}")

compare("npm 12 alone", f"{NODE};{SYSTEM}")

first = HOME / "first"
run(npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(first), "pnpm@11.29.1", show=True)
compare("npm 12, pnpm 11 that npm installed for the account", f"{first};{NODE};{SYSTEM}")
print("== a starter with a full path in a remark, as scoop's shim add makes them")
shims = HOME / "shims"
shims.mkdir()
for title, text in (("with a remark", '@rem C:\\Program Files\\nodejs\\npm.cmd\r\n@"C:\\Program Files\\nodejs\\npm.cmd" %*\r\n'), ("without it", '@"C:\\Program Files\\nodejs\\npm.cmd" %*\r\n')):
    (shims / "npm.cmd").write_text(text, newline="")
    compare("npm 12 behind such a starter " + title, f"{shims};{SYSTEM}")
shutil.rmtree(shims)
print("== corepack")
run(NODE / "corepack.cmd", "enable", "--install-directory", str(HOME / "core"), show=True) if (HOME / "core").mkdir() is None else None
for f in (HOME / "core").glob("*.cmd"):
    print("##", f.name, f.read_text()[:400])
run(NODE / "corepack.cmd", "prepare", "pnpm@11.29.1", "--activate", show=True)
compare("npm 12, pnpm 11 of Corepack", f"{HOME}\\core;{NODE};{SYSTEM}")
print("== an npm folder for all accounts, C:\\ProgramData\\npm")
data = Path(r"C:\ProgramData\npm")
data.mkdir()
rc = HOME / ".npmrc"
for text in ("prefix=C:\\ProgramData\\npm\n", "prefix=C:\\ProgramData\\npm\nmin-release-age=30\n"):
    rc.write_text(text, newline="")
    compare(f"~/.npmrc {text!r}", f"{first};{NODE};{SYSTEM}")
(data / "etc").mkdir()
(data / "etc/npmrc").write_text("ignore-scripts=true\n")
compare("the same, and its etc\\npmrc blocks scripts", f"{first};{NODE};{SYSTEM}")
rc.unlink(missing_ok=True)
shutil.rmtree(data)
print("== an npm in a folder of C:\\ that every account can add to, and a prefix in ~/.npmrc")
open_ = Path(r"C:\nvm4w")
subprocess.run(["robocopy", str(NODE), str(open_ / "nodejs"), "/E", "/NFL", "/NDL", "/NJH", "/NJS", "/NP"], stdout=subprocess.DEVNULL)
shutil.move(str(NODE), str(NODE) + "-away")
shutil.rmtree(first)
shutil.rmtree(HOME / "core")
for text in (None, "prefix=${APPDATA}\\npm\n", "prefix=${APPDATA}/npm\n", "prefix=${USERPROFILE}/npm-global\n", f"prefix={ROAMING}\\npm\n", f"prefix={str(ROAMING).replace(chr(92), chr(92)*2)}\\\\npm\n", "prefix=~/npm-global\n", "globalconfig=${APPDATA}\\npm\\etc\\npmrc\n", "globalconfig=NUL\n"):
    rc.unlink(missing_ok=True)
    if text:
        rc.write_text(text, newline="")
    print("npm says", run(open_ / "nodejs/npm.cmd", "config", "get", "globalconfig", PATH=f"{open_}\\nodejs;{SYSTEM}").stdout.strip())
    compare(f"~/.npmrc {text!r}", f"{open_}\\nodejs;{SYSTEM}")
rc.unlink(missing_ok=True)
compare("npm_config_globalconfig=NUL", f"{open_}\\nodejs;{SYSTEM}", npm_config_globalconfig="NUL")
compare("npm_config_prefix", f"{open_}\\nodejs;{SYSTEM}", npm_config_prefix=f"{ROAMING}\\npm")
