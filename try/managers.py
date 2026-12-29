import json, os, re, subprocess, winreg
from pathlib import Path
HOME = Path(os.environ["USERPROFILE"])
EXE = {"earlier": r"C:\earlier\sch.exe", "sch": r"C:\sch\sch.exe"}
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
SYS = r";C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0"
def run(*c, cwd=HOME, show=False, **more):
    try:
        p = subprocess.run([str(x) for x in c], cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=400)
    except Exception as e:
        print("$", *c, "->", e); return subprocess.CompletedProcess(c, 1, "", "")
    if show:
        print("$", *c, "->", p.returncode, (p.stdout[-300:] + p.stderr[-300:]).strip())
    return p
def machine():
    r = {}
    for root, key in ((winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"), (winreg.HKEY_CURRENT_USER, "Environment")):
        with winreg.OpenKey(root, key) as k:
            for i in range(winreg.QueryInfoKey(k)[1]):
                n, v, _ = winreg.EnumValue(k, i)
                r[n.upper()] = r.get("PATH", "") + ";" + v if n.upper() == "PATH" else v
    return r
now = machine()
print({k: v for k, v in now.items() if re.search("NVM|VOLTA|FNM|SCOOP", k)}, [p for p in now["PATH"].split(";") if re.search("(?i)nvm|volta|fnm|scoop|composer", p)])
def compare(title, path, **more):
    e = {"PATH": path + SYS, **more}
    print("=====", title, "|", path)
    for n in ("npm", "pnpm", "yarn", "composer"):
        w = run("where.exe", n, **e).stdout.split("\n")[0].strip()
        if w:
            print("   ", n, w, run("cmd", "/d", "/c", n + " --version", **e).stdout.strip()[:60])
    said = []
    for exe in EXE:
        p = run(EXE[exe], "preflight", **e)
        notes = [l[:260] for l in (p.stdout + p.stderr).splitlines() if re.search(r"(?i)scripts|does not (start|run)|other accounts|refused|version sch|fixed date|age gate for", l) and "write_file" not in l]
        d = run(EXE[exe], "verify", "--json", **e)
        try:
            rows = {r["protection"]: (r["status"], r["detail"][:120]) for r in json.loads(d.stdout)["rows"]}
        except ValueError:
            rows = {"none": d.stderr[-300:]}
        said.append((p.returncode, notes, rows))
    a, b = said
    print("    the same" if a == b else "    DIFFERENT")
    for l in b[1]:
        print("      now:", l)
    if a != b:
        for l in a[1]:
            print("      earlier:", l)
        for n in sorted(set(a[2]) | set(b[2])):
            if a[2].get(n) != b[2].get(n):
                print("      ", n, a[2].get(n), "->", b[2].get(n))
choco = r"C:\ProgramData\chocolatey\bin"
# nvm-windows
nvm = now.get("NVM_HOME", r"C:\ProgramData\nvm"); link = now.get("NVM_SYMLINK", r"C:\nvm4w\nodejs")
v = {"NVM_HOME": nvm, "NVM_SYMLINK": link}
print("nvm:", nvm, link, os.path.exists(nvm))
run(nvm + r"\nvm.exe", "install", "24.12.0", show=True, **v); run(nvm + r"\nvm.exe", "use", "24.12.0", show=True, **v)
print("link:", os.path.lexists(link), os.path.realpath(link))
print(run("icacls", os.path.dirname(link)).stdout[:500])
compare("nvm-windows", nvm + ";" + link, **v)
(HOME / ".npmrc").write_text("prefix=${APPDATA}\\npm\n", newline="")
compare("nvm-windows, prefix=${APPDATA}\\npm in ~/.npmrc", nvm + ";" + link, **v)
(HOME / ".npmrc").unlink()
# fnm
fnm = next((str(p) for p in Path(r"C:\ProgramData\chocolatey\lib\fnm").rglob("fnm.exe")), "fnm")
run(fnm, "install", "24.12.0", show=True)
p = run(fnm, "env", "--shell", "cmd", show=False).stdout
e = dict(re.findall(r"(?m)^SET ([^=]+)=(.*?)\r?$", p)); path = e.pop("PATH", "").split(";")[0]
run(fnm, "use", "24.12.0", show=True, **e)
compare("fnm", path, **e)
# volta
volta = next((str(p.parent) for p in Path(r"C:\Program Files\Volta").glob("volta.exe")), "")
e = {"VOLTA_HOME": str(HOME / r"AppData\Local\Volta")}
p1 = volta + ";" + e["VOLTA_HOME"] + r"\bin"
run(volta + r"\volta.exe", "install", "node@24.12.0", show=True, **{**e, "PATH": p1 + SYS})
run(volta + r"\volta.exe", "install", "pnpm@10.34.10", show=True, **{**e, "PATH": p1 + SYS, "VOLTA_FEATURE_PNPM": "1"})
compare("volta", p1, **e)
# scoop
shims = HOME / r"scoop\shims"
sc = {"PATH": str(shims) + SYS + r";C:\Program Files\Git\cmd;C:\Program Files\7-Zip"}
for app in ("nodejs-lts", "pnpm", "yarn", "composer"):
    run("cmd", "/d", "/c", f"scoop install {app}", show=True, **sc)
print(sorted(p.name for p in shims.glob("*"))[:60] if shims.exists() else "no scoop")
for n in ("composer.cmd", "yarn.cmd", "npm.cmd"):
    if (shims / n).exists():
        print("##", n, (shims / n).read_text()[:300])
u = machine()["PATH"].split(";")
compare("scoop", ";".join(dict.fromkeys([p for p in u if "scoop" in p.lower()] + [str(shims)])))
# chocolatey's composer
c = next((p for p in u if "composer" in p.lower()), r"C:\ProgramData\ComposerSetup\bin")
for f in Path(c).glob("*.bat") if os.path.isdir(c) else ():
    print("##", f, f.read_text()[:300])
compare("composer's installer", c + r";C:\tools\php;C:\Program Files\nodejs")
