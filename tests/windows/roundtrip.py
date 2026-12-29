"""roundtrip.py SCH: preflight, apply, a second apply, verify and remove on Windows.

It works on the real profile of the account that runs it, so only on a machine
that is thrown away. Exit 1 names what was not as it must be.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

SCH = str(Path(sys.argv[1]).resolve())
HOME = Path(os.environ["USERPROFILE"])
# Folders in which sch writes. What the tools keep there besides (caches,
# packages) is not looked at.
PLACES = [".cargo/config.toml", ".cargo/cooldown.toml", ".gradle/init.d", ".m2/settings.xml", ".bundle", ".config",
          "AppData/Local/pnpm/config", *(f"AppData/Roaming/{d}" for d in ("pip", "uv", "pypoetry", "Composer", "go", "NuGet", "npm/etc"))]
failures = []


def check(ok, what):
    print(("ok      " if ok else "FAILED  ") + what, flush=True)
    if not ok:
        failures.append(what)


def snapshot():
    found = {}

    def add(p):
        if p.is_dir() and not p.is_symlink():
            found[p.relative_to(HOME).as_posix() + "/"] = ""
            for child in p.iterdir():
                add(child)
        elif p.exists():
            found[p.relative_to(HOME).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()

    for p in [q for q in HOME.iterdir() if q.is_file() and q.name.startswith(".")] + [HOME / p for p in PLACES]:
        add(p)
    # The access lists too, in the text form of Windows.
    names = [str(HOME / k) for k in found]
    ask = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; $i = [Console]::In.ReadToEnd() | ConvertFrom-Json; $o = @{}; foreach ($f in $i) { $o[$f] = (Get-Acl -LiteralPath $f).Sddl }; $o | ConvertTo-Json"
    # PowerShell 7 hands over its own module folders, with which the PowerShell
    # of Windows has no Get-Acl.
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    p = subprocess.run(["powershell", "-NoProfile", "-Command", ask], input=json.dumps(names), capture_output=True, text=True, encoding="utf-8", env=env)
    lists = json.loads(p.stdout.lstrip("\ufeff") or "{}")
    if not all(lists.get(n) for n in names):
        sys.exit("cannot read the access lists: " + p.stderr[-500:])
    return {k: (v, lists.get(str(HOME / k))) for k, v in found.items()}


def sch(*args, env=None):
    p = subprocess.run([SCH, *args], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=600)
    print(f"--- sch {' '.join(args)}  (exit {p.returncode})\n{p.stdout}{p.stderr}", flush=True)
    return p.returncode, p.stdout + p.stderr


def written_right(what, out):
    # Every path as Windows writes it, also with a space or an umlaut in it.
    home = {HOME.name, HOME.name.encode("ascii", "backslashreplace").decode().replace("\\xf6", "\\u00f6")}
    wrong = [l for l in out.splitlines() if "/C/" in l or any(n + "/" in l for n in home)]
    check(not wrong, f"{what} names places as Windows does" + "".join("\n    " + l for l in wrong[:5]))


def differences(a, b):
    return [f"{k}: {a.get(k)} -> {b.get(k)}" for k in sorted(a.keys() | b.keys()) if a.get(k) != b.get(k)]


def owned(found):
    # What sch writes belongs to the account, also where the file belonged to
    # the group Administrators before. Nothing else about it may change.
    return {k: (v, re.sub(r"^O:.*?(?=G:)", "O:own ", acl) if acl.startswith(("O:BA", OWN)) else acl) for k, (v, acl) in found.items()}


own = b"; mine\r\n//registry.example.test/:_authToken=synthetic\r\nfund=false\r\n"
if not (HOME / ".npmrc").exists():
    (HOME / ".npmrc").write_bytes(own)
before = snapshot()

code, out = sch("preflight")
check(code == 0, "preflight ends well")
check(not differences(before, snapshot()), "preflight changes nothing")
code, out = sch("apply")
check(code == 0, "apply ends well")
written_right("apply", out)
after = snapshot()
OWN = re.match(r"O:.*?(?=G:)", next(acl for k, (_, acl) in after.items() if k.endswith("record.json")))[0]
print("owner of the record:", OWN)
check(OWN != "O:BA", "what sch makes belongs to the account")
made = [k for k in after if k not in before]
print("made:", *made, sep="\n  ")
check(any(k.endswith("record.json") for k in made), "apply keeps a record")
code, out = sch("apply")
check(code == 0 and "already up to date" in out, "a second apply finds nothing to do")
# A project below the home folder, whose files verify names in full from a folder in it.
project = HOME / "a project"
(project / "sub").mkdir(parents=True)
(project / ".npmrc").write_text("registry=https://registry.example.test/\n")
os.chdir(project / "sub")
code, out = sch("verify", "--verbose")
check(str(project / ".npmrc") in out, "verify names the project's file")
written_right("verify", out)
code, out = sch("verify", "--json")
written_right("verify --json", out)
found = json.loads(out)
check([str(project / ".npmrc")] == [f["path"] for f in found["project_files"]] == [f["path"] for f in found["project_sources"]], "verify --json names it too")
os.chdir(HOME)
(project / ".npmrc").unlink()
(project / "sub").rmdir()
project.rmdir()
code, out = sch("remove")
check(code == 0, "remove ends well")
written_right("remove", out)
left = differences(owned(before), owned(snapshot()))
check(not left, "remove leaves everything as it was" + "".join("\n    " + d for d in left))
sys.exit(1 if failures else 0)
