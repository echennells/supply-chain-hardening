"""roundtrip.py SCH: preflight, apply, a second apply, verify and remove on Windows.

It works on the real profile and the real variables of the account that runs
it, so only on a machine that is thrown away. Exit 1 names what was not as it
must be.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import winreg
from pathlib import Path

import account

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


def variables_are(want, what):
    now = account.stored()
    # Their order is part of nothing: Windows sorts them itself.
    wrong = [f"{n}: {want.get(n)} -> {now.get(n)}" for n in sorted(want.keys() | now.keys()) if want.get(n) != now.get(n)]
    check(not wrong, what + "".join("\n    " + w for w in wrong))


def verify_says(env, status, *texts, start=()):
    """The row about the variables, in a session with ENV."""
    p = subprocess.run([*start, SCH, "verify", "--json"], capture_output=True, text=True, encoding="utf-8", env=env, timeout=600)
    row, = [r for r in json.loads(p.stdout)["rows"] if r["protection"] == "env layer propagation"]
    check(row["status"] == status and all(t in row["detail"] for t in texts), f"verify: {row['status']} {row['detail']}")


def recorded():
    return json.loads((HOME / ".config/supply-chain-hardening/record.json").read_text())["variables"]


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
# Variables that are there already, in the forms that Windows has.
account.store("NPM_CONFIG_MIN_RELEASE_AGE", winreg.REG_SZ, "1")
account.store("Poetry_Solver_Min_Release_Age", winreg.REG_EXPAND_SZ, "%NUMBER_OF_PROCESSORS%")
account.store("COMPOSER_POLICY_COOLDOWN_BLOCK", winreg.REG_DWORD, bytes([7, 0, 0, 0]))
account.store("CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE", winreg.REG_SZ, b"a\0b")
account.store("PNPM_CONFIG_MINIMUM_RELEASE_AGE", winreg.REG_SZ, "")
account.store("COMPOSER_POLICY_COOLDOWN_PERIOD", winreg.REG_SZ, "9999999")
account.store("SCH_OTHER", winreg.REG_EXPAND_SZ, "%USERPROFILE%\\x")
variables = account.stored()
before = snapshot()

code, out = sch("preflight")
check(code == 0, "preflight ends well")
check(not differences(before, snapshot()), "preflight changes nothing")
code, out = sch("apply", "--dry-run")
check(code == 0 and "would replace variable        NPM_CONFIG_MIN_RELEASE_AGE=2" in out, "apply --dry-run names the variables")
variables_are(variables, "neither changes a variable")
code, out = sch("apply")
check(code == 0, "apply ends well")
session = account.new_session()
check(account.of_sch(session).keys() == account.OF_SCH, "a new session has all of them")
check(session["COMPOSER_POLICY_COOLDOWN_PERIOD"] == "9999999", "a longer wait of one's own stays")
check(account.stored()["SCH_OTHER"] == variables["SCH_OTHER"], "a variable that is no matter of sch stays")
verify_says({k: v for k, v in session.items() if k not in account.OF_SCH}, "GAP", "Open a new terminal")
verify_says({**session, "POETRY_SOLVER_MIN_RELEASE_AGE": "0"}, "WEAK", "POETRY_SOLVER_MIN_RELEASE_AGE")
verify_says(session, "OK")
# Git Bash hands down two spellings of a name. Each one counts, the same with every run.
bash = r"C:\Program Files\Git\bin\bash.exe", "-c", 'export poetry_solver_min_release_age=0; exec "$@"', "bash"
verify_says(session, "WEAK", "another value for poetry_solver_min_release_age", start=bash)
check(recorded()["COMPOSER_POLICY_COOLDOWN_PERIOD"] == {"value": "172800", "left": True}, "the record has the name of what sch left alone, not its value")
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
code, out = sch("apply", "--release-age-hours", "96")
check(code == 0 and account.new_session()["NPM_CONFIG_MIN_RELEASE_AGE"] == "4", "another wait changes them")
verify_says(session, "WEAK", "from an earlier sch apply")
code, out = sch("apply", "--env-layer=false")
check(code == 0, "apply without the variables ends well")
variables_are(variables, "that puts back the variables")
verify_says(session, "N/A", "--env-layer=false")
code, out = sch("apply")
check(code == 0 and account.new_session()["NPM_CONFIG_MIN_RELEASE_AGE"] == "2", "and apply sets them again")
code, out = sch("apply", "--home-only")
check(code == 0 and account.of_sch(account.new_session()).keys() == account.OF_SCH, "--home-only leaves them as they are")
check("--home-only leaves the variables" not in out, "and there is nothing to say about them")
verify_says(session, "OK")
code, out = sch("apply", "--home-only", "--release-age-hours", "168")
note = next((l for l in out.splitlines() if "--home-only leaves the variables" in l), "")
check(code == 0 and "NPM_CONFIG_MIN_RELEASE_AGE" in note and "COMPOSER_POLICY_COOLDOWN_PERIOD" not in note, f"with a longer wait it names the ones that stay shorter: {note}")
code, out = sch("apply")
check(code == 0, "apply ends well")
# What sch left alone, and the person deleted after that.
kind, data = variables["COMPOSER_POLICY_COOLDOWN_PERIOD"]
account.delete("COMPOSER_POLICY_COOLDOWN_PERIOD")
verify_says(session, "WEAK", "A new terminal does not get COMPOSER_POLICY_COOLDOWN_PERIOD")
verify_says(account.new_session(), "WEAK", "lacks COMPOSER_POLICY_COOLDOWN_PERIOD, and so does a new terminal")
code, out = sch("apply")
check(code == 0 and account.new_session()["COMPOSER_POLICY_COOLDOWN_PERIOD"] == "172800" and "left" not in recorded()["COMPOSER_POLICY_COOLDOWN_PERIOD"], "apply sets it, and the record says so")
verify_says(account.new_session(), "OK")
sch("remove")
check("COMPOSER_POLICY_COOLDOWN_PERIOD" not in account.stored(), "remove deletes it")
account.store("COMPOSER_POLICY_COOLDOWN_PERIOD", kind, data)
if account.administrator:
    # Windows keeps the letters of a variable for all accounts, which Cargo does not read.
    cargo = "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE"
    account.for_all(cargo.lower(), "1 hour")
    code, out = sch("apply")
    check(code == 0 and any(cargo in l and "Cargo does not read it: a variable for all accounts" in l for l in out.splitlines()), "apply says that Cargo does not read the variable")
    verify_says(account.new_session(), "WEAK", cargo + " in other letters", "administrator")
    old = account.new_session()
    account.for_all(cargo.lower(), None)
    verify_says(old, "WEAK", "This session lacks " + cargo)
    verify_says(account.new_session(), "OK")
sch("apply")
# What an apply leaves that was stopped.
pending = HOME / ".sch-apply-pending"
pending.touch()
code, out = sch("remove")
check(code == 1 and "unfinished apply" in out, "after a stopped apply remove refuses")
written_right("the message", out)
pending.unlink()
# A project below the home folder, whose files verify names in full from a folder in it.
project = HOME / "a project"
(project / "sub").mkdir(parents=True)
(project / ".npmrc").write_text("registry=https://other.example.test/\n")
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
variables_are(variables, "every variable is as it was, with its type")

# One that the person changed after apply is theirs, and one that they deleted stays away.
sch("apply")
account.store("NPM_CONFIG_MIN_RELEASE_AGE", winreg.REG_SZ, "secret-9")
account.delete("NPM_CONFIG_ALLOW_GIT")
verify_says(session, "WEAK", "A new terminal does not get", "NPM_CONFIG_ALLOW_GIT", "NPM_CONFIG_MIN_RELEASE_AGE")
code, out = sch("remove")
check(code == 0 and "secret-9" not in out and "NPM_CONFIG_MIN_RELEASE_AGE: changed since" in out, "remove says that it leaves a changed one")
variables_are({**variables, "NPM_CONFIG_MIN_RELEASE_AGE": (winreg.REG_SZ, "secret-9\0".encode("utf-16-le"))}, "and leaves it")
sys.exit(1 if failures else 0)
