"""What sch says and does about the variables of the account in less usual states."""
import json, os, re, subprocess, sys, winreg
from pathlib import Path
sys.path.insert(0, "tests/windows")
import account
SCH, HOME = r"C:\sch\sch.exe", Path(os.environ["USERPROFILE"])
MACHINE = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
PATH = os.environ["PATH"]

def sch(*a, env=None, cwd=None):
    p = subprocess.run([SCH, *a], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, cwd=cwd)
    return p.returncode, p.stdout + p.stderr

def session():
    return account.clean(account.new_session()) | {k: v for k, v in account.new_session().items() if re.match(r"(?i)(npm|pnpm|poetry|cargo|composer)_", k)} | {"PATH": PATH}

def rows(env, *names, cwd=None):
    p = subprocess.run([SCH, "verify", "--json"], capture_output=True, text=True, encoding="utf-8", env=env, cwd=cwd)
    d = json.loads(p.stdout)
    for r in d["rows"]:
        if any(n in r["protection"] for n in names):
            print("   verify:", r["status"], "|", r["protection"], "|", r["detail"][:420])
    return d

def lines(out, *words):
    for l in out.splitlines():
        if any(w in l for w in words):
            print("   ", l[:330])

def reset():
    sch("remove")
    for n in list(account.stored()):
        if re.match(r"(?i)(npm|pnpm|poetry|cargo|composer)_", n):
            account.delete(n)

def machine(values):
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, MACHINE, 0, winreg.KEY_ALL_ACCESS) as k:
        for n, v in values.items():
            if v is None:
                winreg.DeleteValue(k, n)
            else:
                winreg.SetValueEx(k, n, 0, winreg.REG_SZ, v)

def title(t):
    print("\n==== " + t, flush=True)

npm = r"npm.cmd"
def npm_age(env, cwd=str(HOME)):
    p = subprocess.run(["cmd", "/c", "npm", "config", "get", "min-release-age"], capture_output=True, text=True, env=env, cwd=cwd)
    return p.stdout.strip()

title("numbers in the summary")
code, out = sch("apply"); lines(out, "sch: ", "variables checked")
print("   file lines:", len([l for l in out.splitlines() if re.search(r" (merge_npmrc|write_file) ", l)]), " variable lines:", len([l for l in out.splitlines() if " variable  " in l]))
print("   summary:", out.strip().splitlines()[-1][:200], "| all lines with checked:", [l for l in out.splitlines() if "checked" in l])
code, out = sch("remove"); lines(out, "sch: ")

title("a longer wait of one's own stays, and is deleted later")
account.store("NPM_CONFIG_MIN_RELEASE_AGE", winreg.REG_SZ, "7")
code, out = sch("apply"); lines(out, "NPM_CONFIG_MIN_RELEASE_AGE")
print("  with it, new session:"); rows(session(), "env layer")
account.delete("NPM_CONFIG_MIN_RELEASE_AGE")
new = session(); print("  deleted. New session has", sorted(k for k in new if k.upper().startswith("NPM_")))
proj = HOME / "cloned"; proj.mkdir(exist_ok=True)
(proj / "package.json").write_text('{"name":"x","version":"1.0.0"}'); (proj / ".npmrc").write_text("min-release-age=0\n")
print("  the home folder:"); rows(new, "env layer", "npm publish-age")
print("  a project with min-release-age=0:"); rows(new, "env layer", "npm publish-age", "npm repo", cwd=str(proj))
print("  npm there takes a wait of:", repr(npm_age(new, str(proj))))
account.store("NPM_CONFIG_MIN_RELEASE_AGE", winreg.REG_SZ, "0")
print("  0 in place of it:"); rows(session(), "env layer")
reset()

title("all ten are there for all accounts, set by the administrator")
sch("apply"); mine = {n: v[1].decode("utf-16-le").rstrip("\0") for n, v in account.stored().items() if n in account.OF_SCH}
sch("remove"); machine(mine)
code, out = sch("apply"); print("   exit", code); lines(out, "variable  ")
print("  new session has", len([k for k in session() if k in account.OF_SCH])); rows(session(), "env layer")
sch("remove"); machine({n: None for n in mine}); reset()

title("names in another case for all accounts")
machine({"cargo_registry_global_min_publish_age": "1 hour", "PNPM_CONFIG_MINIMUM_RELEASE_AGE": "10", "npm_config_min_release_age": "0"})
code, out = sch("apply"); lines(out, "MIN_PUBLISH", "minimum_release_age=", "NPM_CONFIG_MIN")
new = session(); print("  new session:", {k: v for k, v in new.items() if re.search("(?i)min_publish|minimum_release_age$|min_release", k)})
rows(new, "env layer", "cargo publish", "pnpm age")
sch("remove"); machine({"cargo_registry_global_min_publish_age": None, "PNPM_CONFIG_MINIMUM_RELEASE_AGE": None, "npm_config_min_release_age": None}); reset()

title("Git Bash: a second spelling of one name")
sch("apply"); new = session(); bash = r"C:\Program Files\Git\bin\bash.exe"
seen = {}
show = "import os;print(sorted((k,v) for k,v in os.environ.items() if 'MIN_RELEASE_AGE' in k.upper() and 'NPM' in k.upper()))"
print("  python there has", subprocess.run([bash, "-c", f'export npm_config_min_release_age=0; python -c "{show}"'], capture_output=True, text=True, env=new).stdout.strip())
print("  npm there has", repr(subprocess.run([bash, "-c", "export npm_config_min_release_age=0; npm config get min-release-age"], capture_output=True, text=True, env=new).stdout.strip()))
print("  node there has", subprocess.run([bash, "-c", "export npm_config_min_release_age=0; node -p \"Object.entries(process.env).filter(e=>/npm_config_min_rel/i.test(e[0]))\""], capture_output=True, text=True, env=new).stdout.strip())
for i in range(12):
    p = subprocess.run([bash, "-c", "export npm_config_min_release_age=0; /c/sch/sch.exe verify --json"], capture_output=True, text=True, encoding="utf-8", env=new)
    for r in json.loads(p.stdout)["rows"]:
        if r["protection"] in ("env layer propagation", "npm publish-age gate"):
            key = (r["protection"], r["status"], r["detail"][:230]); seen[key] = seen.get(key, 0) + 1
for k, n in seen.items(): print("  ", n, "x", k)
reset()

title("everything, and then --home-only with a longer wait")
sch("apply"); code, out = sch("apply", "--home-only", "--release-age-hours", "168")
print("   exit", code); lines(out, "variable", "note:", "sch: ")
new = session(); print("  ~/.npmrc:", [l for l in (HOME / ".npmrc").read_text().splitlines() if l.startswith("min-release-age")], " variable:", new.get("NPM_CONFIG_MIN_RELEASE_AGE"), " npm takes:", npm_age(new))
rows(new, "env layer", "npm publish-age", "env config-redirect", "cargo publish")
reset()

title("a variable that the person deleted, with another case before")
account.store("npm_config_allow_git", winreg.REG_SZ, "all"); sch("apply"); account.delete("NPM_CONFIG_ALLOW_GIT")
code, out = sch("remove"); lines(out, "ALLOW_GIT"); print("  there now:", {k: v for k, v in account.stored().items() if "allow_git" in k.lower()})
reset()

title("--env-layer=false after variables of one's own")
account.store("POETRY_SOLVER_MIN_RELEASE_AGE", winreg.REG_SZ, "0")
sch("apply"); code, out = sch("apply", "--env-layer=false"); lines(out, "POETRY"); print("  ", account.stored().get("POETRY_SOLVER_MIN_RELEASE_AGE")); rows(session(), "env layer", "env config-redirect")
reset()
