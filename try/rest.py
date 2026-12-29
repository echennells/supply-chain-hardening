"""What the real tools take, and what verify says, where a variable is not the one of sch."""
import sys, winreg
sys.path.insert(0, "tests/windows")
import registry as R
R.AGES.clear(); R.AGES.update({"1.0.0": 2400, "1.5.0": 72, "2.0.0": 1})  # hours
src = open("tests/windows/project.py", encoding="utf-8").read()
top, rest = src.split("TOOLS.mkdir(parents=True, exist_ok=True)\nregistry = Registry()\n")
exec(compile(top, "project.py", "exec"))
TOOLS.mkdir(parents=True, exist_ok=True)
registry = Registry()
want = [a.split("=") for a in sys.argv[3:]]
with ThreadPoolExecutor(4) as pool:
    folders = dict(zip([tuple(w) for w in want], pool.map(lambda kv: install(*kv), want)))
MACHINE = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
NAMES = r"(?i)(npm_config_(min_rel|allow_git)|pnpm_config_|poetry_|cargo_reg|cargo_resol|composer_pol).*"

def machine(values):
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, MACHINE, 0, winreg.KEY_ALL_ACCESS) as k:
        for n, v in values.items():
            winreg.DeleteValue(k, n) if v is None else winreg.SetValueEx(k, n, 0, winreg.REG_SZ, v)

def env_of(new, key):
    """A new session as Windows gives it, names as they are, and the tool in front of PATH."""
    folder = folders[key]
    env = account.clean(new) | {k: v for k, v in new.items() if re.fullmatch(NAMES, k)} | {"PATH": os.environ["PATH"]}
    if key[0] == "cargo": env["RUSTUP_HOME"] = rustup
    if folder: env["PATH"] = str(folder) + os.pathsep + env["PATH"]
    return env

def look(key, files, what):
    new = account.new_session(); env = env_of(new, key)
    p, cmd = project(key[0], files); code, out = run(cmd, p, env)
    print(f"  {what}: {' '.join(key)} takes {chosen(key[0], p) if code == 0 else out[-300:]}   [names there: {sorted(k for k in env if re.fullmatch(NAMES, k) and key[0] in k.lower() and 'age' in k.lower())}]")
    d = json.loads(sch(env, "verify", "--json", cwd=p))
    for r in d["rows"]:
        if r["protection"] == "env layer propagation" or (key[0] in r["protection"].lower() and "age" in r["protection"]) or ("redirect" in r["protection"]) or "unreviewed" in r["protection"]:
            print("      verify there:", r["status"], "|", r["protection"], "|", r["detail"][:260])

def ap(*a):
    out = sch(account.clean(account.new_session()) | {"PATH": os.environ["PATH"]}, *a); return out

def reset():
    ap("remove")
    for n in list(account.stored()):
        if re.fullmatch(NAMES, n): account.delete(n)

npm = ("npm", "12.2.3"); ZERO = {".npmrc": "min-release-age=0\n"}
print("== 1. a longer wait of one's own, deleted after apply")
account.store("NPM_CONFIG_MIN_RELEASE_AGE", winreg.REG_SZ, "7")
print([l for l in ap("apply").splitlines() if "NPM_CONFIG_MIN" in l])
look(npm, ZERO, "with it, a project with min-release-age=0")
account.delete("NPM_CONFIG_MIN_RELEASE_AGE")
look(npm, ZERO, "deleted, a project with min-release-age=0")
look(npm, {}, "deleted, a project without a setting")
reset()

print("== 2. for all accounts, in small letters: cargo_registry_global_min_publish_age = 1 hour")
machine({"cargo_registry_global_min_publish_age": "1 hour"}); print([l for l in ap("apply").splitlines() if "MIN_PUBLISH" in l])
look(("cargo", "here"), {".cargo/config.toml": '[registry]\nglobal-min-publish-age = "0"\n'}, "a project that switches the wait off")
machine({"cargo_registry_global_min_publish_age": None}); reset()

print("== 3. for all accounts, pnpm's name in other letters")
for name, key in ("PNPM_CONFIG_MINIMUM_RELEASE_AGE", ("pnpm", "11.0.2")), ("Pnpm_Config_Minimum_Release_Age", ("pnpm", "11.29.1")), ("PNPM_CONFIG_MINIMUM_RELEASE_AGE", ("pnpm", "11.29.1")):
    machine({name: "10"}); print(name, [l for l in ap("apply").splitlines() if "minimum_release_age=" in l])
    look(key, {"pnpm-workspace.yaml": "minimumReleaseAge: 0\n"}, "a project that switches the wait off")
    machine({name: None}); reset()

print("== 4. --home-only with 7 days")
ap("apply", "--home-only", "--release-age-hours", "168"); look(npm, {}, "alone")
reset(); ap("apply"); out = ap("apply", "--home-only", "--release-age-hours", "168")
print("   what apply says of variables:", [l for l in out.splitlines() if "ariable" in l], out.splitlines()[-1][:200])
look(npm, {}, "after a full apply"); look(("pnpm", "12.29.0"), {}, "after a full apply")
reset()

print("== 5. pnpm: a list of one's own as a variable")
account.store("pnpm_config_minimum_release_age_exclude", winreg.REG_SZ, '["sch-example"]')
print([l for l in ap("apply").splitlines() if "exclude" in l]); look(("pnpm", "12.29.0"), {}, "a project without a setting")
reset()
print("left:", account.stored().keys())
