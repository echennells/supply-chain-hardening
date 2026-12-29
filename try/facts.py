"""What the real tools do with two spellings of a name, and which ways lead past a variable."""
import ctypes, sys, winreg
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
    folders = {tuple(w): f for w, f in zip(want, pool.map(lambda kv: install(*kv), want))}
exec(compile(rest[rest.index("def session("):rest.index("variables = account.stored()")], "project2.py", "exec"))
keys = [tuple(w) for w in want]
before = account.new_session()
BASH = r"C:\Program Files\Git\bin\bash.exe"

def go(key, of, files, spec="*", more=None, args=(), first=None):
    p, cmd = project(key[0], files, spec)
    env = (first or {}) | session(of, folders[key], key[0]) | (more or {})
    code, out = run([*cmd, *args], p, env)
    return chosen(key[0], p) if code == 0 else [l[:200] for l in out.splitlines() if "rror" in l or "ERR" in l][:3], p

OFFS = {t: v[0][1] for t, v in OFF.items()}
SECOND = {"npm": ["npm_config_min_release_age"], "pnpm": ["PNPM_CONFIG_MINIMUM_RELEASE_AGE", "Pnpm_Config_Minimum_Release_Age"], "poetry": ["poetry_solver_min_release_age"],
          "cargo": ["cargo_registry_global_min_publish_age"], "composer": ["composer_policy_cooldown_period"]}
LONGER = {
    "npm": {".npmrc": "min-release-age=7\n"},
    "pnpm": {"pnpm-workspace.yaml": "minimumReleaseAge: 10080\n"},
    "poetry": {"poetry.toml": "[solver]\nmin-release-age = 7\n"},
    "cargo": {".cargo/config.toml": '[registry]\nglobal-min-publish-age = "7 days"\n'},
    "composer": {"composer.json": json.dumps({"config": {"policy": {"cooldown": {"period": 604800}}}})},
}
ONCE = {"npm": (["--min-release-age=7"], {}), "pnpm": (["--config.minimumReleaseAge=10080"], {}), "poetry": ([], {"POETRY_SOLVER_MIN_RELEASE_AGE": "7"}),
        "cargo": ([], {"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE": "7 days"}), "composer": ([], {"COMPOSER_POLICY_COOLDOWN_PERIOD": "604800"})}
sch(session(before, None), "apply")
after = account.new_session()
print("== a second spelling of the name with the value 0, behind and in front of the one of sch; no setting in the project")
for key in keys:
    for name in SECOND[key[0]]:
        zero = {name: "0"}
        print(" ", *key, name, "| behind:", go(key, after, {}, more=zero)[0], "| in front:", go(key, after, {}, first=zero)[0])
print("== the same in Git Bash")
show = "import ctypes,ctypes.wintypes as W;k=ctypes.windll.kernel32;k.GetEnvironmentStringsW.restype=ctypes.c_void_p;a=k.GetEnvironmentStringsW();o=[]\nwhile (t:=ctypes.wstring_at(a)): o.append(t);a+=2*(len(t)+1)\nprint([x for x in o if 'poetry_solver' in x.lower() or 'composer_policy_cooldown_p' in x.lower() or 'npm_config_min_rel' in x.lower() or 'minimum_release_age=' in x.lower()])"
env = session(after, None)
r = subprocess.run([BASH, "-c", "export npm_config_min_release_age=0 poetry_solver_min_release_age=0 composer_policy_cooldown_period=0 PNPM_CONFIG_MINIMUM_RELEASE_AGE=0; python -c \"$SHOW\""], env=env | {"SHOW": show}, capture_output=True, text=True); print("  the block:", r.stdout.strip(), r.stderr[-300:])
print("== a project that waits 7 days")
for key in keys:
    args, more = ONCE[key[0]]
    print(" ", *key, "| new session:", go(key, after, LONGER[key[0]])[0], "| with the option or variable for this one command:", go(key, after, LONGER[key[0]], more=more, args=args)[0])
sch(session(before, None), "apply", "--release-age-hours", "168")
week = account.new_session()
for key in keys:
    print(" ", *key, "| after sch apply --release-age-hours=168:", go(key, week, LONGER[key[0]])[0], "| a project without a setting:", go(key, week, {})[0])
sch(session(before, None), "apply", "--env-layer=false")
none = account.new_session()
for key in keys:
    print(" ", *key, "| after sch apply --env-layer=false:", go(key, none, LONGER[key[0]])[0])
print("== npm: a Git source that the project allows")
g = TOOLS / "gitdep"; g.mkdir(); (g / "package.json").write_text('{"name":"gitdep","version":"1.0.0"}')
for c in (["git", "init", "-q", "."], ["git", "add", "."], ["git", "-c", "user.name=x", "-c", "user.email=x@example.test", "commit", "-qm", "x"]):
    run(c, g, os.environ)
def git(key, of, args=(), more=None):
    p, cmd = project("npm", {".npmrc": "allow-git=all\n"})
    (p / "package.json").write_text(json.dumps({"name": "sample", "private": True, "version": "1.0.0", "dependencies": {"gitdep": "git+file:///" + str(g).replace("\\", "/")}}))
    code, out = run([*cmd, *args], p, session(of, folders[key], "npm") | (more or {})); return code, [l for l in out.splitlines() if "error code" in l]
for key in keys:
    if key[0] == "npm":
        print(" ", *key, "| --env-layer=false:", git(key, none), "| new session:", git(key, after), "| with --allow-git=all:", git(key, after, ["--allow-git=all"]), "| with NPM_CONFIG_ALLOW_GIT=all:", git(key, after, more={"NPM_CONFIG_ALLOW_GIT": "all"}))
print("== pnpm: a list of one's own")
for text in '["sch-example"]', '["sch-*"]':
    account.store("pnpm_config_minimum_release_age_exclude", winreg.REG_SZ, text)
    print(text, [l for l in sch(session(before, None), "apply").splitlines() if "exclude" in l])
    own = account.new_session()
    for key in keys:
        if key[0] != "pnpm":
            continue
        got, p = go(key, own, {}); env = session(own, folders[key], "pnpm"); shutil.rmtree(p / "node_modules", ignore_errors=True)
        code, out = run(["pnpm", "install", "--frozen-lockfile"], p, env)
        shutil.rmtree(p / "node_modules", ignore_errors=True); code2, out2 = run(["pnpm", "install", "--frozen-lockfile"], p, session(after, folders[key], "pnpm"))
        print(" ", *key, "| takes", got, "| --frozen-lockfile with it: exit", code, "| with the list of sch: exit", code2, [l[:160] for l in out2.splitlines() if "ERR_" in l][:1])
    sch(session(before, None), "remove"); account.delete("pnpm_config_minimum_release_age_exclude")
print("== where the name is written differently")
for key in keys:
    if key[0] == "pnpm":
        for name in SECOND["pnpm"]:
            env = {k: v for k, v in session(after, folders[key], "pnpm").items() if k != "pnpm_config_minimum_release_age"} | {name: "2880"}
            p, cmd = project("pnpm", OFFS["pnpm"]); code, out = run(cmd, p, env); print(" ", *key, name, "a project that switches the wait off:", chosen("pnpm", p) if code == 0 else out[-200:])
