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
LONGER = {
    "npm": {".npmrc": "min-release-age=7\n"},
    "pnpm": {"pnpm-workspace.yaml": "minimumReleaseAge: 10080\n"},
    "poetry": {"poetry.toml": "[solver]\nmin-release-age = 7\n"},
    "cargo": {".cargo/config.toml": '[registry]\nglobal-min-publish-age = "7 days"\n'},
    "composer": {"composer.json": json.dumps({"config": {"policy": {"cooldown": {"period": 604800}}}})},
}
sch(session(before, None), "apply")
after = account.new_session()
for key in keys:
    row = []
    for what, files, age in ("shorter", {}, "0"), ("longer", LONGER["pnpm"], "10080"):
        row += [f"{what}, option: {go(key, after, files, args=['--config.minimumReleaseAge=' + age])[0]}",
                f"{what}, option in the other letters: {go(key, after, files, args=['--config.minimum-release-age=' + age])[0]}",
                f"{what}, variable: {go(key, after, files, more={'pnpm_config_minimum_release_age': age})[0]}"]
    p, cmd = project("pnpm", {})
    (p / "package.json").write_text('{"name":"sample","version":"1.0.0"}')
    code, out = run(["pnpm", "add", "sch-example", "--config.minimumReleaseAge=0"], p, session(after, folders[key], "pnpm"))
    row.append(f"pnpm add with the option: exit {code} {chosen('pnpm', p) if code == 0 else out[-200:]}")
    print(" ", *key, "|", " | ".join(row))
