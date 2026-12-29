"""More projects and more settings of one's own."""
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
    folders = {tuple(w): f for w, f in zip(want, pool.map(lambda kv: install(*kv), want))}
exec(compile(rest[rest.index("def session("):rest.index("variables = account.stored()")], "project2.py", "exec"))
HOME = Path(os.environ["USERPROFILE"]); before = account.new_session()
def go(key, of, files, spec="*", more={}):
    p, cmd = project(key[0], files, spec); env = session(of, folders[key], key[0]) | more
    code, out = run(cmd, p, env); return (chosen(key[0], p) if code == 0 else [l for l in out.splitlines() if "rror" in l or "ERR" in l][:3]), p, out

print("== a date of one's own in ~/.npmrc: before = ten days ago")
rc = HOME / ".npmrc"; rc.write_text(f"before={stamp(240)}\n")
for v in "12.2.3", "11.19.1": print("  npm", v, "without sch:", go(("npm", v), before, {})[0])
out = sch(session(before, None), "apply"); print([l for l in out.splitlines() if "before" in l or "NPM_CONFIG_MIN" in l or "npmrc" in l]); after = account.new_session(); print("  ~/.npmrc:", [l for l in rc.read_text().splitlines() if "before" in l or "min-rel" in l])
for v in "12.2.3", "11.19.1":
    print("  npm", v, "files of sch only:", go(("npm", v), before, {})[0], "| new session:", go(("npm", v), after, {})[0])
sch(session(after, None), "remove"); rc.unlink(missing_ok=True)

print("== pnpm: configDependencies"); sch(session(before, None), "apply"); after = account.new_session()
import base64, hashlib
body = registry.files["/npm/sch-example/-/sch-example-2.0.0.tgz"][1]; sri = "sha512-" + base64.b64encode(hashlib.sha512(body).digest()).decode()
for v in "12.29.0", "11.29.1":
    got, p, out = go(("pnpm", v), after, {"pnpm-workspace.yaml": f"configDependencies:\n  sch-example: 2.0.0+{sri}\n"}, spec="1.0.0")
    f = p / "node_modules/.pnpm-config/sch-example/package.json"
    print("  pnpm", v, "install:", got, "| as a config dependency:", json.loads(f.read_text())["version"] if f.exists() else ("not there", out[-300:]))

print("== Poetry in Git Bash with the name in small letters")
key = ("poetry", "2.5.3"); bash = r"C:\Program Files\Git\bin\bash.exe"
p, cmd = project("poetry", {}); env = session(after, folders[key], "poetry"); exe = str(folders[key] / "poetry.exe").replace("\\", "/")
r = subprocess.run([bash, "-c", f"export poetry_solver_min_release_age=0; '{exe}' --no-interaction --no-cache lock"], cwd=p, env=env, capture_output=True, text=True); print("  takes", chosen("poetry", p) if r.returncode == 0 else r.stderr[-300:])
seen = {}
for i in range(16):
    r = subprocess.run([bash, "-c", "export poetry_solver_min_release_age=0; /c/sch/sch.exe verify --json"], cwd=p, env=env, capture_output=True, text=True, encoding="utf-8")
    d = json.loads(r.stdout)["rows"]; k = tuple((x["status"], x["protection"]) for x in d if x["protection"] in ("env layer propagation", "poetry publish-age gate", "env config-redirect vars")); seen[k] = seen.get(k, 0) + 1
for k, n in seen.items(): print("  ", n, "x", k)

print("== only a variable changes in a second apply")
sch(session(after, None), "remove"); account.store("POETRY_SOLVER_MIN_RELEASE_AGE", winreg.REG_SZ, "30"); sch(session(before, None), "apply"); account.delete("POETRY_SOLVER_MIN_RELEASE_AGE")
print("  deleted; second apply:", [l for l in sch(session(before, None), "apply").splitlines() if "POETRY" in l or l.startswith("sch:")]); sch(session(before, None), "remove"); print("  left after remove:", [k for k in account.stored() if k in account.OF_SCH])
