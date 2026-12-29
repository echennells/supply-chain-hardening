"""Projects that ask for a longer wait than the one of sch, or that name packages of their own."""
import sys
sys.path.insert(0, "tests/windows")
import registry as R
R.AGES.clear(); R.AGES.update({"1.0.0": 2400, "1.5.0": 72, "2.0.0": 1})  # hours
_npm = R.Registry.npm
src = open("tests/windows/project.py", encoding="utf-8").read()
top, rest = src.split("TOOLS.mkdir(parents=True, exist_ok=True)\nregistry = Registry()\n")
exec(compile(top, "project.py", "exec"))
TOOLS.mkdir(parents=True, exist_ok=True)
registry = Registry()
want = [a.split("=") for a in sys.argv[3:]]
with ThreadPoolExecutor(4) as pool:
    folders = list(pool.map(lambda kv: install(*kv), want))
exec(compile(rest[rest.index("def session("):rest.index("variables = account.stored()")], "project2.py", "exec"))

LONGER = {
    "npm": {".npmrc": "min-release-age=7\n"},
    "pnpm": {"pnpm-workspace.yaml": "minimumReleaseAge: 10080\n"},
    "poetry": {"poetry.toml": "[solver]\nmin-release-age = 7\n"},
    "cargo": {".cargo/config.toml": '[registry]\nglobal-min-publish-age = "7 days"\n'},
    "composer": {"composer.json": json.dumps({"config": {"policy": {"cooldown": {"period": 604800}}}})},
}
before = account.new_session()
for of_apply in (None, "apply"):
    if of_apply:
        print(sch(session(before, None), "apply").split("== variables")[0][:200])
    after = account.new_session()
    name = "sch apply, new session" if of_apply else "no sch at all"
    for (tool, version), folder in zip(want, folders):
        got, out = take(tool, folder, after) if not of_apply else take(tool, folder, before)
        print(f"{tool} {version}: {'files of sch only' if of_apply else name}, no setting in the project: {got}")
        p, cmd = project(tool, LONGER[tool]); env = session(before, folder, tool)
        code, out = run(cmd, p, env); print(f"{tool} {version}: {'files of sch only' if of_apply else name}, the project waits 7 days: {chosen(tool, p) if code == 0 else out[-300:]}")
        if of_apply:
            p, cmd = project(tool, LONGER[tool]); env = session(after, folder, tool)
            code, out = run(cmd, p, env); print(f"{tool} {version}: {name}, the project waits 7 days: {chosen(tool, p) if code == 0 else out[-300:]}")
            d = json.loads(sch(env, "verify", "--json", cwd=p))
            print("    verify there:", [(r["status"], r["protection"], r["detail"][:160]) for r in d["rows"] if tool in r["protection"] and r["status"] != "OK"][:4], d["project_files"][:2])

print("\n== pnpm: a company's own packages, named in the project")
OWN = {"pnpm-workspace.yaml": "minimumReleaseAgeExclude: ['sch-example']\n"}
for (tool, version), folder in zip(want, folders):
    if tool != "pnpm": continue
    p, cmd = project(tool, OWN)
    for name, of in ("files of sch only", before), ("new session", after):
        env = session(of, folder, tool)
        code, out = run(cmd, p, env); print(f"pnpm {version} {name}: install takes {chosen(tool, p) if code == 0 else (code, out[-500:])}")
        shutil.rmtree(p / "node_modules", ignore_errors=True)
        code, out = run(["pnpm", "install", "--frozen-lockfile"], p, env); print(f"pnpm {version} {name}: --frozen-lockfile with that lock file: exit {code} {'' if code == 0 else out[-500:]}")
        shutil.rmtree(p / "node_modules", ignore_errors=True)
        if name == "files of sch only": keep = (p / "pnpm-lock.yaml").read_text()
        (p / "pnpm-lock.yaml").write_text(keep)
    print("  the way of the README: one release with the command, then its name in the project's settings")
    p, _ = project(tool, {}); env = session(after, folder, tool)
    code, out = run(["pnpm", "add", "sch-other@2.0.0", "--config.minimumReleaseAge=0"], p, env); print("   add:", code, out[-150:] if code else "")
    f = p / "pnpm-workspace.yaml"; f.write_text(f.read_text() + "minimumReleaseAgeExclude: ['sch-other', 'sch-example']\n")
    shutil.rmtree(p / "node_modules", ignore_errors=True)
    code, out = run(["pnpm", "install"], p, env); print("   install afterwards, with the name in the project, new session: exit", code, out[-500:] if code else "")
    env = session(before, folder, tool); shutil.rmtree(p / "node_modules", ignore_errors=True)
    code, out = run(["pnpm", "install"], p, env); print("   the same without the variables: exit", code, out[-300:] if code else "")
    print("  not strict, asks for the young one:", end=" ")
    got, out = take(tool, folder, after, {"pnpm-workspace.yaml": "minimumReleaseAgeStrict: false\n"}, spec="2.0.0"); print(got)

print("\n== npm: a Git source that the project allows")
g = TOOLS / "gitdep"; g.mkdir(); (g / "package.json").write_text('{"name":"gitdep","version":"1.0.0"}')
for c in (["git", "init", "-q", "."], ["git", "add", "."], ["git", "-c", "user.name=x", "-c", "user.email=x@example.test", "commit", "-qm", "x"]):
    run(c, g, os.environ)
for (tool, version), folder in zip(want, folders):
    if tool != "npm": continue
    for name, of in ("files of sch only", before), ("new session", after):
        p, cmd = project(tool, {".npmrc": "allow-git=all\n"})
        (p / "package.json").write_text(json.dumps({"name": "sample", "private": True, "version": "1.0.0", "dependencies": {"gitdep": "git+file:///" + str(g).replace("\\", "/")}}))
        code, out = run(cmd, p, session(of, folder, tool)); print(f"npm {version} {name}: exit {code}", "" if code == 0 else [l for l in out.splitlines() if "error" in l][:4])
print(sch(session(after, None), "remove").splitlines()[-1])
