"""On Linux: what the variables of the login script do to a project that has settings of its own."""
import json, os, re, shutil, subprocess, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import registry as R
R.AGES.clear(); R.AGES.update({"1.0.0": 2400, "1.5.0": 72, "2.0.0": 1})  # hours
reg = R.Registry()
W = Path.home() / "w"; W.mkdir(exist_ok=True); n = 0
def login(cmd, cwd, before=""):
    r = subprocess.run(["bash", "-lc", before + cmd], cwd=cwd, capture_output=True, text=True, env={"HOME": str(Path.home()), "PATH": "/usr/local/bin:/usr/bin:/bin", "USER": "ann", "LANG": "C.UTF-8"})
    return r.returncode, r.stdout + r.stderr
def proj(ws="", rc="", deps=None):
    global n; n += 1; p = W / f"p{n}"; p.mkdir()
    (p / "package.json").write_text(json.dumps({"name": "sample", "private": True, "version": "1.0.0", "dependencies": deps or {"sch-example": "*"}}))
    (p / ".npmrc").write_text(f"registry={reg.url}/npm/\n" + rc); (p / "pnpm-workspace.yaml").write_text("packages: []\n" + ws); return p
def lock(p):
    f = p / "pnpm-lock.yaml"
    if f.exists(): return re.search(r"sch-example@([\d.]+)", f.read_text())[1]
    f = p / "package-lock.json"
    return json.loads(f.read_text())["packages"]["node_modules/sch-example"]["version"] if f.exists() else None
def why(out): return [l[:170] for l in out.splitlines() if "ERR_" in l or "error code" in l or "active policies" in l][:2]
print("in a login shell:", login("env | grep -i 'pnpm_config\\|^NPM_CONFIG_\\(MIN\\|ALLOW\\)' | sort", W)[1].split("\n"))
NO = "unset pnpm_config_minimum_release_age pnpm_config_minimum_release_age_exclude pnpm_config_minimum_release_age_strict; "
OWN = "export pnpm_config_minimum_release_age_exclude='[\"sch-example\"]'; "
LIST = "minimumReleaseAgeExclude: ['sch-example']\n"
for v in sys.argv[2:]:
    pnpm = f"/opt/pnpm-{v}/bin/pnpm "
    print("== pnpm", login(pnpm + "--version", W)[1].strip())
    p = proj(LIST); code, out = login(pnpm + "install --no-frozen-lockfile", p, NO); print("  the project names the package, no variables:", lock(p) if code == 0 else why(out))
    for name, b in ("login shell", ""), ("a list of one's own in the variable", OWN), ("no variables", NO):
        shutil.rmtree(p / "node_modules", ignore_errors=True); code, out = login(pnpm + "install --frozen-lockfile", p, b); print(f"  that lock file, {name}: exit {code}", why(out))
    p = proj(LIST); code, out = login(pnpm + "install --no-frozen-lockfile", p); print("  the project names the package, login shell:", lock(p) if code == 0 else why(out))
    p = proj(); code, out = login(pnpm + "add sch-example@2.0.0 --config.minimumReleaseAge=0", p); print("  add with the option: exit", code, lock(p), why(out))
    (p / "pnpm-workspace.yaml").write_text((p / "pnpm-workspace.yaml").read_text() + LIST); shutil.rmtree(p / "node_modules", ignore_errors=True)
    code, out = login(pnpm + "install", p); print("  then install with the name in the project, login shell: exit", code, why(out))
    code, out = login(pnpm + "install", p, OWN); print("  and with the name in the variable: exit", code, why(out))
    for name, b in ("no variables", NO), ("login shell", ""):
        p = proj("minimumReleaseAge: 10080\n"); code, out = login(pnpm + "install --no-frozen-lockfile", p, b); print(f"  the project waits 7 days, {name}:", lock(p) if code == 0 else why(out))
g = W / "gitdep"; g.mkdir(); (g / "package.json").write_text('{"name":"gitdep","version":"1.0.0"}')
login("git init -q . && git add . && git -c user.name=x -c user.email=x@example.test commit -qm x", g)
print("== npm", login("npm --version", W)[1].strip())
for name, b, a in ("login shell", "", ""), ("no variable", "unset NPM_CONFIG_ALLOW_GIT; ", ""), ("login shell, --allow-git=all", "", " --allow-git=all"):
    p = proj(rc="allow-git=all\n", deps={"gitdep": f"git+file://{g}"}); code, out = login("npm install --no-audit --no-fund" + a, p, b); print(f"  allow-git=all in the project, {name}: exit {code}", why(out))
for name, b in ("no variable", "unset NPM_CONFIG_MIN_RELEASE_AGE; "), ("login shell", ""):
    p = proj(rc="min-release-age=7\n"); code, out = login("npm install --no-audit --no-fund", p, b); print(f"  the project waits 7 days, {name}:", lock(p) if code == 0 else why(out))
