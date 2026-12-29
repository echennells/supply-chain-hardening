from labwin import *
reg = Registry()
want = [("yarn", "1.22.22"), ("yarn", "3.8.7"), ("yarn", "4.9.4"), ("yarn", "4.10.3"), ("yarn", "4.19.0"), ("bun", "1.2.23"), ("bun", "1.4.5"), ("deno", "2.8.2"), ("deno", "2.9.9"), ("uv", "0.9.17"), ("uv", "0.13.15")]
F = {}
with ThreadPoolExecutor(5) as pool:
    for kv, f in [(kv, pool.submit(install, *kv)) for kv in want]:
        try:
            F[kv] = f.result()
        except Exception as e:
            print("NOT INSTALLED", kv, str(e)[-300:])
NPM = {"NPM_CONFIG_MIN_RELEASE_AGE": "2", "NPM_CONFIG_ALLOW_GIT": "none"}
ALL = {**NPM, "pnpm_config_minimum_release_age": "2880", "pnpm_config_minimum_release_age_exclude": "[]", "pnpm_config_minimum_release_age_strict": "true",
       "COMPOSER_POLICY_COOLDOWN_PERIOD": "172800", "COMPOSER_POLICY_COOLDOWN_BLOCK": "1", "POETRY_SOLVER_MIN_RELEASE_AGE": "2", "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE": "48 hours"}
for (tool, v), folder in F.items():
    r = lambda files=None, env=None, args=(), **k: (lambda: resolve(reg, tool, folder, files, env, args, **k))
    jobs = [("nothing set", r()), ("all variables of the list", r(None, ALL)), ("all variables, exact 1.0.0", r(None, ALL, spec="1.0.0" if tool != "uv" else "1.0.0"))]
    if tool == "yarn" and v > "2":
        G = {"YARN_NPM_MINIMAL_AGE_GATE": "2880"}
        jobs += [("project off", r({".yarnrc.yml": "npmMinimalAgeGate: 0\n"})), ("variable, project off", r({".yarnrc.yml": "npmMinimalAgeGate: 0\n"}, G)),
                 ("in small letters, project off", r({".yarnrc.yml": "npmMinimalAgeGate: 0\n"}, {"yarn_npm_minimal_age_gate": "2880"})),
                 ("variable, project approves", r({".yarnrc.yml": "npmPreapprovedPackages: [sch-example]\n"}, G)),
                 ("variable and YARN_NPM_PREAPPROVED_PACKAGES='', project approves", r({".yarnrc.yml": "npmPreapprovedPackages: [sch-example]\n"}, {**G, "YARN_NPM_PREAPPROVED_PACKAGES": ""}))]
    if tool == "bun":
        O = {"bunfig.toml": "minimumReleaseAge = 0\n"}
        U = {".bunfig.toml": "[install]\nminimumReleaseAge = 172800\n"}
        jobs += [("personal file", r(user=U)), ("personal file, project off", r(O, user=U))]
        jobs += [(f"{n}, project off", r(O, {n: "172800"})) for n in ("BUN_CONFIG_MINIMUM_RELEASE_AGE", "BUN_INSTALL_MINIMUM_RELEASE_AGE", "npm_config_minimum_release_age", "NPM_CONFIG_MINIMUM_RELEASE_AGE")]
        jobs += [("BUN_OPTIONS=--minimum-release-age=172800, project off", r(O, {"BUN_OPTIONS": "--minimum-release-age=172800"}))]
    if tool == "deno":
        O = {"deno.json": '{"minimumDependencyAge": "0"}'}
        jobs += [("personal .npmrc", r(user={".npmrc": "min-release-age=2\n"})), ("project .npmrc off, npm's variable", r({".npmrc": "min-release-age=0\n"}, NPM)),
                 ("deno.json off, npm's variable", r(O, NPM)), ("deno.json off, DENO_MINIMUM_DEPENDENCY_AGE", r(O, {"DENO_MINIMUM_DEPENDENCY_AGE": "P2D"}))]
    if tool == "uv":
        O = {"pyproject.toml": '[tool.uv]\nexclude-newer = "2100-01-01T00:00:00Z"\n'}
        jobs += [("project off", r(O)), ("UV_EXCLUDE_NEWER=48 hours, project off", r(O, {"UV_EXCLUDE_NEWER": "48 hours"})),
                 ("UV_EXCLUDE_NEWER, project exception", r({"pyproject.toml": '[tool.uv]\nexclude-newer-package = { sch-example = "2100-01-01T00:00:00Z" }\n'}, {"UV_EXCLUDE_NEWER": "48 hours"}))]
    table(f"{tool} {v}", jobs)
exe = [p for p in (ROOT / "tools/bun-1.4.5").rglob("*.exe") if p.stat().st_size > 5e7]
names = set()
for p in exe[:1]:
    names |= {m.decode() for m in re.findall(rb"(?:BUN|NPM_CONFIG|npm_config)_[A-Za-z_]{3,40}", p.read_bytes())}
print("bun's names:", sorted(n for n in names if re.search("(?i)age|install|config", n)))
exe = [p for p in (ROOT / "tools/deno-2.9.9").rglob("*.exe") if p.stat().st_size > 5e7]
names = set()
for p in exe[:1]:
    names |= {m.decode() for m in re.findall(rb"(?:DENO|NPM_CONFIG|npm_config)_[A-Za-z_]{3,40}", p.read_bytes())}
print("deno's names:", sorted(n for n in names if re.search("(?i)age|config", n)))
