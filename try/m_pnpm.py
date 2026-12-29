from labwin import *
reg = Registry()
VERSIONS = ["10.15.0", "10.34.10", "11.0.2", "11.0.4", "11.29.1", "12.2.1", "12.29.0"]
with ThreadPoolExecutor(4) as pool:
    F = dict(zip(VERSIONS, pool.map(lambda v: install("pnpm", v), VERSIONS)))
L = {"pnpm_config_minimum_release_age": "2880", "pnpm_config_minimum_release_age_exclude": "[]", "pnpm_config_minimum_release_age_strict": "true"}
A = {"pnpm_config_minimum_release_age": "2880"}
Y = lambda t: {"pnpm-workspace.yaml": t + "\n"}
OFF, EX, ALL, LAX = "minimumReleaseAge: 0", "minimumReleaseAgeExclude: [sch-example]", "minimumReleaseAgeExclude: ['*']", "minimumReleaseAgeStrict: false"
for v in VERSIONS:
    r = lambda files=None, env=None, args=(), **k: (lambda: resolve(reg, "pnpm", F[v], files, env, args, **k))
    table(f"pnpm {v}", [
        ("nothing set", r()),
        ("project: off", r(Y(OFF))),
        ("wait variable", r(None, A)),
        ("wait variable, project off", r(Y(OFF), A)),
        ("in capitals, project off", r(Y(OFF), {k.upper(): x for k, x in A.items()})),
        ("in mixed case, project off", r(Y(OFF), {"Pnpm_Config_Minimum_Release_Age": "2880"})),
        ("npm_config_minimum_release_age, project off", r(Y(OFF), {"npm_config_minimum_release_age": "2880"})),
        ("NPM_CONFIG_MIN_RELEASE_AGE=2, project off", r(Y(OFF), {"NPM_CONFIG_MIN_RELEASE_AGE": "2"})),
        ("wait variable, project exclude", r(Y(EX), A)),
        ("three variables, project exclude", r(Y(EX), L)),
        ("three variables, project exclude *", r(Y(ALL), L)),
        ("three variables in capitals, project exclude", r(Y(EX), {k.upper(): x for k, x in L.items()})),
        ("exclude variable empty, project exclude", r(Y(EX), {**L, "pnpm_config_minimum_release_age_exclude": ""})),
        ("three variables, project exact 2.0.0 and not strict", r(Y(LAX), L, spec="2.0.0")),
        ("wait variable, project exact 2.0.0 and not strict", r(Y(LAX), A, spec="2.0.0")),
        ("three variables, .npmrc minimum-release-age=0", r({".npmrc": "minimum-release-age=0\n"}, L)),
        ("three variables, all of it off", r(Y("\n".join((OFF, ALL, LAX))), L)),
        ("three variables, --config.minimumReleaseAge=0", r(None, L, ["--config.minimumReleaseAge=0"])),
        ("three variables, exact 1.0.0", r(None, L, spec="1.0.0")),
        ("NPM_CONFIG_ALLOW_GIT=none and NPM_CONFIG_MIN_RELEASE_AGE=2", r(None, {"NPM_CONFIG_ALLOW_GIT": "none", "NPM_CONFIG_MIN_RELEASE_AGE": "2"})),
    ])
