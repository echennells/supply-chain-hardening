from labwin import *
reg = Registry()
VERSIONS = ["10.9.9", "11.5.2", "11.10.0", "11.15.0", "11.19.1", "12.2.3"]
with ThreadPoolExecutor(4) as pool:
    F = dict(zip(VERSIONS, pool.map(lambda v: install("npm", v), VERSIONS)))
W = {"NPM_CONFIG_MIN_RELEASE_AGE": "2"}
P = lambda t: {".npmrc": t + "\n"}
for v in VERSIONS:
    r = lambda files=None, env=None, args=(), **k: (lambda: resolve(reg, "npm", F[v], files, env, args, **k))
    table(f"npm {v}", [
        ("nothing set", r()),
        ("project: min-release-age=0", r(P("min-release-age=0"))),
        ("NPM_CONFIG_MIN_RELEASE_AGE=2", r(None, W)),
        ("NPM_CONFIG_..., project min-release-age=0", r(P("min-release-age=0"), W)),
        ("npm_config_..., project min-release-age=0", r(P("min-release-age=0"), {"npm_config_min_release_age": "2"})),
        ("Npm_Config_..., project min-release-age=0", r(P("min-release-age=0"), {"Npm_Config_Min_Release_Age": "2"})),
        ("NPM_CONFIG_..., project before=2100-01-01", r(P("before=2100-01-01"), W)),
        ("NPM_CONFIG_... and NPM_CONFIG_BEFORE='', project before=2100-01-01", r(P("before=2100-01-01"), {**W, "NPM_CONFIG_BEFORE": ""})),
        ("NPM_CONFIG_... and NPM_CONFIG_BEFORE=null, project before=2100-01-01", r(P("before=2100-01-01"), {**W, "NPM_CONFIG_BEFORE": "null"})),
        ("NPM_CONFIG_..., project exclude[]=sch-example", r(P("min-release-age-exclude[]=sch-example"), W)),
        ("NPM_CONFIG_..., project exclude[]=*", r(P("min-release-age-exclude[]=*"), W)),
        ("NPM_CONFIG_... and ..._EXCLUDE='', project exclude[]=*", r(P("min-release-age-exclude[]=*"), {**W, "NPM_CONFIG_MIN_RELEASE_AGE_EXCLUDE": ""})),
        ("NPM_CONFIG_... and ..._EXCLUDE=null, project exclude[]=*", r(P("min-release-age-exclude[]=*"), {**W, "NPM_CONFIG_MIN_RELEASE_AGE_EXCLUDE": "null"})),
        ("NPM_CONFIG_... and ..._EXCLUDE=-, project exclude[]=*", r(P("min-release-age-exclude[]=*"), {**W, "NPM_CONFIG_MIN_RELEASE_AGE_EXCLUDE": "-"})),
        ("NPM_CONFIG_... and ..._EXCLUDE=sch-example", r(None, {**W, "NPM_CONFIG_MIN_RELEASE_AGE_EXCLUDE": "sch-example"})),
        ("NPM_CONFIG_..., --min-release-age=0", r(None, W, ["--min-release-age=0"])),
        ("NPM_CONFIG_..., exact version 2.0.0", r(None, W, spec="2.0.0")),
        ("NPM_CONFIG_..., exact version 1.0.0", r(None, W, spec="1.0.0")),
        ("NPM_CONFIG_ALLOW_GIT=none", r(None, {"NPM_CONFIG_ALLOW_GIT": "none"})),
        ("pnpm's three variables", r(None, {"pnpm_config_minimum_release_age": "2880", "pnpm_config_minimum_release_age_exclude": "[]", "pnpm_config_minimum_release_age_strict": "true"})),
        ("personal .npmrc with exclude[]=sch-example, NPM_CONFIG_...", r(None, W, user={".npmrc": "min-release-age-exclude[]=sch-example\n"})),
        ("personal .npmrc with exclude[]=sch-example, ..._EXCLUDE=-", r(None, {**W, "NPM_CONFIG_MIN_RELEASE_AGE_EXCLUDE": "-"}, user={".npmrc": "min-release-age-exclude[]=sch-example\n"})),
    ])
