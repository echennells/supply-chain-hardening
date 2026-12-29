from labwin import *
reg = Registry()
G, R = "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE"
C = lambda t: {".cargo/config.toml": t + "\n"}
W = {G: "48 hours"}
off, allow = '[registry]\nglobal-min-publish-age="0"', '[resolver]\nincompatible-publish-age="allow"'
own = {k: v for k, v in os.environ.items() if k.startswith(("RUSTUP", "CARGO"))}
for v in ("1.70.0", "1.85.0", "1.94.0", "1.97.0", "1.98.0", "1.99.0", "1.100.1", "nightly-2026-06-01", "nightly-2026-08-15", "nightly-2026-10-01", "nightly"):
    p = subprocess.run(["rustup", "toolchain", "install", v, "--profile", "minimal", "--no-self-update"], env={**clean, **own}, capture_output=True, text=True, errors="replace")
    if p.returncode:
        print("== cargo", v, "not installed:", p.stderr[-200:].replace("\n", " ")); continue
    r = lambda files=None, env=None, args=(), **k: (lambda: resolve(reg, "cargo", None, files, {"RUSTUP_TOOLCHAIN": v, **(env or {})}, args, **k))
    table("cargo " + v, [
        ("nothing set", r()),
        ("wait", r(None, W)),
        ("wait and deny", r(None, {**W, R: "deny"})),
        ("deny only", r(None, {R: "deny"})),
        ("wait and deny, project allow", r(C(allow), {**W, R: "deny"})),
        ("wait and deny, project off", r(C(off), {**W, R: "deny"})),
        ("wait and deny, exact 1.0.0", r(None, {**W, R: "deny"}, spec="=1.0.0")),
    ], True)
S, B = "COMPOSER_POLICY_COOLDOWN_PERIOD", "COMPOSER_POLICY_COOLDOWN_BLOCK"
V = {S: "172800", B: "1"}
P = {**V, "COMPOSER_POLICY": "1"}
J = lambda c: {"composer.json": json.dumps({"config": {"policy": c}})}
first = Path(shutil.which("composer")).parent / "composer.phar"
import urllib.request
for v in ("", "2.2.25", "2.7.9", "2.8.12", "2.9.5", "2.10.0", "2.11.0"):
    folder = None
    if v:
        folder = ROOT / "tools" / ("composer-" + v); folder.mkdir(parents=True)
        try: urllib.request.urlretrieve(f"https://getcomposer.org/download/{v}/composer.phar", folder / "composer.phar")
        except Exception as e: print("== composer", v, e); continue
        (folder / "composer.bat").write_text('@php "%~dp0composer.phar" %*\r\n')
    r = lambda files=None, env=None, args=(), **k: (lambda: resolve(reg, "composer", folder, files, env, args, **k))
    table("composer " + (v or "as installed"), [
        ("nothing set", r()),
        ("two variables", r(None, V)),
        ("two variables, project policy false", r({"composer.json": json.dumps({"config": {"policy": False}})}, V)),
        ("with COMPOSER_POLICY=1, project policy false", r({"composer.json": json.dumps({"config": {"policy": False}})}, P)),
        ("with COMPOSER_POLICY=1, no project setting", r(None, P)),
        ("COMPOSER_POLICY=1 only", r(None, {"COMPOSER_POLICY": "1"})),
        ("with COMPOSER_POLICY=1, --no-cooldown", r(None, P, ["--no-cooldown"])),
        ("with COMPOSER_POLICY=1, exact 1.0.0", r(None, P, spec="1.0.0")),
        ("two variables, COMPOSER_POLICY=0", r(None, {**V, "COMPOSER_POLICY": "0"})),
    ], True)
A = {"NPM_CONFIG_MIN_RELEASE_AGE": "2", "NPM_CONFIG_ALLOW_GIT": "none", "pnpm_config_minimum_release_age": "2880", "pnpm_config_minimum_release_age_exclude": "[]", "pnpm_config_minimum_release_age_strict": "true"}
f = install("yarn", "1.22.22")
y = lambda env: (lambda: resolve(reg, "yarn", f, {".yarnrc": f'registry "{reg.url}/npm"\n', ".npmrc": f"registry={reg.url}/npm/\n"}, env))
table("yarn 1.22.22", [("nothing set", y(None)), ("npm's and pnpm's variables", y(A))], True)
