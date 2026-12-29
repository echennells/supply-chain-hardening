import mmap
from labwin import *
reg = Registry()
want = [("poetry", "2.3.2"), ("poetry", "2.4.0"), ("poetry", "2.5.3")]
with ThreadPoolExecutor(4) as pool:
    F = dict(zip(want, pool.map(lambda kv: install(*kv), want)))
E = "POETRY_SOLVER_MIN_RELEASE_AGE"
T = lambda t: {"poetry.toml": "[solver]\n" + t + "\n"}
for (tool, v), folder in F.items():
    r = lambda files=None, env=None, args=(), **k: (lambda: resolve(reg, "poetry", folder, files, env, args, **k))
    table(f"poetry {v}", [
        ("nothing set", r()),
        ("project off", r(T("min-release-age = 0"))),
        ("variable", r(None, {E: "2"})),
        ("variable, project off", r(T("min-release-age = 0"), {E: "2"})),
        ("in small letters, project off", r(T("min-release-age = 0"), {E.lower(): "2"})),
        ("variable, project exclude", r(T('min-release-age-exclude = ["sch-example"]'), {E: "2"})),
        ("variable, ..._EXCLUDE='', project exclude", r(T('min-release-age-exclude = ["sch-example"]'), {E: "2", E + "_EXCLUDE": ""})),
        ("variable, ..._EXCLUDE=-, project exclude", r(T('min-release-age-exclude = ["sch-example"]'), {E: "2", E + "_EXCLUDE": "-"})),
        ("variable, ..._EXCLUDE=sch-other, project exclude", r(T('min-release-age-exclude = ["sch-example"]'), {E: "2", E + "_EXCLUDE": "sch-other"})),
        ("variable, ..._EXCLUDE=none, no project setting", r(None, {E: "2", E + "_EXCLUDE": "none"})),
        ("variable, project exclude-source", r(T('min-release-age-exclude-source = ["fixture"]'), {E: "2"})),
        ("variable, ..._EXCLUDE_SOURCE=none, project exclude-source", r(T('min-release-age-exclude-source = ["fixture"]'), {E: "2", E + "_EXCLUDE_SOURCE": "none"})),
        ("variable 0 in the session", r(None, {E: "0"})),
        ("variable, exact 2.0.0", r(None, {E: "2"}, spec="2.0.0")),
        ("variable, exact 1.0.0", r(None, {E: "2"}, spec="1.0.0")),
    ])
src = list((ROOT / "tools/poetry-2.5.3").rglob("poetry/config/config.py"))[0].read_text(encoding="utf-8")
i = src.index("def get(")
print(src[i:i + 2600])

print(run(["cargo", "-V"], ROOT, {**clean, "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path(os.environ["USERPROFILE"]) / ".rustup"))})[1], shutil.which("cargo"))
G, R = "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE"
C = lambda t: {".cargo/config.toml": t + "\n"}
r = lambda files=None, env=None, args=(), **k: (lambda: resolve(reg, "cargo", None, files, env, args, **k))
W = {G: "48 hours"}
off, one, one2, allow = '[registry]\nglobal-min-publish-age="0"', '[registry]\nmin-publish-age="0"', '[registries.crates-io]\nmin-publish-age="0"', '[resolver]\nincompatible-publish-age="allow"'
table("cargo", [
    ("nothing set", r()),
    ("project global off", r(C(off))),
    ("variable", r(None, W)),
    ("variable, project global off", r(C(off), W)),
    ("in small letters, project global off", r(C(off), {G.lower(): "48 hours"})),
    ("variable, project registry.min-publish-age 0", r(C(one), W)),
    ("variable, project registries.crates-io.min-publish-age 0", r(C(one2), W)),
    ("variable, project registries.lab.min-publish-age 0", r(C('[registries.lab]\nmin-publish-age="0"'), W)),
    ("variable, CARGO_REGISTRY_MIN_PUBLISH_AGE, project registry.min-publish-age 0", r(C(one), {**W, "CARGO_REGISTRY_MIN_PUBLISH_AGE": "48 hours"})),
    ("variable, CARGO_REGISTRIES_CRATES_IO_MIN_PUBLISH_AGE, project registries.crates-io 0", r(C(one2), {**W, "CARGO_REGISTRIES_CRATES_IO_MIN_PUBLISH_AGE": "48 hours"})),
    ("variable, project incompatible-publish-age allow", r(C(allow), W)),
    ("variable, " + R + "=bad", r(None, {**W, R: "bad"})),
    ("variable, " + R + "=deny, project allow", r(C(allow), {**W, R: "deny"})),
    ("variable, " + R + "=fallback, project allow", r(C(allow), {**W, R: "fallback"})),
    ("variable, exact 2.0.0", r(None, W, spec="=2.0.0")),
    ("variable, exact 2.0.0, " + R + "=fallback", r(None, {**W, R: "fallback"}, spec="=2.0.0")),
    ("variable, exact 2.0.0, " + R + "=deny", r(None, {**W, R: "deny"}, spec="=2.0.0")),
    ("variable, " + R + "=allow", r(None, {**W, R: "allow"})),
    ("variable, exact 1.0.0", r(None, W, spec="=1.0.0")),
], True)

phar = Path(shutil.which("composer")).parent / "composer.phar"
print(run(["composer", "--version"], ROOT, clean)[1][:200])
data = phar.read_bytes()
print("names in composer:", sorted({m.decode() for m in re.findall(rb"COMPOSER_[A-Z_]{4,}", data) if b"POLICY" in m or b"COOL" in m or b"AGE" in m or b"AUDIT" in m or b"SECURITY" in m}))
for m in list(re.finditer(rb"COMPOSER_POLICY", data))[:8]:
    print("  ...", data[max(0, m.start() - 160):m.end() + 200].decode(errors="replace").replace("\n", " "))
S, B = "COMPOSER_POLICY_COOLDOWN_PERIOD", "COMPOSER_POLICY_COOLDOWN_BLOCK"
V = {S: "172800", B: "1"}
J = lambda c: {"composer.json": json.dumps({"config": {"policy": c}})}
r = lambda files=None, env=None, args=(), **k: (lambda: resolve(reg, "composer", None, files, env, args, **k))
D = {"period": 172800, "block": True}
table("composer", [
    ("nothing set", r()),
    ("project with a wait of its own", r(J({"cooldown": D}))),
    ("period only", r(None, {S: "172800"})),
    ("both variables", r(None, V)),
    ("both, project period 0", r(J({"cooldown": {**D, "period": 0}}), V)),
    ("both, project period null", r(J({"cooldown": {**D, "period": None}}), V)),
    ("both, project block false", r(J({"cooldown": {**D, "block": False}}), V)),
    ("period only, project block false", r(J({"cooldown": {**D, "block": False}}), {S: "172800"})),
    ("both in small letters, project period 0", r(J({"cooldown": {**D, "period": 0}}), {k.lower(): x for k, x in V.items()})),
    ("both, project cooldown false", r(J({"cooldown": False}), V)),
    ("both, project policy false", r({"composer.json": json.dumps({"config": {"policy": False}})}, V)),
    ("both, project ignore sch/example", r(J({"cooldown": {**D, "ignore": ["sch/example"]}}), V)),
    ("both, project ignore *", r(J({"cooldown": {**D, "ignore": ["*"]}}), V)),
    ("both, --no-cooldown", r(None, V, ["--no-cooldown"])),
    ("both, exact 1.0.0", r(None, V, spec="1.0.0")),
    ("both, exact 2.0.0", r(None, V, spec="2.0.0")),
], True)
