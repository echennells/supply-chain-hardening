"""effect.py GROUP: do sch's settings work on Windows, at the places trace.py found?

A loopback registry offers 1.0.0 (120 hours old), 1.1.0 (60) and 2.0.0 (24).
Without settings a tool must choose 2.0.0. With a wait of 71 hours it must
choose 1.0.0. The packages are made here, and their scripts only write a marker.
"""
import base64
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import tomllib
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOME, ROAMING, LOCAL = (Path(os.environ[v]) for v in ("USERPROFILE", "APPDATA", "LOCALAPPDATA"))
WORK = Path("C:/e")
AGES = {"1.0.0": 120, "1.1.0": 60, "2.0.0": 24}
MARK = "node -e \"require('fs').writeFileSync(process.env.SCH_MARK,'x')\""
# What sch apply --release-age-hours=71 writes on Linux, without the comments.
SETTINGS = {
    HOME / ".npmrc": "ignore-scripts=true\naudit=true\nsave-exact=true\nfund=false\nupdate-notifier=false\n"
                     "min-release-age=3\nallow-git=none\n",
    LOCAL / "pnpm/config/rc": "minimum-release-age=4260\nminimum-release-age-strict=true\nverify-store-integrity=true\n"
                              "ignore-scripts=true\n",
    LOCAL / "pnpm/config/config.yaml": "ignoreScripts: false\nminimumReleaseAge: 4260\nminimumReleaseAgeStrict: true\n"
                                       "minimumReleaseAgeExclude: []\nblockExoticSubdeps: true\nverifyStoreIntegrity: true\n",
    HOME / ".yarnrc.yml": "enableScripts: false\nnpmMinimalAgeGate: 4260\nenableHardenedMode: true\n",
    HOME / ".bunfig.toml": '[install]\nminimumReleaseAge = 255600\nexact = true\nignoreScripts = false\nauto = "disable"\n',
    ROAMING / "pip/pip.ini": "[global]\ndisable-pip-version-check = true\nuploaded-prior-to = P3D\n",
    ROAMING / "uv/uv.toml": 'index-strategy = "first-index"\nallow-insecure-host = []\nexclude-newer = "71 hours"\n',
    ROAMING / "pypoetry/config.toml": "[solver]\nmin-release-age = 3\n",
    HOME / ".cargo/config.toml": '[net]\ngit-fetch-with-cli = true\nretry = 3\n[registry]\nglobal-min-publish-age = "71 hours"\n',
    HOME / ".bundle/config": '---\nBUNDLE_COOLDOWN: "3"\nBUNDLE_DISABLE_CHECKSUM_VALIDATION: "false"\n',
    HOME / ".gemrc": ":cooldown: 3\n",
    ROAMING / "go/env": "GOTOOLCHAIN=local\nGOSUMDB=sum.golang.org\nGOPROXY=https://proxy.golang.org,direct\n",
    ROAMING / "Composer/config.json": json.dumps({"config": {
        "secure-http": True, "lock": True, "preferred-install": "dist", "allow-plugins": {},
        "audit": {"abandoned": "fail"}, "policy": {"cooldown": {"period": 255600, "block": True}}}}),
}


def stamp(hours):
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def registry(lookup):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            path = self.path.split("?")[0].replace("%2f", "/")
            seen.append(path)
            found = lookup(path, url)
            self.send_response(200 if found else 404)
            kind, data = found or ("text/plain", b"")
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_HEAD = do_POST = do_GET

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    url = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield url, seen
    finally:
        server.shutdown()


def tgz(files, mode="w"):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode=mode) as archive:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))
    return out.getvalue()


def npm_index(name, scripted):
    ages = {"1.0.0": 120} if scripted else AGES
    packs = {}
    for v in ages:
        manifest = {"name": name, "version": v}
        if scripted:
            manifest.update(hasInstallScript=True, scripts={"postinstall": MARK})
        packs[v] = manifest, gzip.compress(tgz({"package/package.json": json.dumps(manifest).encode()}), mtime=0)

    def lookup(path, url):
        for v, (_, body) in packs.items():
            if path == f"/{name}/-/{name}-{v}.tgz":
                return "application/octet-stream", body
        if path == "/" + name:
            versions = {v: dict(m, dist={"tarball": f"{url}/{name}/-/{name}-{v}.tgz", "integrity": "sha512-" +
                                         base64.b64encode(hashlib.sha512(body).digest()).decode()})
                        for v, (m, body) in packs.items()}
            return "application/json", json.dumps({
                "name": name, "dist-tags": {"latest": max(ages)}, "versions": versions,
                "time": {v: stamp(a) for v, a in ages.items()}}).encode()
    return lookup


def execute(args, env, cwd):
    p = subprocess.run([shutil.which(args[0], path=env["PATH"]) or args[0], *args[1:]], cwd=cwd, env=env,
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
    return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace")


def js(tool, exe, label, scripted=False, allow=False):
    name = "sch-hook" if scripted else "sch-example"
    work = WORK / f"{tool}-{label}{'-script' * scripted}{'-allow' * allow}"
    work.mkdir(parents=True)
    kind = tool.split("-")[0]
    major = tool.split("-")[1].split(".")[0]
    env = dict(BASE, SCH_MARK=str(work / "mark"))
    project = {"name": "fixture", "private": True, "version": "1.0.0", "dependencies": {name: "*"},
               "scripts": {"postinstall": MARK.replace("SCH_MARK", "SCH_ROOT")}}
    env["SCH_ROOT"] = str(work / "root-mark")
    if allow and kind == "bun":
        project["trustedDependencies"] = [name]
    if allow and tool.startswith("pnpm-10"):
        project["pnpm"] = {"onlyBuiltDependencies": [name]}
    if allow and tool.startswith("npm-12"):
        project["allowScripts"] = {name: True}
    (work / "package.json").write_text(json.dumps(project))
    with registry(npm_index(name, scripted)) as (url, seen):
        args = [*exe, "install"]
        if kind == "npm":
            args += ["--registry", url, "--cache", str(work / "cache"), "--no-audit", "--no-fund"]
        elif kind == "pnpm":
            args += ["--registry", url, "--store-dir", str(work / "store"), "--no-frozen-lockfile"]
            (work / "pnpm-workspace.yaml").write_text(
                "packages: []\n" + (f"allowBuilds:\n  {name}: true\n" if allow and major != "10" else ""))
        elif kind == "yarn":
            if allow and major == "4":
                env["YARN_ENABLE_SCRIPTS"] = "true"
            (work / "yarn.lock").touch()
            env.update(YARN_NPM_REGISTRY_SERVER=url, YARN_UNSAFE_HTTP_WHITELIST="127.0.0.1",
                       YARN_ENABLE_IMMUTABLE_INSTALLS="0", YARN_NODE_LINKER="node-modules",
                       YARN_GLOBAL_FOLDER=str(work / "global"), YARN_ENABLE_GLOBAL_CACHE="0",
                       YARN_ENABLE_TELEMETRY="0", YARN_CACHE_FOLDER=str(work / "cache"),
                       npm_config_registry=url, npm_config_prefix=str(work / "prefix"))
        elif kind == "bun":
            args += ["--registry", url, "--cache-dir", str(work / "cache")]
        elif kind == "deno":
            env.update(DENO_DIR=str(work / "cache"), NPM_CONFIG_REGISTRY=url + "/", DENO_NO_UPDATE_CHECK="1")
            args += ["--node-modules-dir=auto"]
        rc, out = execute(args, env, work)
        done = work / "node_modules" / name / "package.json"
        if not done.is_file():
            return f"rc {rc}: " + out[-300:].replace("\n", " ")
        if scripted:
            return ("ran" if (work / "mark").exists() else "blocked") + \
                   ("+project" if (work / "root-mark").exists() else "")
        chosen = json.loads(done.read_text())["version"]
        return chosen if any(p.endswith(f"-{chosen}.tgz") for p in seen) else f"{chosen} (not fetched)"


def wheel(v):
    out = io.BytesIO()
    info = f"sch_example-{v}.dist-info/"
    files = {"sch_example.py": "", info + "METADATA": f"Metadata-Version: 2.1\nName: sch-example\nVersion: {v}\n",
             info + "WHEEL": "Wheel-Version: 1.0\nGenerator: t\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
    with zipfile.ZipFile(out, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
        z.writestr(info + "RECORD", "".join(f"{n},,\n" for n in [*files, info + "RECORD"]))
    return out.getvalue()


def py(tool, exe, label):
    work = WORK / f"{tool}-{label}"
    work.mkdir(parents=True)
    wheels = {f"/sch_example-{v}-py3-none-any.whl": (v, wheel(v)) for v in AGES}

    def lookup(path, url):
        if path in wheels:
            return "application/octet-stream", wheels[path][1]
        if path == "/simple/sch-example/":
            files = [{"filename": r[1:], "url": url + r, "size": len(b), "upload-time": stamp(AGES[v]),
                      "hashes": {"sha256": hashlib.sha256(b).hexdigest()}} for r, (v, b) in wheels.items()]
            return "application/vnd.pypi.simple.v1+json", json.dumps(
                {"meta": {"api-version": "1.4"}, "name": "sch-example", "files": files}).encode()

    with registry(lookup) as (url, _):
        env = dict(BASE, POETRY_CACHE_DIR=str(work / "cache"), POETRY_VIRTUALENVS_CREATE="false",
                   UV_NO_CACHE="1", UV_PYTHON_DOWNLOADS="never")
        text = '[project]\nname="lab"\nversion="1.0"\nrequires-python=">=3.12"\ndependencies=["sch-example>=1.0"]\n'
        lock = {"poetry": "poetry.lock", "uv-lock": "uv.lock"}.get(tool)
        if tool == "poetry":
            text += f'[[tool.poetry.source]]\nname="fixture"\nurl="{url}/simple/"\npriority="primary"\n'
            args = [*exe, "--no-interaction", "--no-cache", "lock"]
        elif lock:
            args = [*exe, "lock", "--index-url", url + "/simple/"]
        else:
            extra = ["--no-cache-dir"] if tool == "pip" else []
            args = [*exe, "install", *extra, "--no-deps", "--index-url", url + "/simple/", "--target", "out", "sch-example"]
        if lock:
            (work / "pyproject.toml").write_text(text)
        rc, out = execute(args, env, work)
        if rc:
            return f"rc {rc}: " + out[-300:].replace("\n", " ")
        if lock:
            return next(p["version"] for p in tomllib.loads((work / lock).read_text())["package"] if p["name"] == "sch-example")
        return next((work / "out").glob("sch_example-*.dist-info")).name[12:-10]


def cargo(tool, exe, label):
    work = WORK / f"{tool}-{label}"
    (work / ".cargo").mkdir(parents=True)
    files, rows = {}, []
    for v, hours in AGES.items():
        manifest = f'[package]\nname="sch-example"\nversion="{v}"\n'.encode()
        body = tgz({f"sch-example-{v}/Cargo.toml": manifest, f"sch-example-{v}/src/lib.rs": b""}, "w:gz")
        files[f"/sch-example/{v}/download"] = body
        rows.append(json.dumps(dict(name="sch-example", vers=v, deps=[], cksum=hashlib.sha256(body).hexdigest(),
                                    features={}, yanked=False, pubtime=stamp(hours))))
    files["/sc/h-/sch-example"] = ("\n".join(rows) + "\n").encode()

    def lookup(path, url):
        if path == "/config.json":
            return "application/json", json.dumps({"dl": url}).encode()
        return ("application/octet-stream", files[path]) if path in files else None

    with registry(lookup) as (url, _):
        (work / ".cargo/config.toml").write_text(f'[registries.lab]\nindex="sparse+{url}/"\n')
        (work / "lib.rs").touch()
        (work / "Cargo.toml").write_text('[package]\nname="sample"\nversion="1.0.0"\n[lib]\npath="lib.rs"\n'
                                         '[dependencies]\nsch-example={version="*",registry="lab"}\n')
        rc, out = execute([*exe, "fetch"], BASE, work)
    found = re.search(r'name = "sch-example"\nversion = "([\d.]+)"', (work / "Cargo.lock").read_text()) if not rc else None
    return found[1] if found else f"rc {rc}: " + out[-300:].replace("\n", " ")


def bundler(tool, exe, label):
    work = WORK / f"{tool}-{label}"
    work.mkdir(parents=True)
    info = "---\n" + "".join(f"{v} |checksum:{hashlib.sha256(v.encode()).hexdigest()},created_at:{stamp(a)}\n"
                             for v, a in AGES.items())
    data = {"/info/sch-example": info, "/names": "---\nsch-example\n",
            "/versions": f"---\nsch-example {','.join(AGES)} {hashlib.md5(info.encode()).hexdigest()}\n"}
    with registry(lambda path, url: ("application/octet-stream", data[path].encode()) if path in data else None) as (url, _):
        (work / "Gemfile").write_text(f"source '{url}'\ngem 'sch-example'\n")
        rc, out = execute([*exe, "lock"], dict(BASE, BUNDLE_USER_CACHE=str(work / "cache"), BUNDLE_RETRY="0"), work)
    found = re.search(r"sch-example \(([\d.]+)\)", (work / "Gemfile.lock").read_text()) if not rc else None
    return found[1] if found else f"rc {rc}: " + out[-300:].replace("\n", " ")


def composer(tool, exe, label):
    work = WORK / f"{tool}-{label}"
    work.mkdir(parents=True)
    packages = [dict(name="fixture/library", version=v, type="metapackage", time=stamp(a)) for v, a in AGES.items()]
    (work / "composer.json").write_text(json.dumps({
        "require": {"fixture/library": "*"},
        "repositories": [{"type": "package", "package": packages}, {"packagist.org": False}]}))
    rc, out = execute([*exe, "--no-interaction", "update", "--no-install"], dict(BASE, COMPOSER_DISABLE_NETWORK="1"), work)
    if rc:
        return f"rc {rc}: " + out[-300:].replace("\n", " ")
    return json.loads((work / "composer.lock").read_text())["packages"][0]["version"]


def plugin(tool, exe, label):
    work = WORK / f"{tool}-{label}"
    (work / "plugin").mkdir(parents=True)
    (work / "plugin/composer.json").write_text(json.dumps({
        "name": "fixture/plugin", "version": "1.0.0", "time": "2020-01-01", "type": "composer-plugin",
        "require": {"composer-plugin-api": "^2.0"}, "autoload": {"classmap": ["M.php"]}, "extra": {"class": "M"}}))
    (work / "plugin/M.php").write_text(r"""<?php
use Composer\Composer; use Composer\IO\IOInterface; use Composer\Plugin\PluginInterface;
class M implements PluginInterface {
    public function activate(Composer $c, IOInterface $io) { touch(getenv("SCH_MARK")); }
    public function deactivate(Composer $c, IOInterface $io) {}
    public function uninstall(Composer $c, IOInterface $io) {}
}
""")
    (work / "composer.json").write_text(json.dumps({
        "require": {"fixture/plugin": "1.0.0"}, "repositories": [{"type": "path", "url": "plugin"}, {"packagist.org": False}]}))
    env = dict(BASE, COMPOSER_DISABLE_NETWORK="1", SCH_MARK=str(work / "mark"))
    rc, out = execute([*exe, "--no-interaction", "--no-scripts", "update"], env, work)
    refused = "allow-plugins" in out
    return "ran" if (work / "mark").exists() else f"blocked, rc {rc}, names allow-plugins: {refused}"


def go(tool, exe, label):
    work = WORK / f"{tool}-{label}"
    work.mkdir(parents=True)
    (work / "go.mod").write_text("module example.org/a\n\ngo 1.21.0\n\ntoolchain go1.99.0\n")
    env = {k: v for k, v in BASE.items() if not k.startswith("GO")}
    with registry(lambda path, url: None) as (url, seen):
        rc, _ = execute([*exe, "version"], dict(env, GOPROXY=url), work)
    return "asks for another toolchain" if any("go1.99.0" in p for p in seen) else f"stays local, rc {rc}"


JS = "C:/tools/js/{}/node_modules/.bin/{}.cmd"
YARN4 = ["node", "C:/tools/js/yarn4/node_modules/@yarnpkg/cli-dist/bin/yarn.js"]
CASES = {
    "js": [(js, "npm-10.9.9", ["npm"]), (js, "npm-11.19.1", [JS.format("npm11", "npm")]),
           (js, "npm-12.2.3", [JS.format("npm12", "npm")]), (js, "pnpm-10.34.10", [JS.format("pnpm10", "pnpm")]),
           (js, "pnpm-11.29.1", [JS.format("pnpm11", "pnpm")]), (js, "pnpm-12.29.0", [JS.format("pnpm12", "pnpm")]),
           (js, "yarn-1.22.22", ["yarn"]), (js, "yarn-4.19.0", YARN4), (js, "bun-1.4.5", [JS.format("bun", "bun")]),
           (js, "deno-2.9.9", [JS.format("deno", "deno")])],
    "py": [(py, "pip", ["python", "-m", "pip"]), (py, "uv-pip", ["C:/tools/uv/Scripts/uv.exe", "pip"]),
           (py, "uv-lock", ["C:/tools/uv/Scripts/uv.exe"]), (py, "poetry", ["C:/tools/poetry/Scripts/poetry.exe"])],
    "more": [(cargo, "cargo", ["cargo"]), (bundler, "bundler", ["bundle"]), (composer, "composer", ["composer"]),
             (plugin, "composer-plugin", ["composer"]), (go, "go", ["go"])],
}
BASE = {k: v for k, v in os.environ.items() if not re.match(r"npm_|YARN_|PIP_|UV_|BUNDLE_|GITHUB_|ACTIONS_|RUNNER_|CI$", k, re.I)}


def main(group):
    held = {p: p.read_text() for p in SETTINGS if p.is_file()}
    print("already there:", *held, flush=True)
    for p in held:
        p.unlink()
    table = {}
    for label in ("without", "with", "npm12"):
        if label == "npm12":
            # For npm 12 sch leaves out ignore-scripts: npm blocks what is not approved itself.
            (HOME / ".npmrc").write_bytes(SETTINGS[HOME / ".npmrc"].replace("ignore-scripts=true\n", "").encode())
        if label == "with":
            for path, text in SETTINGS.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(text.encode())
        jobs = []
        for case, tool, exe in CASES[group]:
            if label == "npm12" and not tool.startswith("npm-12"):
                continue
            jobs.append((tool, "version", case, exe, {}))
            if case is js and not tool.startswith("deno"):
                jobs += [(tool, "script", case, exe, {"scripted": True}),
                         (tool, "script allowed", case, exe, {"scripted": True, "allow": True})]
        with ThreadPoolExecutor(3) as pool:
            todo = [(t, k, pool.submit(c, t, e, label, **o)) for t, k, c, e, o in jobs]
            for tool, kind, future in todo:
                try:
                    result = future.result()
                except Exception as e:
                    result = repr(e)[:300]
                table.setdefault((tool, kind), {})[label] = result
    for (tool, kind), r in table.items():
        print(f"{tool:16} {kind:15} without: {r['without']:28} with: {r['with']}" + ("   npm 12's file: " + r["npm12"] if "npm12" in r else ""))


if __name__ == "__main__":
    main(sys.argv[1])
