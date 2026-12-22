"""A real install with and without sch, using local packages with fixed relative ages."""
import base64
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile

from lab import HOME, apply, check_version, compare, grade, registry, run, stamp


def package(name, version):
    manifest = {"name": name, "version": version}
    if name == "sch-hook":
        manifest.update(hasInstallScript=True, scripts={"postinstall": "touch $SCH_MARK"})
    data = json.dumps(manifest).encode()
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        info = tarfile.TarInfo("package/package.json")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return manifest, gzip.compress(output.getvalue(), mtime=0)


def index(name, dated):
    ages = {"1.0.0": 120} if name == "sch-hook" else {"1.0.0": 120, "1.1.0": 60, "2.0.0": 24}
    assets = {v: package(name, v) for v in ages}

    def lookup(path, url):
        versions = {}
        for version, (manifest, body) in assets.items():
            route = f"/{name}/-/{name}-{version}.tgz"
            if path == route:
                return "application/octet-stream", body
            checksum = base64.b64encode(hashlib.sha512(body).digest()).decode()
            dist = {"tarball": url + route, "integrity": "sha512-" + checksum}
            versions[version] = dict(manifest, dist=dist)
        if path == "/" + name:
            data = {"name": name, "dist-tags": {"latest": max(ages)}, "versions": versions}
            if dated:
                data["time"] = {v: stamp(age) for v, age in ages.items()}
            return "application/json", json.dumps(data).encode()
    return lookup


def install(label, hook=False, allow=False, dated=True):
    work = HOME / label
    work.mkdir()
    name = "sch-hook" if hook else "sch-example"
    mark = work / "marker"
    env = dict(base, SCH_MARK=str(mark), XDG_CACHE_HOME=str(work / "cache"))
    project = {"name": "fixture", "private": True, "version": "1.0.0", "dependencies": {name: "*"}}
    if allow:
        if tool == "bun":
            project["trustedDependencies"] = [name]
        if tool == "pnpm" and version.startswith("10."):
            project["pnpm"] = {"onlyBuiltDependencies": [name]}
        if tool == "npm" and version.startswith("12."):
            project["allowScripts"] = {name: True}
    (work / "package.json").write_text(json.dumps(project))
    with registry(index(name, dated)) as (url, events):
        args = [tool, "install"]
        if tool == "npm":
            args += ["--registry", url, "--cache", str(work / "cache"), "--no-audit", "--no-fund"]
        if tool == "pnpm":
            args += ["--registry", url, "--store-dir", str(work / "store"), "--no-frozen-lockfile"]
            text = "packages: []\n"
            if allow and not version.startswith("10."):
                text += f"allowBuilds:\n  {name}: true\n"
            (work / "pnpm-workspace.yaml").write_text(text)
        if tool == "yarn":
            if allow and version.startswith("4."):
                env["YARN_ENABLE_SCRIPTS"] = "true"
            (work / "yarn.lock").touch()
            env.update(YARN_NPM_REGISTRY_SERVER=url, YARN_UNSAFE_HTTP_WHITELIST="127.0.0.1",
                       YARN_ENABLE_IMMUTABLE_INSTALLS="0", YARN_NODE_LINKER="node-modules",
                       YARN_GLOBAL_FOLDER=str(work / "global"), YARN_ENABLE_GLOBAL_CACHE="0",
                       YARN_ENABLE_TELEMETRY="0", YARN_CACHE_FOLDER=str(work / "cache"),
                       npm_config_registry=url, npm_config_prefix=str(work / "prefix"))
        if tool == "bun":
            args += ["--registry", url, "--cache-dir", str(work / "cache")]
        if tool == "deno":
            env.update(DENO_DIR=str(work / "cache"), NPM_CONFIG_REGISTRY=url + "/",
                       DENO_NO_UPDATE_CHECK="1")
            args += ["--node-modules-dir=auto"]
            if label != "control":
                args += ["--minimum-dependency-age=P3D"]
        if label == "locked":
            filename = {"npm": "package-lock.json", "pnpm": "pnpm-lock.yaml", "yarn": "yarn.lock"}[tool]
            lock = work / filename
            prior = HOME / "control"
            # Route the pinned tarball back to an identical, newly started server.
            text = (prior / filename).read_text().replace((prior / "endpoint").read_text(), url)
            lock.write_text(text)
            if tool == "npm":
                args[1] = "ci"
            elif tool == "pnpm":
                args[-1] = "--frozen-lockfile"
            else:
                args.append("--immutable")
        elif label == "control":
            (work / "endpoint").write_text(url)
        p = run(args, env, work, exits=(0, 1, 2))
        installed = work / "node_modules" / name / "package.json"
        if p.returncode:
            error = p.stdout + p.stderr
            if (tool == "pnpm" and label == "script-baseline" and
                    "ERR_PNPM_IGNORED_BUILDS" in error and "sch-hook@1.0.0" in error):
                assert installed.is_file() and not mark.exists() and "/" + name in events
                assert any(path.endswith("sch-hook-1.0.0.tgz") for path in events)
                return "denied"
            assert "/" + name in events and not installed.exists(), (label, events, error[-400:])
            if label == "missing":
                assert not any(path.endswith(".tgz") for path in events), events
            if tool == "pnpm" and label == "locked":
                assert "ERR_PNPM_MINIMUM_RELEASE_AGE_VIOLATION" in error and lock.read_text() == text, error
                # Some versions prefetch concurrently. A refusal only proves no installation.
                print("Archive requested before lock refusal:", any(p.endswith(".tgz") for p in events))
            elif tool == "pnpm" and label == "missing":
                assert "ERR_PNPM_MISSING_TIME" in error, error
            elif tool == "yarn" and label == "missing":
                assert "No candidates found" in error or "are quarantined" in error, error
            else:
                raise RuntimeError(f"{label} failed unexpectedly: {error[-400:]}")
            return "refused"
        if label != "locked":
            assert "/" + name in events, (tool, label, events)
        else:
            assert lock.read_text() == text
        result = json.loads(installed.read_text())["version"]
        assert any(path.endswith("-" + result + ".tgz") for path in events), events
        return ("ran" if mark.exists() else "blocked") if hook else result


tool, version = sys.argv[1:]
base = dict(os.environ, PATH=f"/opt/tools/{tool}-{version}:" + os.environ["PATH"])
if tool == "deno":
    check_version([tool, "eval", "console.log(Deno.version.deno)"], base, version)
else:
    check_version([tool, "--version"], base, version)
assert install("control") == "2.0.0"
if tool != "deno":
    ordinary = install("script-baseline", hook=True)
    assert install("script-control", hook=True, allow=True) == "ran"
    apply(base)
    row = "bun install age gate" if tool == "bun" else tool + " age gate"
    if tool == "yarn" and version.startswith("1."):
        row = "yarn hardening"
    status = grade(base, row)
else:
    status = "flag"
after = install("policy")
script = install("script-policy", hook=True) if tool != "deno" else "-"
if tool != "deno":
    approved = install("script-approved", hook=True, allow=True)
    # Matched pairs with identical project approvals and session settings.
    # The positive control must always execute the marker before apply.
    script = f"{ordinary}/{script}/ran/{approved}"
missing = install("missing", dated=False)
locked = "-"
if tool in ("npm", "pnpm") or (tool == "yarn" and version.startswith("4.")):
    locked = install("locked")
compare(tool, version, after, missing, locked, script, status)
