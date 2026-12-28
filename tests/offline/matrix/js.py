"""A real install with and without sch, using local packages with fixed relative ages."""
import base64
from contextlib import nullcontext
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile

from lab import BOUNDARY, HOURS, check_wait, HOME, apply, check_version, compare, grade, registry, run, stamp


def package(name, version):
    manifest = {"name": name, "version": version}
    if name == "sch-hook":
        manifest.update(hasInstallScript=True, scripts={"postinstall": "touch $SCH_MARK"})
    if name == "sch-runtime":
        manifest.update(main="marker.js", bin={"sch-runtime": "marker.js"})
    data = json.dumps(manifest).encode()
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        info = tarfile.TarInfo("package/package.json")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
        if name == "sch-runtime":
            program = b'#!/usr/bin/env node\nconsole.log("SCH_FIXTURE_EXECUTED")\n'
            info = tarfile.TarInfo("package/marker.js")
            info.mode, info.size = 0o755, len(program)
            archive.addfile(info, io.BytesIO(program))
    return manifest, gzip.compress(output.getvalue(), mtime=0)


def index(name, dated, hours):
    ages = BOUNDARY if hours else {"1.0.0": 120, "1.1.0": 60, "2.0.0": 24}
    if name in ("sch-hook", "sch-runtime"):
        ages = {"1.0.0": 120}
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
                data["time"] = {v: stamp(age) for v, age in ages.items()
                                if not (dated == "partial" and v == "2.0.0")}
            return "application/json", json.dumps(data).encode()
    return lookup


def install(label, hook=False, allow=False, dated=True, hours=None, *, exception=None, require_time=False):
    work = HOME / label
    work.mkdir()
    locked = label in ("locked", "trusted")
    name = "sch-hook" if hook else "sch-example"
    mark = work / "marker"
    env = dict(base, SCH_MARK=str(mark), XDG_CACHE_HOME=str(work / "cache"))
    project = {"name": "fixture", "private": True, "version": "1.0.0", "dependencies": {name: "*"}}
    check_project = tool != "deno" and label in ("control", "policy")
    if check_project:
        project["scripts"] = {"postinstall": "touch root-marker"}
    if allow:
        if tool == "bun":
            project["trustedDependencies"] = [name]
        if tool == "pnpm" and version.startswith("10."):
            project["pnpm"] = {"onlyBuiltDependencies": [name]}
        if tool == "npm" and version.startswith("12."):
            project["allowScripts"] = {name: True}
    (work / "package.json").write_text(json.dumps(project))
    if locked:
        (work / "package.json").write_bytes((HOME / "control/package.json").read_bytes())
    if exception and tool == "npm":
        (work / ".npmrc").write_text(f"min-release-age-exclude[]={exception}\n")
    if exception and tool == "yarn":
        (work / ".yarnrc.yml").write_text(f"npmPreapprovedPackages: [{exception}]\n")
    # Preserve lock bytes, including any embedded registry endpoint.
    same_feed = locked or label == "control"
    context = nullcontext(control_feed) if same_feed else registry(index(name, dated, hours))
    with context as (url, events):
        events.clear()
        args = [tool, "install"]
        if tool == "npm":
            args += ["--registry", url, "--cache", str(work / "cache"), "--no-audit", "--no-fund"]
        if tool == "pnpm":
            args += ["--registry", url, "--store-dir", str(work / "store"), "--no-frozen-lockfile"]
            text = "packages: []\n"
            if exception:
                text += f"minimumReleaseAgeExclude: [{exception}]\n"
            if require_time:
                text += "minimumReleaseAgeIgnoreMissingTime: false\n"
            if label == "trusted":
                text += "trustLockfile: true\n"
            if allow and not version.startswith(("9.", "10.")):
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
                args += [f"--minimum-dependency-age=P{((hours or 71) + 23) // 24}D"]
        if locked:
            filename = {"npm": "package-lock.json", "pnpm": "pnpm-lock.yaml", "yarn": "yarn.lock",
                        "bun": "bun.lock", "deno": "deno.lock"}[tool]
            if tool == "bun" and version.startswith("1.1."):
                filename = "bun.lockb"
            lock = work / filename
            original = (HOME / "control" / filename).read_bytes()
            lock.write_bytes(original)
            if tool == "npm":
                args[1] = "ci"
            elif tool == "pnpm":
                args[-1] = "--frozen-lockfile"
            elif tool == "deno":
                args.append("--frozen")
            elif tool == "yarn" and version.startswith("4."):
                args.append("--immutable")
            else:
                args.append("--frozen-lockfile")
        p = run(args, env, work, exits=(0, 1, 2))
        installed = work / "node_modules" / name / "package.json"
        if p.returncode:
            error = p.stdout + p.stderr
            if (tool == "pnpm" and label in ("script-baseline", "script-policy") and
                    "ERR_PNPM_IGNORED_BUILDS" in error and "sch-hook@1.0.0" in error):
                assert installed.is_file() and not mark.exists() and "/" + name in events
                assert any(path.endswith("sch-hook-1.0.0.tgz") for path in events)
                return "denied"
            assert "/" + name in events, (label, events, error[-400:])
            if installed.exists():
                # pnpm 11.29.1 checks the lock file while it installs, so a refused
                # install can leave files behind.
                assert tool == "pnpm" and locked, (label, events, error[-400:])
                print("The refused package was left in node_modules", flush=True)
            if dated is not True:
                assert not any(path.endswith(".tgz") for path in events), events
            if tool == "pnpm" and locked:
                assert "ERR_PNPM_MINIMUM_RELEASE_AGE_VIOLATION" in error and lock.read_bytes() == original, error
                # Some versions prefetch concurrently. A refusal only proves no installation.
                print("Archive requested before lock refusal:", any(p.endswith(".tgz") for p in events))
            elif tool == "pnpm" and dated is not True:
                assert "ERR_PNPM_MISSING_TIME" in error, error
            elif tool == "yarn" and dated is not True:
                assert "No candidates found" in error or "are quarantined" in error, error
            else:
                raise RuntimeError(f"{label} failed unexpectedly: {error[-400:]}")
            return "refused"
        if not locked:
            assert "/" + name in events, (tool, label, events)
        else:
            assert lock.read_bytes() == original
        result = json.loads(installed.read_text())["version"]
        assert any(path.endswith("-" + result + ".tgz") for path in events), events
        if check_project:
            project_markers.append("ran" if (work / "root-marker").is_file() else "blocked")
        return ("ran" if mark.exists() else "blocked") if hook else result


def project_checks():
    # Match the project settings except for which package they name.
    other = install("unrelated", exception="another-example")
    named = install("named", exception="sch-example")
    expected = "2.0.0"
    if tool == "npm" and version in ("11.10.0", "11.14.0", "11.15.0"):
        expected = "1.0.0"
    assert (other, named) == ("1.0.0", expected), (other, named)
    # sch verify is about the account's own settings, so it says the same as elsewhere.
    # It does not look at what the project changes.
    report = run(["/opt/sch", "verify", "--json"], base, HOME / "named", exits=(0, 1))
    age, = [r["status"] for r in json.loads(report.stdout)["rows"] if r["protection"] == tool + " age gate"]
    assert age == status, (age, status)
    print("EXCEPTION", tool, version, other, named, age, flush=True)

    if tool == "pnpm":
        # A strict option is useful only if a dated install still works.
        dated = install("require-time", require_time=True)
        absent = install("require-time-missing", dated=False, require_time=True)
        partial = install("require-time-partial", dated="partial", require_time=True)
        expected = "refused" if version in ("11.29.1", "12.21.0", "12.29.0") else "1.0.0"
        assert (dated, absent, partial) == ("1.0.0", "refused", expected), (dated, absent, partial)
        print("REQUIRE_TIME", tool, version, dated, absent, partial, flush=True)


def bun_runtime(command):
    # The synthetic dependency prints a marker. Never use a host cache or a
    # public feed. The only package offered is older than the policy.
    wd = HOME / command
    wd.mkdir()
    with registry(index("sch-runtime", True, None)) as (url, events):
        env = dict(base, BUN_CONFIG_REGISTRY=url, BUN_INSTALL_CACHE_DIR=str(wd / "cache"),
                   BUN_INSTALL=str(wd / "bun"), TMPDIR=str(wd))
        if command == "run":
            (wd / "main.js").write_text('import "sch-runtime";\n')
            args = ["bun", "run", "main.js"]
        else:
            args = ["bun", "x", "sch-runtime"]
        p = run(args, env, wd)
        assert p.stdout.strip() == "SCH_FIXTURE_EXECUTED", (p.stdout, p.stderr)
        assert "/sch-runtime/-/sch-runtime-1.0.0.tgz" in events, events


tool, version = sys.argv[1:]
project_markers = []
base = dict(os.environ, PATH=f"/opt/tools/{tool}-{version}:" + os.environ["PATH"])
if tool == "deno":
    check_version([tool, "eval", "console.log(Deno.version.deno)"], base, version)
else:
    check_version([tool, "--version"], base, version)
with registry(index("sch-example", True, None)) as control_feed:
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
    if tool == "bun":
        for command, row in (("run", "bun runtime auto-install blocked"), ("x", "bunx fetch-and-execute blocked")):
            bun_runtime(command)
            assert grade(base, row) == "GAP"
            print("RUNTIME", tool, version, command, "executed, GAP", flush=True)
    locked = install("locked")
    if tool == "pnpm" and locked == "refused":
        trusted = install("trusted")
        # Check only the releases where the original lock was refused.
        expected = "refused" if version in ("11.1.3", "11.2.0") else "2.0.0"
        assert trusted == expected, (version, trusted)
        print("TRUST", tool, version, trusted)
partial = install("partial", dated="partial")
if tool in ("npm", "pnpm", "yarn") and after == "1.0.0":
    project_checks()
if tool != "deno":
    assert len(project_markers) == 2 and project_markers[0] == "ran", project_markers
wait = []
for hours in HOURS:
    if tool != "deno":
        apply(base, hours)
    wait.append(install(f"boundary-{hours}", hours=hours))
check_wait(tool, version, wait, after == "1.0.0", tool in ("npm", "deno"))
compare(tool, version, after, missing, locked, script, status, partial, "/".join(project_markers) or "-")
