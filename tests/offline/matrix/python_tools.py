"""Fresh and undated resolutions with real Python tools and locally generated wheels."""
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
import tomllib

from sources import source as sdist, build
from lab import BOUNDARY, HOURS, check_wait, HOME, apply, check_version, compare, grade, registry, run, stamp

make_wheel = runpy.run_path("/pip-fixture.py")["make_wheel"]
AGES = {"1.0.0": 120, "1.1.0": 60, "2.0.0": 24}
WHEELS = {f"/sch_example-{v}-py3-none-any.whl": make_wheel(v) for v in BOUNDARY}


def index(label, times):
    def lookup(path, url):
        if path in WHEELS:
            return "application/octet-stream", WHEELS[path]
        if path == "/simple/sch-example/":
            files = []
            for route, body in WHEELS.items():
                version = route.split("-")[1]
                if version not in times:
                    continue
                entry = {"filename": route[1:], "url": url + route, "size": len(body),
                         "hashes": {"sha256": hashlib.sha256(body).hexdigest()}}
                if label != "undated" and not (label == "partial" and version == "2.0.0"):
                    entry["upload-time"] = times[version]
                files.append(entry)
            body = {"meta": {"api-version": "1.4"}, "name": "sch-example", "files": files}
            return "application/vnd.pypi.simple.v1+json", json.dumps(body).encode()
    return lookup


def resolve(label, times=None, operation="install", feed=None):
    wd = HOME / label
    wd.mkdir()
    env = dict(base, POETRY_CACHE_DIR=str(wd / "cache"), POETRY_VIRTUALENVS_CREATE="false",
               UV_CACHE_DIR=str(wd / "cache"), UV_PYTHON_DOWNLOADS="never")
    times = times or {v: stamp(age) for v, age in AGES.items()}
    context = nullcontext(feed) if feed is not None else registry(index(label, times))
    with context as (url, requests):
        requests.clear()
        source = url + "/simple/"
        if tool == "poetry":
            (wd / "pyproject.toml").write_text(
                '[project]\nname="lab"\nversion="1.0"\nrequires-python=">=3.13"\n'
                'dependencies=["sch-example>=1.0"]\n[[tool.poetry.source]]\n'
                f'name="fixture"\nurl="{source}"\npriority="primary"\n')
            if label in ("reuse", "update"):
                (wd / "poetry.lock").write_bytes((HOME / "control/poetry.lock").read_bytes())
            if label == "local":
                (wd / "poetry.toml").write_text("[solver]\nmin-release-age=0\n")
            args = [tool, "--no-plugins", "--no-interaction", "--no-cache"]
            if label == "reuse":
                venv = wd / ".venv"
                run([sys.executable, "-m", "venv", "--without-pip", str(venv)], env, wd)
                env["VIRTUAL_ENV"] = str(venv)
                args.extend(["install", "--no-root"])
            else:
                args.append("lock")
                if label == "update":
                    args.append("--regenerate")
            run(args, env, wd)
            item, = tomllib.loads((wd / "poetry.lock").read_text())["package"]
            assert item["name"] == "sch-example"
            chosen = item["version"]
            if label == "reuse":
                assert (wd / "poetry.lock").read_bytes() == (HOME / "control/poetry.lock").read_bytes()
                assert "/sch_example-2.0.0-py3-none-any.whl" in requests, requests
                installed, = venv.rglob("sch_example-*.dist-info")
                assert installed.name == "sch_example-2.0.0.dist-info"
        elif tool == "uv" and operation == "lock":
            (wd / "pyproject.toml").write_text(
                '[project]\nname="lab"\nversion="1.0"\nrequires-python=">=3.13"\n'
                'dependencies=["sch-example>=1.0"]\n')
            run(["uv", "lock", "--index-url", source], env, wd)
            item, = [p for p in tomllib.loads((wd / "uv.lock").read_text())["package"]
                     if p["name"] == "sch-example"]
            chosen = item["version"]
        elif tool == "pip" and operation != "install":
            args = ["python3", "-m", "pip", "--disable-pip-version-check", "--no-cache-dir",
                    operation, "--no-deps", "--index-url", source, "sch-example"]
            run(args, env, wd)
            if operation == "lock":
                item, = tomllib.loads((wd / "pylock.toml").read_text())["packages"]
                assert item["name"] == "sch-example"
                chosen = item["version"]
            else:
                wheel, = wd.glob("sch_example-*.whl")
                chosen = wheel.name.split("-")[1]
                assert WHEELS["/" + wheel.name] == wheel.read_bytes()
        else:
            args = (["python3", "-m", "pip", "--disable-pip-version-check", "--no-cache-dir"]
                    if tool == "pip" else ["uv", "pip"])
            p = run(args + ["install", "--no-deps", "--index-url", source, "--target", "out",
                            "sch-example"], env, wd, (0, 1))
            if p.returncode:
                if label in ("partial", "undated") and "/simple/sch-example/" in requests:
                    reason = ("does not provide upload-time metadata" if tool == "pip"
                              else "filtered by `exclude-newer`")
                    if tool == "uv" and version.startswith("0.9."):
                        reason = "is missing an upload date, but user provided:"
                        assert p.stderr.count(reason) == len(times)
                        assert "there are no versions of sch-example" in p.stderr
                    assert reason in p.stderr and not list(wd.glob("out/*.dist-info")), p.stderr
                    assert not any(r in WHEELS for r in requests), requests
                    return "refused"
                raise RuntimeError(p.stderr[-500:])
            dist, = (wd / "out").glob("sch_example-*.dist-info")
            chosen = dist.name.removeprefix("sch_example-").removesuffix(".dist-info")
            assert any(r.startswith(f"/sch_example-{chosen}-") for r in requests)
        if label != "reuse":
            assert "/simple/sch-example/" in requests, requests
        return chosen


def pin_and_apply():
    # Both requests use the very same endpoint, bytes and input file. Clear
    # install and cache paths between them so the second must really resolve.
    wd = HOME / "pin"
    wd.mkdir()
    times = {v: stamp(age) for v, age in AGES.items()}
    with registry(index("pin", times)) as (url, requests):
        source = url + "/simple/"
        target = "/sch_example-2.0.0-py3-none-any.whl"
        env = dict(base, UV_NO_CACHE="true", UV_PYTHON_DOWNLOADS="never")
        if tool == "pip":
            pin = wd / "requirements.txt"
            digest = hashlib.sha256(WHEELS[target]).hexdigest()
            pin.write_text(f"sch-example==2.0.0 --hash=sha256:{digest}\n")
        else:
            pin = wd / "uv.lock"
            (wd / "pyproject.toml").write_text(
                '[project]\nname="lab"\nversion="1.0"\nrequires-python=">=3.13"\n'
                'dependencies=["sch-example>=1.0"]\n')
            run(["uv", "lock", "--index-url", source], env, wd)
            assert "/simple/sch-example/" in requests
        original = pin.read_bytes()
        for target_dir in ("before", "after"):
            if target_dir == "after":
                apply(base)
            requests.clear()
            if tool == "pip":
                command = ["python3", "-m", "pip", "--disable-pip-version-check", "--no-cache-dir",
                           "install", "--no-deps", "--require-hashes", "--target", target_dir,
                           "-r", "requirements.txt", "--index-url", source]
                result = run(command, env, wd, (0, 1))
                assert "/simple/sch-example/" in requests
            else:
                env["UV_PROJECT_ENVIRONMENT"] = str(wd / target_dir)
                result = run(["uv", "sync", "--frozen", "--no-install-project"], env, wd)
            assert pin.read_bytes() == original
            installed = list((wd / target_dir).rglob("sch_example-*.dist-info"))
            if result.returncode:
                assert target_dir == "after" and not installed and target not in requests
                assert "No matching distribution found for sch-example==2.0.0" in result.stderr, result.stderr
                return "refused"
            assert [d.name for d in installed] == ["sch_example-2.0.0.dist-info"] and target in requests, requests
    return "2.0.0"


def check_indexes(env):
    # Both wheels clear the age check. Only index order should affect the result.
    for mode, wanted in (("default", "1.0.0"), ("unsafe-best-match", "2.0.0")):
        wd = HOME / mode
        wd.mkdir()
        cfg = dict(env, UV_NO_CACHE="true", UV_PYTHON_DOWNLOADS="never")
        if mode != "default":
            cfg["UV_INDEX_STRATEGY"] = mode
        with (registry(index(mode, {"1.0.0": stamp(168)})) as (first, primary),
              registry(index(mode, {"2.0.0": stamp(168)})) as (second, later)):
            run(["uv", "pip", "install", "--no-deps", "--target", "out",
                 "--index", first + "/simple/", "--default-index", second + "/simple/",
                 "sch-example"], cfg, wd)
            dist, = (wd / "out").glob("sch_example-*.dist-info")
            assert dist.name == f"sch_example-{wanted}.dist-info", dist
            assert "/simple/sch-example/" in primary
            selected, other = (primary, later) if mode == "default" else (later, primary)
            assert f"/sch_example-{wanted}-py3-none-any.whl" in selected
            assert not any(r in WHEELS for r in other), other
    print("INDEX uv", version, "first-index 1.0.0, session override 2.0.0")


tool, version = sys.argv[1:]
root = Path("/opt/tools") / f"{tool}-{version}"
base = dict(os.environ, PATH=f"{root if tool == 'uv' else root / 'bin'}:" + os.environ["PATH"])
if tool == "pip":
    assert run(["python3", "-m", "pip", "--version"], base).stdout.split()[1] == version
else:
    wanted = f"Poetry (version {version})" if tool == "poetry" else f"uv {version} (x86_64-unknown-linux-gnu)"
    if tool == "uv" and version.startswith("0.9."):
        wanted = f"uv {version}"
    check_version([tool, "--version"], base, wanted)
commands = []
if tool != "poetry":
    commands = ["download", "wheel"] if tool == "pip" else []
    if tool != "pip" or not version.startswith("24."):
        commands.append("lock")
    archive = sdist(make_wheel("1.0.0"))
    for cmd in ["install", *commands]:
        assert build(tool, base, archive, "control", cmd) == "backend-ran"
    for cmd in commands:
        assert resolve(f"control-{cmd}", operation=cmd) == "2.0.0"
if tool == "poetry":
    # Keep the registry address and all source metadata unchanged across the
    # initial lock, the install into a fresh venv and lock regeneration.
    times = {v: stamp(age) for v, age in AGES.items()}
    with registry(index("control", times)) as feed:
        assert resolve("control", feed=feed) == "2.0.0"
        apply(base)
        locked = resolve("reuse", feed=feed)
        regenerated = resolve("update", feed=feed)
        print("POETRY", version, "installed", locked, "regenerated", regenerated)
else:
    assert resolve("control") == "2.0.0"
    locked = pin_and_apply()
    print("PIN", tool, version, locked, flush=True)
row = {"pip": "pip native age gate", "uv": "uv age gate", "poetry": "poetry publish-age gate"}[tool]
status = grade(base, row)
after = resolve("policy")
missing = resolve("undated")
if tool == "poetry":
    assert resolve("local") == "2.0.0"
    assert regenerated == after
else:
    # Source builds are allowed unless the option blocks them.
    for cmd in ["install", *commands]:
        assert build(tool, base, archive, "default", cmd) == "backend-ran"
    apply(base, 71, "--block-source-builds")
    for cmd in ["install", *commands]:
        outcome = build(tool, base, archive, "policy", cmd)
        print("SOURCE", tool, version, cmd, outcome, flush=True)
    print("WHEEL", tool, version, "install", after)
    for cmd in commands:
        actual = resolve(f"policy-{cmd}", operation=cmd)
        assert actual == after, (cmd, actual, after)
        print("WHEEL", tool, version, cmd, actual)
if tool == "uv":
    check_indexes(base)
partial = resolve("partial")
wait = []
for hours in HOURS:
    before = datetime.now(timezone.utc)
    apply(base, hours)
    now = datetime.now(timezone.utc)
    if tool == "poetry":
        times = {v: stamp(age) for v, age in BOUNDARY.items()}
    else:
        # Validate the cutoff written at apply, then offer a wheel on each
        # side of it. A fixed clock hour here would make the test time-dependent.
        # A tool that takes the relative form gets it: the wait itself.
        if tool == "uv":
            value = tomllib.loads((HOME / ".config/uv/uv.toml").read_text())["exclude-newer"]
        else:
            value, = [s.split("=", 1)[1].strip() for s in (HOME / ".config/pip/pip.conf").read_text().splitlines()
                      if s.startswith("uploaded-prior-to =")]
        since = tuple(map(int, version.split(".")[:3])) + (0,) * (2 - version.count("."))
        if since >= ((0, 9, 17) if tool == "uv" else (26, 1, 0)) or tool == "pip" and since < (26,):
            days = (hours + 23) // 24
            assert value == (f"{hours} hours" if tool == "uv" else f"P{days}D"), value
            cutoff = now - (timedelta(hours=hours) if tool == "uv" else timedelta(days=days))
        else:
            cutoff = datetime.fromisoformat(value)
            assert cutoff in {(t - timedelta(hours=hours)).replace(hour=0, minute=0, second=0, microsecond=0)
                              for t in (before, now)}
        times = {v: (cutoff + timedelta(minutes=delta)).isoformat().replace("+00:00", "Z")
                 for v, delta in zip(AGES, (-60, -2, 2))}
    wait.append(resolve(f"boundary-{hours}", times))
if tool == "poetry":
    check_wait(tool, version, wait, after == "1.0.0", True)
else:
    assert wait == ["1.1.0" if after == "1.0.0" else "2.0.0"] * len(HOURS), wait
    print("CUTOFF", tool, version, *wait)
compare(tool, version, after, missing, locked, "-", status, partial)
