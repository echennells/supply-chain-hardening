"""Fresh and undated resolutions with real Python tools and locally generated wheels."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
import tomllib

from lab import HOME, apply, check_version, compare, grade, registry, run, stamp

make_wheel = runpy.run_path("/pip-fixture.py")["make_wheel"]
AGES = {"1.0.0": 120, "1.1.0": 60, "2.0.0": 24}
WHEELS = {f"/sch_example-{v}-py3-none-any.whl": make_wheel(v) for v in AGES}


def index(dated):
    def lookup(path, url):
        if path in WHEELS:
            return "application/octet-stream", WHEELS[path]
        if path == "/simple/sch-example/":
            files = []
            for route, body in WHEELS.items():
                entry = {"filename": route[1:], "url": url + route, "size": len(body),
                         "hashes": {"sha256": hashlib.sha256(body).hexdigest()}}
                if dated:
                    entry["upload-time"] = stamp(AGES[route.split("-")[1]])
                files.append(entry)
            body = {"meta": {"api-version": "1.4"}, "name": "sch-example", "files": files}
            return "application/vnd.pypi.simple.v1+json", json.dumps(body).encode()
    return lookup


def resolve(label):
    wd = HOME / label
    wd.mkdir()
    env = dict(base, POETRY_CACHE_DIR=str(wd / "cache"), POETRY_VIRTUALENVS_CREATE="false",
               UV_CACHE_DIR=str(wd / "cache"), UV_PYTHON_DOWNLOADS="never")
    with registry(index(label != "undated")) as (url, requests):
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
            args = [tool, "--no-plugins", "--no-interaction", "--no-cache", "lock"]
            if label == "update":
                args.append("--regenerate")
            run(args, env, wd)
            item, = tomllib.loads((wd / "poetry.lock").read_text())["package"]
            assert item["name"] == "sch-example"
            chosen = item["version"]
        else:
            args = (["python3", "-m", "pip", "--disable-pip-version-check", "--no-cache-dir"]
                    if tool == "pip" else ["uv", "pip"])
            p = run(args + ["install", "--no-deps", "--index-url", source, "--target", "out",
                            "sch-example"], env, wd, (0, 1))
            if p.returncode:
                if label == "undated" and "/simple/sch-example/" in requests:
                    reason = ("does not provide upload-time metadata" if tool == "pip"
                              else "filtered by `exclude-newer`")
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


tool, version = sys.argv[1:]
root = Path("/opt/tools") / f"{tool}-{version}"
base = dict(os.environ, PATH=f"{root if tool == 'uv' else root / 'bin'}:" + os.environ["PATH"])
if tool == "pip":
    assert run(["python3", "-m", "pip", "--version"], base).stdout.split()[1] == version
else:
    wanted = f"Poetry (version {version})" if tool == "poetry" else f"uv {version} (x86_64-unknown-linux-gnu)"
    check_version([tool, "--version"], base, wanted)
assert resolve("control") == "2.0.0"
apply(base)
row = {"pip": "pip native age gate", "uv": "uv age gate", "poetry": "poetry publish-age gate"}[tool]
status = grade(base, row)
after = resolve("policy")
missing = resolve("undated")
locked = "-"
if tool == "poetry":
    locked = resolve("reuse")
    assert resolve("local") == "2.0.0"
    assert resolve("update") == after
compare(tool, version, after, missing, locked, "-", status)
