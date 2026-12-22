"""Check an actual, local, dependency-free PEP 517 build in a disposable container."""
import hashlib
import io
import json
import tarfile

from lab import HOME, registry, run, stamp

NAME = "sch_example-1.0.0.tar.gz"
LINK = "/" + NAME


def source(wheel):
    # The build returns a known wheel. Only a successful install with the marker
    # proves the interpreter could actually invoke this backend.
    files = {
        "pyproject.toml": b'[build-system]\nrequires=[]\nbuild-backend="fixture"\nbackend-path=["."]\n',
        "fixture.py": b'''from pathlib import Path
import shutil, os

def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    name = "sch_example-1.0.0-py3-none-any.whl"
    shutil.copyfile(Path(__file__).with_name("payload"), Path(wheel_directory) / name)
    Path(os.environ["SCH_BUILD_MARKER"]).touch()
    return name
''',
        "payload": wheel,
    }
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo("sch_example-1.0.0/" + name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return result.getvalue()


def build(tool, env, archive, case):
    wd = HOME / ("build-" + case)
    wd.mkdir()
    marker = wd / "built"
    env = dict(env, SCH_BUILD_MARKER=str(marker), UV_NO_CACHE="true", UV_PYTHON_DOWNLOADS="never")
    pip = ["python3", "-m", "pip", "--disable-pip-version-check", "--no-cache-dir"]

    def lookup(path, url):
        if path == LINK:
            return "application/octet-stream", archive
        if path == "/simple/sch-example/":
            item = {"filename": NAME, "url": url + LINK, "size": len(archive),
                    "hashes": {"sha256": hashlib.sha256(archive).hexdigest()}, "upload-time": stamp(168)}
            body = {"meta": {"api-version": "1.4"}, "name": "sch-example", "files": [item]}
            return "application/vnd.pypi.simple.v1+json", json.dumps(body).encode()

    with registry(lookup) as (url, requests):
        args = pip if tool == "pip" else ["uv", "pip"]
        args += ["install", "--no-deps", "--target", "out", "--index-url", url + "/simple/"]
        p = run(args + ["sch-example"], env, wd, (0, 1))
        assert "/simple/sch-example/" in requests
        installed = (wd / "out/sch_example-1.0.0.dist-info/METADATA").is_file()
        if case == "control":
            assert not p.returncode and LINK in requests and marker.exists() and installed, p.stderr
        else:
            assert p.returncode and not installed and not marker.exists(), (p.stderr, requests)
            assert LINK not in requests, requests
            assert ("No matching distribution found for sch-example" if tool == "pip"
                    else "disabled") in p.stderr, p.stderr
