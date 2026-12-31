"""Compare native pip resolution with and without a two-day minimum.

Pass a folder containing pip-VERSION.whl files from the matrix pins. This
uses an empty home, a loopback index, synthetic wheels and --dry-run only.
"""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import zipfile


def wheel(version):
    buf = io.BytesIO()
    dist = f"sch_sample-{version}.dist-info"
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr(f"{dist}/METADATA", f"Metadata-Version: 2.1\nName: sch-sample\nVersion: {version}\n")
        archive.writestr(f"{dist}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        archive.writestr(f"{dist}/RECORD", "")
    return buf.getvalue()


now = datetime.now(timezone.utc)
files = {}
items = []
for version, days in [("1.0", 5), ("2.0", 1)]:
    name = f"sch_sample-{version}-py3-none-any.whl"
    body = wheel(version)
    files["/" + name] = body
    items.append({"filename": name, "url": "/" + name, "hashes": {"sha256": sha256(body).hexdigest()},
                  "upload-time": (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")})
files["/simple/sch-sample/"] = json.dumps({"meta": {"api-version": "1.4"},
                                           "name": "sch-sample", "files": items}).encode()


class Index(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path not in files:
            return self.send_error(404)
        self.send_response(200)
        data = files[self.path]
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Type", "application/vnd.pypi.simple.v1+json"
                         if self.path.endswith("/") else "application/octet-stream")
        self.end_headers()
        self.wfile.write(data)


def check(wheel_path, cutoff=None):
    with tempfile.TemporaryDirectory() as home:
        env = {"PATH": "/usr/bin:/bin", "HOME": home, "PIP_CONFIG_FILE": "/dev/null"}
        if cutoff:
            env["PIP_UPLOADED_PRIOR_TO"] = cutoff
        cmd = [sys.executable, "-ISB", "-c",
               'import sys,runpy;sys.path.insert(0,sys.argv.pop(1));runpy.run_module("pip",run_name="__main__")',
               str(wheel_path), "install", "--no-deps", "--only-binary=:all:", "--no-cache-dir",
               "--ignore-installed", "--disable-pip-version-check", "--dry-run", "--report", "out.json",
               "--index-url", f"http://127.0.0.1:{server.server_port}/simple/", "sch-sample"]
        result = subprocess.run(cmd, env=env, cwd=home, text=True, capture_output=True, timeout=20)
        if result.returncode:
            if cutoff == "P2D" and "P2D" in result.stderr and "uploaded-prior-to" in result.stderr:
                return "rejected"
            raise RuntimeError((wheel_path, cutoff, result.returncode, result.stderr[-500:]))
        report = json.loads((Path(home) / "out.json").read_text())
        if report["pip_version"] != wheel_path.stem[4:]:
            raise ValueError("wrong pip")
        return report["install"][0]["metadata"]["version"]


if __name__ == "__main__":
    pins = Path(__file__).resolve().parents[1] / "offline/matrix/pins.txt"
    with ThreadingHTTPServer(("127.0.0.1", 0), Index) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        absolute = (now - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        print("pip control fixed P2D", flush=True)
        for line in pins.read_text().splitlines():
            if not line.startswith("pip "):
                continue
            _, version, digest, _ = line.split()
            archive = Path(sys.argv[1]).resolve() / f"pip-{version}.whl"
            if sha256(archive.read_bytes()).hexdigest() != digest:
                raise ValueError(f"unexpected digest for pip {version}")
            observed = (check(archive), check(archive, absolute), check(archive, "P2D"))
            print(version, *observed, flush=True)
            release = tuple(map(int, version.split(".")[:2]))
            expected = ("2.0", "2.0", "2.0")
            if release >= (26, 0):
                expected = ("2.0", "1.0", "rejected" if release == (26, 0) else "1.0")
            if observed != expected:
                raise ValueError(f"unexpected resolution for pip {version}")
        server.shutdown()
