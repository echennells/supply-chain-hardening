"""A small registry on this machine for npm, PyPI, crates.io and RubyGems, with one package in two versions: an old one and one that is an hour old."""
import base64
import gzip
import hashlib
import io
import json
import tarfile
import threading
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

AGES = {"1.0.0": 2400, "2.0.0": 1}  # hours
NAMES = ("sch-example", "sch-other")


def stamp(hours):
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def tgz(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as a:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            a.addfile(info, io.BytesIO(body))
    return gzip.compress(out.getvalue(), mtime=0)


def wheel(name, version):
    out = io.BytesIO()
    info = f"{name.replace('-', '_')}-{version}.dist-info/"
    with zipfile.ZipFile(out, "w") as w:
        w.writestr(info + "METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        w.writestr(info + "WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        w.writestr(info + "RECORD", "".join(info + f + ",,\n" for f in ("WHEEL", "METADATA", "RECORD")))
    return out.getvalue()


class Registry:
    def __init__(self):
        self.files, self.asked = {}, []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self, head=False):
                path = self.path.split("?")[0].replace("%2f", "/").replace("%2F", "/")
                outer.asked.append(path)
                kind, body = outer.files.get(path, (None, b""))
                try:
                    self.send_response(200 if kind else 404)
                    self.send_header("Content-Type", kind or "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if not head:
                        self.wfile.write(body)
                except OSError:
                    pass

            def do_HEAD(self):
                self.do_GET(True)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        for name in NAMES:
            self.npm(name)
            self.pypi(name)
            self.crate(name)
        self.files["/crates/config.json"] = "application/json", json.dumps({"dl": self.url + "/crates/dl"}).encode()

    def npm(self, name):
        versions = {}
        for v in AGES:
            manifest = {"name": name, "version": v}
            body = tgz({"package/package.json": json.dumps(manifest).encode()})
            route = f"/npm/{name}/-/{name}-{v}.tgz"
            self.files[route] = "application/octet-stream", body
            versions[v] = dict(manifest, dist={"tarball": self.url + route, "integrity": "sha512-" + base64.b64encode(hashlib.sha512(body).digest()).decode()})
        doc = {"name": name, "dist-tags": {"latest": "2.0.0"}, "versions": versions, "time": {v: stamp(h) for v, h in AGES.items()}}
        self.files["/npm/" + name] = "application/json", json.dumps(doc).encode()

    def pypi(self, name):
        files = []
        for v, h in AGES.items():
            body, file = wheel(name, v), f"{name.replace('-', '_')}-{v}-py3-none-any.whl"
            self.files["/pypi/files/" + file] = "application/octet-stream", body
            files.append({"filename": file, "url": f"{self.url}/pypi/files/{file}", "size": len(body), "upload-time": stamp(h), "hashes": {"sha256": hashlib.sha256(body).hexdigest()}})
        doc = {"meta": {"api-version": "1.4"}, "name": name, "files": files}
        self.files[f"/pypi/simple/{name}/"] = "application/vnd.pypi.simple.v1+json", json.dumps(doc).encode()

    def crate(self, name):
        lines = []
        for v, h in AGES.items():
            body = tgz({f"{name}-{v}/Cargo.toml": f'[package]\nname="{name}"\nversion="{v}"\n'.encode(), f"{name}-{v}/src/lib.rs": b""})
            self.files[f"/crates/dl/{name}/{v}/download"] = "application/octet-stream", body
            lines.append(json.dumps(dict(name=name, vers=v, deps=[], cksum=hashlib.sha256(body).hexdigest(), features={}, yanked=False, pubtime=stamp(h))))
        self.files[f"/crates/{name[:2]}/{name[2:4]}/{name}"] = "text/plain", ("\n".join(lines) + "\n").encode()
