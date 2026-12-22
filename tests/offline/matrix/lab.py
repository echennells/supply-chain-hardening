"""Shared controls for disposable container tests. Never import on a deployed host."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import threading

HOME = Path("/home/lab")
if (os.geteuid() != 1001 or Path.home() != HOME or Path.cwd() != HOME or
        os.listdir("/sys/class/net") != ["lo"] or not __debug__):
    raise SystemExit("requires isolated, unprivileged Linux runner with assertions enabled")


def run(args, env, cwd=HOME, exits=(0,)):
    p = subprocess.run(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, text=True,
                       capture_output=True, timeout=75)
    if p.returncode not in exits:
        raise RuntimeError(f"{args[0]} exit {p.returncode}: {(p.stdout+p.stderr)[-650:]}")
    return p


def apply(env):
    run(["/opt/sch", "apply", "--home-only", "--release-age-hours=71"], env)


def grade(env, name):
    report = run(["/opt/sch", "verify", "--json"], env, exits=(0, 1))
    row, = [r for r in json.loads(report.stdout)["rows"] if r["protection"] == name]
    return row["status"]


def check_version(args, env, expected):
    version = run(args, env).stdout.strip()
    assert version == expected, (version, expected)


def stamp(hours):
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def registry(lookup):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self, head=False):
            path = self.path.split("?")[0]
            requests.append(path)
            result = lookup(path, url)
            if result is None:
                self.send_error(404)
                return
            kind, data = result
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Type", kind)
            self.end_headers()
            if not head:
                self.wfile.write(data)

        def do_HEAD(self):
            self.do_GET(True)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        url = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield url, requests
        finally:
            server.shutdown()
            thread.join()


def compare(tool, version, dated, undated, frozen, hook, status):
    observed = [tool, version, dated, undated, frozen, hook, status]
    outcomes = Path("/suite/outcomes.txt").read_text().splitlines()
    expected, = [line.split() for line in outcomes if line.split()[:2] == [tool, version]]
    assert observed == expected, (observed, expected)
    print("PASS", *observed)
