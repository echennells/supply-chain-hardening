"""Shared controls for disposable container tests. Never import on a deployed host."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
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


def apply(env, hours=71, *options):
    run(["/opt/sch", "apply", "--home-only", f"--release-age-hours={hours}", *options], env)


# Distinguish a 71 hour cutoff from three whole days. No exact timestamp ties.
BOUNDARY = {"1.0.0": 120, "1.0.5": 80, "1.0.9": 71.5, "1.1.0": 60, "2.0.0": 24}
HOURS = (48, 71, 72, 73)


def check_wait(tool, version, results, enabled, whole_days):
    expected = ["1.1.0", "1.0.5" if whole_days else "1.0.9", "1.0.5",
                "1.0.0" if whole_days else "1.0.5"]
    if not enabled:
        expected = ["2.0.0"] * len(HOURS)
    assert results == expected, (tool, version, results, expected)
    print("WAIT", tool, version, *results)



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
    errors = []

    class Server(ThreadingHTTPServer):
        daemon_threads = False

        def handle_error(self, request, client_address):
            errors.append(sys.exc_info()[1])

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
            try:
                self.end_headers()
                if not head:
                    self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                # A resolver can abandon a speculative archive request after
                # rejecting a lock. The caller checks the actual install.
                print("Client cancelled response", path)

        def do_HEAD(self):
            self.do_GET(True)

    with Server(("127.0.0.1", 0), Handler) as server:
        url = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield url, requests
        finally:
            server.shutdown()
            thread.join()
    if errors:
        raise RuntimeError("fixture server failed") from errors[0]


def compare(tool, version, dated, undated, frozen, hook, status, partial, project="-"):
    observed = [tool, version, dated, undated, frozen, hook, status, partial, project]
    outcomes = Path("/suite/outcomes.txt").read_text().splitlines()
    expected, = [line.split() for line in outcomes if line.split()[:2] == [tool, version]]
    assert observed == expected, (observed, expected)
    print("PASS", *observed)
