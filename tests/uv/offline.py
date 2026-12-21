"""Compare sch's age check with uv pip compile in a disposable Linux image."""
from http.server import HTTPServer
import datetime
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import threading


def run(env, *args, exits=(0,)):
    p = subprocess.run(args, env=env, capture_output=True, text=True, timeout=20)
    assert p.returncode in exits, (args[0], p.returncode, p.stderr[-400:])
    return p


def settings(env, *command):
    out = run(env, "uv", "--offline", "--no-cache", "--show-settings", *command).stdout
    assert "index_strategy: FirstIndex," in out and "no_build: All," in out
    match = re.search(r"exclude_newer: ExcludeNewer \{\s+global: Some\(\s+"
                      r"(?:Absolute\(|Relative\(\s+ExcludeNewerSpan\()\s+([^,]+),", out)
    assert match, "unrecognized uv cutoff"
    return match[1]


def observe(server, env, case, lock_cutoff, pip_cutoff):
    assert settings(env, "lock") == lock_cutoff
    assert settings(env, "pip", "compile", "input.in") == pip_cutoff
    # Record both verifier exits before resolving, in the same shell environment.
    rows, exits = [], []
    for flags in ([], ["--fail-on=config"]):
        p = run(env, "/opt/sch", "verify", "--json", *flags, exits=(0, 1))
        report = json.loads(p.stdout)
        age, = [r for r in report["rows"] if r["protection"] == "uv age gate"]
        build, = [r for r in report["rows"] if r["protection"] == "uv sdist builds blocked"]
        assert build["status"] == "WEAK" and build["evidence"] == "PRESENT"
        other = [r["protection"] for r in report["rows"] if r != age and r["status"] == "GAP"]
        assert not other, ("unrelated GAP", other)
        rows.append(age)
        exits.append(p.returncode)
    assert rows[0] == rows[1] and rows[0]["evidence"] == "PRESENT"

    server.requests.clear()
    url = f"http://127.0.0.1:{server.server_port}/simple/"
    result = run(env, "uv", "--no-cache", "--no-python-downloads", "pip", "compile",
                 "--index-url", url, "--no-deps", "input.in")
    assert "/simple/sch-example/" in server.requests, "resolution missed the index"
    version, = re.findall(r"^sch-example==([0-9.]+)$", result.stdout, re.M)
    print(json.dumps(dict(case=case, version=version, grade=age["status"],
                          evidence=age["evidence"], exits=exits)), flush=True)
    return version, age, exits


def experiment():
    assert os.geteuid() != 0, "requires an unprivileged account"
    home = Path("/home/lab")
    assert Path.home() == home and not any(home.iterdir())
    files = [p for p in (Path("/etc/uv/uv.toml"), Path("/etc/xdg/uv/uv.toml")) if p.exists()]
    system, = files
    assert system.stat().st_uid == 0 and system.read_text() == '[pip]\nexclude-newer="0 hours"\n'
    env = dict(HOME=str(home), PATH="/opt/bin:" + str(Path(sys.executable).parent) + ":/usr/bin:/bin",
               LANG="C")
    version = run(env, "uv", "--version").stdout.split()[1]
    assert version == "0.13.15", version
    print(f"uv {version} with {system}", flush=True)
    fixture = runpy.run_path(str(Path(__file__).resolve().parents[1] / "pip" / "offline.py"))
    with HTTPServer(("127.0.0.1", 0), fixture["Index"]) as server:
        server.requests, server.wheels, server.times, server.timestamps = [], {}, {}, True
        for number, days in (("1.0", 10), ("2.0", 1)):
            key = f"/sch_example-{number}-py3-none-any.whl"
            server.wheels[key] = fixture["make_wheel"](number)
            server.times[key] = days
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as project:
                os.chdir(project)
                Path("input.in").write_text("sch-example\n")
                Path("pyproject.toml").write_text(
                    '[project]\nname="example"\nversion="0"\nrequires-python=">=3.12"\n')
                before = datetime.datetime.now(datetime.timezone.utc)
                for _ in range(2):
                    run(env, "/opt/sch", "apply", "--home-only")
                text = (home / ".config/uv/uv.toml").read_text()
                cutoff, = re.findall(r'^exclude-newer = "([^"]+)"$', text, re.M)
                start = datetime.datetime.fromisoformat(cutoff.replace("Z", "+00:00"))
                now = datetime.datetime.now(datetime.timezone.utc)
                assert before - datetime.timedelta(hours=72) < start <= now - datetime.timedelta(hours=48)
                inherited = observe(server, env, "inherited", cutoff, "0s")
                disabled = observe(server, dict(env, UV_NO_SYSTEM_CONFIG="1"),
                                   "system disabled", cutoff, cutoff)
                override = observe(server, dict(env, UV_EXCLUDE_NEWER="48 hours"),
                                   "session cutoff", "48h", "48h")
                # This variable cannot cancel a file's no-build restriction.
                false_build = observe(server, dict(env, UV_NO_SYSTEM_CONFIG="1", UV_NO_BUILD="false"),
                                      "file still blocks builds", cutoff, cutoff)
                os.chdir(home)
        finally:
            server.shutdown()

    for choice, row, exits in (disabled, override, false_build):
        assert choice == "1.0" and row["status"] == "WEAK" and exits == [0, 0]
    choice, row, exits = inherited
    assert choice == "2.0", "the command override did not select the young release"
    assert row["status"] == "GAP" and "[pip]" in row["detail"] and exits == [1, 1], row
    assert str(system) in row["detail"]


if __name__ == "__main__":
    if not __debug__:
        sys.exit("requires Python assertions")
    experiment()
