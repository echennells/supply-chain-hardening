"""Compare sch's age check with uv pip compile using two synthetic releases."""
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
    assert p.returncode in exits, (Path(args[0]).name, p.returncode)
    return p


def settings(env, *command):
    out = run(env, "uv", "--offline", "--no-cache", "--show-settings", *command).stdout
    assert "index_strategy: FirstIndex," in out and "no_build: All," in out
    match = re.search(r"exclude_newer: ExcludeNewer \{\s+global: Some\(\s+"
                      r"(?:Absolute\(|Relative\(\s+ExcludeNewerSpan\()\s+([^,]+),", out)
    assert match, "unrecognized uv cutoff"
    return match[1]


def background_gaps(sch, env, gaps, age, exits):
    # JSON omits gap classes. Cross-check both exits against the CLI footer.
    out = run(env, sch, "verify", exits=(0, 1))
    count = len(gaps) + int(age["status"] == "GAP")
    if count:
        match = re.search(r"(\d+) configuration gap\(s\), (\d+) toolchain gap\(s\)", out.stdout)
        assert match, "missing gap counts"
        config, tools = map(int, match.groups())
        assert config + tools == count
    else:
        assert "RESULT: no gaps." in out.stdout
        config, tools = 0, 0
    assert exits == [int(count > 0), int(config > 0)] and out.returncode == exits[0]
    return gaps, config - int(age["status"] == "GAP"), tools


def observe(server, sch, env, case, lock_cutoff, pip_cutoff, *, native=False):
    assert settings(env, "lock") == lock_cutoff
    assert settings(env, "pip", "compile", "input.in") == pip_cutoff
    # Record both verifier exits before resolving, in the same shell environment.
    rows, exits, background = [], [], []
    for flags in ([], ["--fail-on=config"]):
        p = run(env, sch, "verify", "--json", *flags, exits=(0, 1))
        report = json.loads(p.stdout)
        age, = [r for r in report["rows"] if r["protection"] == "uv age gate"]
        build, = [r for r in report["rows"] if r["protection"] == "uv sdist builds blocked"]
        assert build["status"] == "WEAK" and build["evidence"] == "PRESENT"
        other = sorted((r["protection"], r["evidence"]) for r in report["rows"]
                       if r != age and r["status"] == "GAP")
        assert native or not other, "unrelated GAP in the isolated Linux fixture"
        assert not any(name.startswith("uv ") for name, _ in other), "extra uv GAP"
        background.append(other)
        rows.append(age)
        exits.append(p.returncode)
    assert rows[0] == rows[1] and rows[0]["evidence"] == "PRESENT"

    assert background[0] == background[1]
    baseline = background_gaps(sch, env, background[0], age, exits) if native else None
    server.requests.clear()
    url = f"http://127.0.0.1:{server.server_port}/simple/"
    result = run(env, "uv", "--no-cache", "--no-python-downloads", "pip", "compile",
                 "--python", sys.executable, "--index-url", url, "--no-deps", "input.in")
    assert "/simple/sch-example/" in server.requests, "resolution missed the index"
    version, = re.findall(r"^sch-example==([0-9.]+)$", result.stdout, re.M)
    print(json.dumps(dict(case=case, version=version, grade=age["status"],
                          evidence=age["evidence"], exits=exits)), flush=True)
    return (version, age, exits, baseline) if native else (version, age, exits)


def linux():
    assert os.geteuid() != 0, "requires an unprivileged account"
    home = Path("/home/lab")
    assert Path.home() == home and not any(home.iterdir())
    files = [p for p in (Path("/etc/uv/uv.toml"), Path("/etc/xdg/uv/uv.toml")) if p.exists()]
    system, = files
    assert system.stat().st_uid == 0 and system.read_text() == '[pip]\nexclude-newer="0 hours"\n'
    env = dict(HOME=str(home), PATH="/opt/bin:" + str(Path(sys.executable).parent) + ":/usr/bin:/bin",
               LANG="C")
    experiment("/opt/sch", home, env, system)


def experiment(sch, home, env, system):
    version = run(env, "uv", "--version").stdout.split()[1]
    assert version == "0.13.15", version
    print(f"uv {version} with {system or 'user file only'}", flush=True)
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
                run(env, sch, "apply", "--home-only")
                assert "no-build" not in re.sub(r"(?m)^#.*$", "", (home / ".config/uv/uv.toml").read_text())
                for option in ("--fixed-cutoff", "--home-only", "--home-only"):
                    run(env, sch, "apply", "--home-only", "--block-source-builds", option)
                    text = (home / ".config/uv/uv.toml").read_text()
                    assert re.findall(r"(?m)^no-build = true$", text)
                    cutoff, = re.findall(r'^exclude-newer = "([^"]+)"$', text, re.M)
                    if option == "--fixed-cutoff":
                        start = datetime.datetime.fromisoformat(cutoff.replace("Z", "+00:00"))
                        now = datetime.datetime.now(datetime.timezone.utc)
                        assert before - datetime.timedelta(hours=72) < start <= now - datetime.timedelta(hours=48)
                        assert settings(env, "lock") == cutoff
                # This uv takes the wait itself, and shows it in its own form.
                assert cutoff == "48 hours"
                cutoff = "48h"
                if system is None:
                    protected = observe(server, sch, env, "user cutoff", cutoff, cutoff, native=True)
                    relaxed = observe(server, sch, dict(env, UV_EXCLUDE_NEWER="0 hours"),
                                      "session override", "0s", "0s", native=True)
                    assert protected[0] == "1.0" and protected[1]["status"] == "WEAK"
                    assert relaxed[0] == "2.0" and relaxed[1]["status"] == "GAP" and relaxed[2] == [1, 1]
                    assert protected[3] == relaxed[3], "background GAPs or classes changed"
                    print("Stable background GAPs:", len(protected[3][0]), flush=True)
                    os.chdir(home)
                    return
                inherited = observe(server, sch, env, "inherited", cutoff, "0s")
                disabled = observe(server, sch, dict(env, UV_NO_SYSTEM_CONFIG="1"),
                                   "system disabled", cutoff, cutoff)
                override = observe(server, sch, dict(env, UV_EXCLUDE_NEWER="48 hours"),
                                   "session cutoff", "48h", "48h")
                # This variable cannot cancel a file's no-build restriction.
                false_build = observe(server, sch, dict(env, UV_NO_SYSTEM_CONFIG="1", UV_NO_BUILD="false"),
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
    if len(sys.argv) == 1:
        linux()
    else:
        # The verifier also searches trusted system directories on native runners.
        _, sch_path, tool_dir = sys.argv
        if os.geteuid() == 0:
            raise SystemExit("requires an unprivileged account")
        with tempfile.TemporaryDirectory(dir=Path.home().resolve()) as tmp:
            home = Path(tmp).resolve()
            old = Path.cwd()
            try:
                experiment(str(Path(sch_path).resolve()), home,
                           dict(HOME=str(home), PATH=str(Path(tool_dir).resolve()),
                                UV_NO_SYSTEM_CONFIG="1", LANG="C"), None)
            finally:
                os.chdir(old)
