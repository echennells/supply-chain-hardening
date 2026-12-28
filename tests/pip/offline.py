"""Measure real pip selection offline. Run only as described in README.md."""
import datetime
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import re
import runpy
from site import getsitepackages, getusersitepackages
import subprocess
import sys
import tempfile
import threading
import zipfile


def make_wheel(version):
    output = io.BytesIO()
    info = f"sch_example-{version}.dist-info/"
    with zipfile.ZipFile(output, "w") as wheel:
        wheel.writestr(info + "METADATA", f"Metadata-Version: 2.1\nName: sch-example\nVersion: {version}\n")
        wheel.writestr(info + "WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        wheel.writestr(info + "RECORD", "".join(info + f + ",,\n" for f in ("WHEEL", "METADATA", "RECORD")))
    return output.getvalue()


class Index(BaseHTTPRequestHandler):
    """Loopback only. The source-only link has no executable content."""
    def log_message(self, *args):
        pass

    def do_GET(self):
        server = self.server
        server.requests.append(self.path)
        if self.path in server.wheels:
            content = server.wheels[self.path]
            kind = "application/octet-stream"
        elif self.path in ("/simple/sch-example/", "/simple/sch-source/"):
            project = self.path.split("/")[2]
            files = []
            for link, days in server.times.items():
                name = link[1:]
                if not name.startswith(project.replace("-", "_")):
                    continue
                hashes = {}
                if link in server.wheels:
                    hashes["sha256"] = hashlib.sha256(server.wheels[link]).hexdigest()
                item = dict(filename=name, url=link, hashes=hashes)
                if server.timestamps:
                    stamp = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
                    item["upload-time"] = stamp.strftime("%Y-%m-%dT%H:%M:%SZ")
                files.append(item)
            kind = "application/vnd.pypi.simple.v1+json"
            if kind in self.headers.get("Accept", ""):
                content = json.dumps({"meta": {"api-version": "1.4"}, "name": project, "files": files}).encode()
            else:
                kind = "text/html"
                content = "".join('<a href="{url}">{filename}</a>\n'.format(**f) for f in files).encode()
        else:
            # Detect an attempted sdist fetch and stop before any build.
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


def select(server, env, project="sch-example", timestamps=True, *, lock=False, invalid_cutoff=False):
    server.requests.clear()
    server.timestamps = timestamps
    url = f"http://127.0.0.1:{server.server_port}/simple/"
    with tempfile.TemporaryDirectory() as target:
        output = Path(target) / "pylock.toml"
        args = ("lock", "--output", str(output)) if lock else ("install", "--no-compile", "--target", target)
        result = pip(env, *args, "--no-deps", "--no-cache-dir", "--disable-pip-version-check",
                     "--index-url", url, "--retries", "0", project)
        if invalid_cutoff:
            assert result.returncode == 2 and "uploaded-prior-to" in result.stderr
            assert not server.requests
            return "invalid cutoff"
        assert "/simple/" + project + "/" in server.requests, (result.returncode, result.stderr[-360:])
        if project == "sch-source":
            assert result.returncode != 0
            return "/sch_source-1.0.tar.gz" in server.requests
        if result.returncode:
            assert not timestamps and "upload-time" in result.stderr, result.stderr[-360:]
            return "refused"
        if lock:
            version, = re.findall(r'^version = "([^"]+)"$', output.read_text(), re.M)
            assert f"/sch_example-{version}-py3-none-any.whl" in server.requests
            return version
        metadata, = Path(target).glob("*.dist-info")
        return metadata.name.removeprefix("sch_example-").removesuffix(".dist-info")


def pip(env, *args):
    return subprocess.run(["python3", "-m", "pip", *args], env=env, capture_output=True,
                          text=True, timeout=35, stdin=subprocess.DEVNULL)


def startup_control(home, env, directory, python, name="sch_plan_test.pth"):
    # Only the disposable user site or the test venv. A Python process
    # running site initialization records one local marker and nothing else.
    assert directory.is_relative_to(home)
    directory.mkdir(parents=True, exist_ok=True)
    hook = directory / name
    marker = directory / "sch_plan_test.started"
    assert not marker.exists()
    with hook.open("x") as f:
        print(f"import pathlib; pathlib.Path({str(marker)!r}).touch()", file=f)
    subprocess.run([python, "-B", "-c", "pass"], env=env, check=True, timeout=10)
    assert marker.exists(), "startup marker control failed"
    marker.unlink()
    return hook, marker


PIP_ROWS = "pip native age gate", "pip source-build blocking"
# In front of a WEAK row's detail, at the end of a GAP row's.
NOTE = "Python's start files can change this: ([^;]*)"
START_FILES = re.compile(f"^{NOTE}; |; {NOTE}")
# In front of a row that would be OK without that variable.
SESSION = re.compile("^caller environment sets XDG_CONFIG_HOME, .*?; the installed tool: ")


def answer(rows, named=False):
    # Both pip rows, without the start files and the variable that they name.
    # Those lower an OK.
    return [("WEAK" if named and row["status"] == "OK" else row["status"], row["evidence"],
             SESSION.sub("", START_FILES.sub("", row["detail"]))) for row in map(rows.get, PIP_ROWS)]


def check_named(rows, name):
    for gate in PIP_ROWS:
        if gate == PIP_ROWS[1] and rows[gate]["status"] == "N/A":
            continue  # source builds are allowed, so no setting can be changed
        found = START_FILES.search(rows[gate]["detail"])
        assert found and name in (found[1] or found[2]) and rows[gate]["status"] != "OK", rows[gate]


def shared_site_control(home, env, run_sch):
    # Copy the fixture interpreter so the extra system site lives entirely
    # under the disposable home. Debian adds it only for a shared venv.
    with tempfile.TemporaryDirectory(dir=home) as tmp:
        base = Path(tmp) / "base"
        python = base / "bin/python3"
        python.parent.mkdir(parents=True)
        python.write_bytes(Path(sys.executable).read_bytes())
        python.chmod(0o755)
        lib = "python%d.%d" % sys.version_info[:2]
        stdlib = base / "lib" / lib
        stdlib.mkdir(parents=True)
        for item in (Path(sys.base_prefix) / "lib" / lib).iterdir():
            if item.name not in ("site-packages", "dist-packages", "__pycache__", "sitecustomize.py"):
                (stdlib / item.name).symlink_to(item)
        venv = Path(tmp) / "shared"
        exe = venv / "bin/python3"
        exe.parent.mkdir(parents=True)
        exe.symlink_to(python)
        cfg = venv / "pyvenv.cfg"
        child = dict(env, PATH=str(exe.parent) + ":/usr/bin:/bin", VIRTUAL_ENV=str(venv))
        cfg.write_text(f"home = {python.parent}\ninclude-system-site-packages = true\n")
        shared, project = stdlib / "site-packages", Path(tmp) / "project"
        shared.mkdir()
        (project / ".git").mkdir(parents=True)
        link = shared / "sch_plan_test_path.pth"
        link.write_text(f"{project}\n")
        for directory, name, named in ((project, "sitecustomize.py", link.name),
                                       (shared, "sitecustomize.py", "sitecustomize.py"),
                                       (shared, "sch_plan_test.pth", "sch_plan_test.pth")):
            hook, marker = startup_control(home, child, directory, exe, name)
            rows = run_sch("/opt/sch", home, child, "verify", "--json",
                           expect_exec=(str(exe), "pip", "--version"))
            assert not marker.exists()
            check_named(rows, named)
            if name == "sitecustomize.py":
                hook.unlink()
        cfg.write_text(f"home = {python.parent}\ninclude-system-site-packages = false\n")
        rows = run_sch("/opt/sch", home, child, "verify", "--json",
                       expect_exec=(str(exe), "pip", "--version"))
        assert hook.exists() and not marker.exists() and hook.name not in rows["pip native age gate"]["detail"]

        # A ._pth override beside the executable can restore site processing
        # even for the initial isolated query. Test the real interpreter first.
        hook.unlink()
        python.with_name("python3._pth").write_text(f"{stdlib}\n{hook.parent}\nimport site\n")
        (hook.parent / "sitecustomize.py").write_text(f"open({str(marker)!r}, 'ab').close()\n")
        subprocess.run([python, "-I", "-S", "-B", "-c", "pass"], env=env, check=True, timeout=10)
        assert marker.exists(), "adjacent search path control failed"
        marker.unlink()
        child = dict(env, PATH=str(python.parent) + ":/usr/bin:/bin")
        rows = run_sch("/opt/sch", home, child, "verify", "--json")
        assert not marker.exists() and "search paths" in rows["pip native age gate"]["detail"]


def experiment(label, mode, expected):
    if not __debug__ or os.getuid() != 1001 or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise SystemExit("use the unprivileged disposable offline container")
    assert "NoNewPrivs:\t1" in Path("/proc/self/status").read_text()
    home = Path("/home/lab")
    assert home == Path.cwd() == Path.home()
    run_sch = runpy.run_path("/tracing.py")["run_sch"]
    env = dict(HOME=str(home), PATH="/usr/local/bin:/usr/bin:/bin", USER="lab", LANG="C", SHELL="/bin/sh")
    if label == "debian13" and mode == "native":
        shared_site_control(home, env, run_sch)
    if expected != "native":
        # The caller supplies a previously checked wheel. No package download.
        venv = home / "test-python"
        subprocess.run([sys.executable, "-I", "-B", "-m", "venv", "--without-pip", str(venv)], check=True, env=env)
        site, = (venv / "lib").glob("python*/site-packages")
        with zipfile.ZipFile("/pip.whl") as wheel:
            wheel.extractall(site)
        env.update(PATH=str(venv / "bin") + ":" + env["PATH"], VIRTUAL_ENV=str(venv))
    config = home / ".config"
    if mode == "xdg":
        config = home / "other"
        env["XDG_CONFIG_HOME"] = str(config)
    path = config / "pip/pip.conf"
    assert not path.exists()
    version = pip(env, "--version").stdout.split()[1]
    assert expected == "native" or version == expected
    supports = int(version.split(".")[0]) >= 26
    result = dict(image=label, mode=mode, version=version, package=expected)
    opts = ["--home-only", "--release-age-hours=168", "--block-source-builds"]

    def verify(session, *, expect_install_override=False):
        rows = run_sch("/opt/sch", home, session, "verify", "--json", "--release-age-hours=168")
        if expect_install_override:
            assert rows["pip source-build blocking"]["evidence"] == "PARSED"
            if supports:
                assert "pip install cutoff" in rows["pip native age gate"]["detail"]
        if session.get("PIP_ONLY_BINARY") == ":none:":
            assert rows["pip source-build blocking"]["evidence"] == "STATIC"
        if session.get("PIP_UPLOADED_PRIOR_TO") == "P7D":
            if rows["pip native age gate"]["status"] == "OK":
                assert rows["pip native age gate"]["evidence"] == "STATIC"
            result["rolling_reason"] = rows["pip native age gate"]["detail"]
        if "evidence" not in result:
            result["evidence"] = rows["pip native age gate"]["evidence"]
        return [rows["pip " + n]["status"] for n in ("native age gate", "source-build blocking")]

    with HTTPServer(("127.0.0.1", 0), Index) as server:
        server.requests, server.wheels, server.times = [], {}, {"/sch_source-1.0.tar.gz": 10}
        for v, days in [("1.0", 10), ("2.0", 1)]:
            link = f"/sch_example-{v}-py3-none-any.whl"
            server.times[link] = days
            server.wheels[link] = make_wheel(v)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        assert select(server, env) == "2.0"
        assert select(server, env, "sch-source")
        # Discovery can find the system interpreter before the active venv.
        controls = [startup_control(home, env, Path(getusersitepackages()), sys.executable)]
        if expected != "native":
            controls.append(startup_control(home, env, site, venv / "bin/python3"))
        run_sch("/opt/sch", home, env, "preflight", *opts)
        run_sch("/opt/sch", home, env, "apply", *opts)
        installed = path.read_bytes()
        # pip 26.0 stops at a wait in days, every other pip takes or ignores it.
        wait, = re.findall(rb"(?m)^uploaded-prior-to = (.+)$", installed)
        dated = version.startswith("26.0") or sys.version_info[:2] == (3, 9)
        assert re.fullmatch(rb"\d{4}-\d\d-\d\dT00:00:00Z" if dated else rb"P7D", wait), wait
        run_sch("/opt/sch", home, env, "apply", *opts)
        assert installed == path.read_bytes()
        # Select the system interpreter even in the wheel layout. The
        # caller opted out of the user site where the first hook lives.
        system = dict(env, PATH="/usr/bin:/bin", PYTHONNOUSERSITE="1")
        system.pop("VIRTUAL_ENV", None)
        run_sch("/opt/sch", home, system, "verify", "--json",
                expect_exec=("/usr/bin/python3", "pip", "--version"))
        # Each start file runs with every ordinary python3 -m pip. pip answers
        # verify without them, and the rows name them.
        named = [run_sch("/opt/sch", home, env, "verify", "--json")]
        for hook, marker in controls:
            assert hook.is_file() and not marker.exists(), "unexpected Python startup marker"
            hook.unlink()
        if expected != "native":
            # A distribution may process additional venv-local sites.
            # Test each independently so one hook cannot mask a missed site.
            for extra in dict.fromkeys(map(Path, getsitepackages([str(venv)]))):
                if extra == site:
                    continue
                assert venv in extra.parents
                hook, marker = startup_control(home, env, extra, venv / "bin/python3")
                named.append(run_sch("/opt/sch", home, env, "verify", "--json"))
                assert not marker.exists(), "unexpected venv startup marker"
                hook.unlink()
        clean = run_sch("/opt/sch", home, env, "verify", "--json")
        assert all(row[1] == "PARSED" for row in answer(clean)), answer(clean)
        # A date needs a new apply some day. The wait itself does not. Another
        # pip on PATH and a folder that a variable names limit both to WEAK.
        detail = clean["pip native age gate"]["detail"]
        limited = "may select a different installation" in detail or SESSION.match(detail)
        assert bool(SESSION.match(detail)) <= (mode == "xdg")
        age = "GAP" if not supports else "WEAK" if dated or limited else "OK"
        for rows in named:
            check_named(rows, "sch_plan_test.pth")
            assert answer(rows) == answer(clean, named=True)
        result["grades"] = verify(env)
        assert verify(env) == result["grades"]
        result["chosen"] = select(server, env)
        result["without_time"] = select(server, env, timestamps=False)
        result["source_request"] = select(server, env, "sch-source")
        empty = dict(env, PIP_ONLY_BINARY="")
        assert verify(empty) == result["grades"]
        assert not select(server, empty, "sch-source")
        # Resetting no-binary leaves only-binary in force. Resetting both
        # or actively requiring sources permits the source-only request.
        for values, allowed in [
            (dict(PIP_NO_BINARY=":none:"), False),
            (dict(PIP_NO_BINARY=":all:"), True),
            (dict(PIP_ONLY_BINARY=":none:", PIP_NO_BINARY=":none:"), True),
        ]:
            session = dict(env, **values)
            assert verify(session)[1] == ("GAP" if allowed else "WEAK")
            assert select(server, session, "sch-source") == allowed
        # Change only the command's setting and confirm sch sees it.
        recent = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=6)
        cutoff = recent.strftime("%Y-%m-%dT%H:%M:%SZ")
        if supports:
            # The install-only binary restriction does not apply to lock.
            assert select(server, env, lock=True) == "1.0"
            assert select(server, env, "sch-source", lock=True)
            relaxed_lock = installed + f"\n[lock]\nuploaded-prior-to = {cutoff}\n".encode()
            path.write_bytes(relaxed_lock)
            assert select(server, env, lock=True) == "2.0"
            assert select(server, env) == "1.0"
            assert verify(env) == ["GAP", "WEAK"]
            wait, = re.findall(rb"(?m)^uploaded-prior-to = (.+)$", installed)
            literal = b"\n[:env:]\nuploaded-prior-to = " + wait + b"\n"
            path.write_bytes(relaxed_lock + literal.replace(b"[:env:]", b"[ :env:]"))
            assert select(server, env, lock=True) == "2.0"
            assert verify(env) == ["GAP", "WEAK"]
            path.write_bytes(relaxed_lock + literal)
            assert select(server, env, lock=True) == "1.0"
            assert verify(env) == result["grades"]
            cleared = dict(env, PIP_UPLOADED_PRIOR_TO="")
            assert select(server, cleared, lock=True) == "2.0"
            assert verify(cleared) == ["GAP", "WEAK"]
            path.write_bytes(installed)
        section = f"\nuploaded-prior-to = {cutoff}\nonly-binary = :none:".encode()
        assert installed.count(b"\nonly-binary = :all:") == 1
        path.write_bytes(installed.replace(b"\nonly-binary = :all:", section))
        result["override"] = verify(env)
        result["override_chosen"] = select(server, env)
        result["override_source"] = select(server, env, "sch-source")
        # pip can report a literal [:env:] section even when its caller
        # supplied no PIP_* variables. Check the chosen wheel as well.
        reset = dict(env, PIP_NO_BINARY=":none:")
        path.write_bytes(installed + b"\n[:env:]\nonly-binary = sch-example\n")
        for current in (env, reset):
            assert select(server, current) == result["chosen"]
            assert not select(server, current, "sch-source")
            assert verify(current)[1] == "WEAK"
        path.write_bytes(installed + b"\n[:env:]\nonly-binary = :none:\n")
        assert select(server, reset, "sch-source")
        assert verify(reset)[1] == "GAP"
        path.write_bytes(installed)
        relaxed = dict(env, PIP_UPLOADED_PRIOR_TO=cutoff, PIP_ONLY_BINARY=":none:")
        result["session"] = verify(relaxed)
        assert select(server, relaxed) == "2.0" and select(server, relaxed, "sch-source")
        if tuple(map(int, version.split(".")[:2])) >= (26, 1):
            relative, count = re.subn(rb"(?m)^uploaded-prior-to = [^\n]+", b"uploaded-prior-to = P7D", installed)
            assert count == 1
            path.write_bytes(relative)
            assert select(server, reset) == "1.0"
            base = verify(env)
            assert base[0] in ("OK", "WEAK") and verify(reset) == base
            path.write_bytes(relative + f"\n[:env:]\nuploaded-prior-to = {cutoff}\n".encode())
            assert select(server, reset) == "2.0"
            assert verify(reset)[0] == "GAP"
            # Command cutoffs are parsed before a later override. Only the
            # two-digit hour is usable. Test both the file and the session.
            for lock, session in [(False, env), (True, dict(env, PIP_UPLOADED_PRIOR_TO="P7D"))]:
                config = relative + b"\n[lock]\n" if lock else relative
                config += b"\nuploaded-prior-to = 2020-01-01T01:00:00+00:00\n"
                if not lock:
                    config += b"\n[:env:]\nuploaded-prior-to = P7D\n"
                path.write_bytes(config)
                assert select(server, session, lock=lock) == "1.0"
                assert verify(session)[0] == base[0]
                path.write_bytes(config.replace(b"T01:", b"T1:"))
                assert select(server, session, lock=lock, invalid_cutoff=True) == "invalid cutoff"
                assert verify(session)[0] == "WEAK"
            # pip normalizes the part after PIP_ in environment order.
            # Either spelling can win. A malformed alias must never hide
            # the other spelling's zero wait, even when pip rejects it.
            path.write_bytes(relative)
            bad_hour = "2020-01-01T1:00:00+00:00"
            upper, lower = "PIP_UPLOADED_PRIOR_TO", "PIP_uploaded_prior_to"
            for first, last in [(upper, lower), (lower, upper)]:
                relaxed = dict(env, **{first: bad_hour, last: "P0D"})
                rejected = dict(env, **{first: "P0D", last: bad_hour})
                assert select(server, relaxed) == "2.0"
                assert select(server, rejected, invalid_cutoff=True) == "invalid cutoff"
                assert verify(relaxed)[0] == verify(rejected)[0] == "GAP"
            # Make the underlying file disagree with the session. Otherwise
            # either setting selects the old wheel and this proves nothing.
            contrary, count = re.subn(rb"(?m)^uploaded-prior-to = [^\n]+", b"uploaded-prior-to = " + cutoff.encode(), installed)
            assert count == 1
            path.write_bytes(contrary)
            result["rolling_control"] = select(server, env)
            assert result["rolling_control"] == "2.0"
            rolling = dict(env, PIP_UPLOADED_PRIOR_TO="P7D")
            result["rolling"] = verify(rolling)
            result["rolling_chosen"] = select(server, rolling)
            assert result["rolling_chosen"] == "1.0"
            path.write_bytes(installed)
            assert result["rolling"][1] == "WEAK"
            # A separate pip launcher or redirected configuration can
            # limit confidence even when this module selected correctly.
            if expected == "native" and mode == "native":
                assert result["rolling"][0] == "OK"
            else:
                assert result["rolling"][0] in ("OK", "WEAK")
        if expected != "native":
            # A config command can be limited to the user file even when
            # install reads a different policy from the active environment.
            site_conf = venv / "pip.conf"
            assert not site_conf.exists()
            site_conf.write_bytes(b"[install]" + section + b"\n[config]\nuser = true\n")

            def check_partial_listing(section_name):
                expected_date, = re.findall(rb"(?m)^uploaded-prior-to = ([^\n]+)", installed)
                listing = pip(env, "config", "list")
                assert listing.returncode == 0
                lines = listing.stdout.splitlines()
                assert f"global.uploaded-prior-to='{expected_date.decode()}'" in lines
                assert f"{section_name}.only-binary=':all:'" in lines
                assert cutoff not in listing.stdout and "install.only-binary=':none:'" not in lines

            check_partial_listing("install")
            assert select(server, env) == "2.0" and select(server, env, "sch-source")
            assert verify(env, expect_install_override=True) == ["GAP", "GAP"]
            # Reverse the two layers. An isolated listing can still
            # omit user settings even after the scope flags are cleared.
            # Put the site rule under global. A site install rule would
            # win over the user install rule and invalidate this control.
            assert installed.count(b"\n[install]\n") == 1
            site_defaults = installed.replace(b"\n[install]\n", b"\n")
            site_conf.write_bytes(site_defaults + b"\n[config]\nisolated = true\n")
            path.write_bytes(b"[install]" + section + b"\n")
            check_partial_listing("global")
            assert select(server, env) == "2.0" and select(server, env, "sch-source")
            assert verify(env, expect_install_override=True) == ["GAP", "GAP"]
            site_conf.unlink()
            path.write_bytes(installed)
            assert verify(env) == result["grades"]
        # Only synthetic data. The reference query demonstrates that
        # pip would copy a private setting into its configured log.
        log = home / "query.log"
        assert not log.exists()
        path.write_bytes(installed + f"\n[config]\nlog = {log}\n[fixture]\nmarker = PRIVATE_TEST\n".encode())
        reference = pip(env, "config", "list")
        assert reference.returncode == 0 and "PRIVATE_TEST" in log.read_text()
        log.unlink()
        assert verify(env) == result["grades"] and not log.exists()
        path.write_bytes(installed)
        server.shutdown()
    run_sch("/opt/sch", home, env, "remove", "--home-only")
    assert not path.exists()
    print(json.dumps(result), flush=True)
    assert result["chosen"] == ("1.0" if supports else "2.0")
    assert result["without_time"] == ("refused" if supports else "2.0")
    assert not result["source_request"] and result["override_source"]
    assert result["override_chosen"] == "2.0"
    assert result["grades"] == [age, "WEAK"]
    if supports:
        assert result["evidence"] == "PARSED"
    for override in ("override", "session"):
        assert result[override] == ["GAP", "GAP"]


if __name__ == "__main__":
    experiment(*sys.argv[1:])
