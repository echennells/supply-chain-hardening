"""Run inside a disposable Linux container with networking disabled. See README."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile


def snapshot(home):
    result = {}
    for path in [home, *home.rglob("*")]:
        st = path.lstat()
        content = hashlib.sha256(path.read_bytes()).digest() if stat.S_ISREG(st.st_mode) else None
        result[path] = (st.st_mode, st.st_uid, st.st_gid, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, content)
    return result


def run_sch(binary, home, env, *args, kept=False, expect_exec=None):
    # Trace before running any reference command. Also catch temporary writes
    # that would disappear before the final snapshot.
    read_only = args[0] in ("preflight", "verify")
    before = snapshot(home) if read_only else None
    with tempfile.TemporaryDirectory() as logs:
        cmd = ["strace", "-qq", "-ff", "-s", "512", "-e", "trace=%file,%process,connect",
               "-o", logs + "/trace", binary, *args]
        result = subprocess.run(cmd, cwd=home, env=env, capture_output=True, timeout=50)
        assert result.returncode in ((0, 1) if args[0] == "verify" else (0,)), (args, result.returncode)
        note = b"left as it is: it holds sch's audit settings"
        assert (note in result.stdout + result.stderr) == kept, args
        lines = [line for f in Path(logs).glob("trace.*") for line in f.read_text().splitlines()]
        # Check attempted connections before dropping failed syscalls.
        # Local Unix sockets used by the OS are outside this check.
        for line in lines:
            if line.startswith("connect("):
                assert "sa_family=AF_UNIX" in line, "unexpected internet connection attempt"
        launches = [line for line in lines if line.startswith(("execve(", "execveat("))]
        assert any(line.startswith(f'execve("{binary}",') for line in launches)
        if expect_exec:
            # The program and its last arguments. All are fixed ASCII.
            call, end = f'execve("{expect_exec[0]}", ', json.dumps(expect_exec[1:])[1:] + ","
            assert any(line.startswith(call) and end in line and line.endswith("= 0") for line in launches), \
                "expected command was never launched"
        for line in launches:
            # sch starts no Python with its start files.
            assert not re.match(r'execve\("[^"]*/python[.0-9]*"', line) or '"-I", "-S", "-B", "-c"' in line, args
            assert not re.search(r'"/[^"]*/(?:composer(?:\.phar)?|php[.0-9]*|sudo)"', line), args
        assert b"PRIVATE_TEST" not in result.stdout + result.stderr
        if read_only:
            assert before == snapshot(home), args
            for line in lines:
                if " = -1 " in line or '"/dev/null"' in line:
                    continue
                assert not re.search(r'^(?:open(?:at2?)?\(.*O_(?:WRONLY|RDWR|CREAT|APPEND|TRUNC)|'
                                     r'(?:creat|rename\w*|mkdir\w*|unlink\w*|symlink\w*|link\w*|truncate|rmdir)\()', line), args
    if args[0] == "verify":
        return {r["protection"]: r for r in json.loads(result.stdout)["rows"]}
    return result.stdout + result.stderr


def plugin(archive, data, allowed):
    """Load a harmless path plugin under explicit approval or the applied policy."""
    with tempfile.TemporaryDirectory() as root:
        work = Path(root)
        marker = work / "activated"
        env = dict(HOME=root, COMPOSER_HOME=str(work / "global"), PATH="/usr/bin:/bin",
                   COMPOSER_DISABLE_NETWORK="1", FIXTURE_MARKER=str(marker))
        (work / "global").mkdir()
        config = json.loads(data)
        assert config["config"]["allow-plugins"] == {}
        if allowed:
            config["config"]["allow-plugins"] = {"fixture/plugin": True}
        (work / "global/config.json").write_text(json.dumps(config))
        (work / "plugin").mkdir()
        package = {"name": "fixture/plugin", "version": "1.0.0", "time": "2020-01-01",
                   "type": "composer-plugin", "require": {"composer-plugin-api": "^2.0"},
                   "autoload": {"classmap": ["Marker.php"]}, "extra": {"class": "FixtureMarker"}}
        (work / "plugin/composer.json").write_text(json.dumps(package))
        (work / "plugin/Marker.php").write_text(r"""<?php
use Composer\Composer;
use Composer\IO\IOInterface;
use Composer\Plugin\PluginInterface;
class FixtureMarker implements PluginInterface {
    public function activate(Composer $composer, IOInterface $io) { touch(getenv("FIXTURE_MARKER")); }
    public function deactivate(Composer $composer, IOInterface $io) {}
    public function uninstall(Composer $composer, IOInterface $io) {}
}
""")
        project = {"require": {"fixture/plugin": "1.0.0"},
                   "repositories": [{"type": "path", "url": "plugin"}, {"packagist.org": False}]}
        (work / "composer.json").write_text(json.dumps(project))
        p = subprocess.run(["/usr/bin/php", archive, "--no-interaction", "--no-scripts", "update"],
                           env=env, cwd=work, capture_output=True, timeout=25)
        if allowed:
            assert p.returncode == 0 and marker.exists(), p.stderr[-700:]
        else:
            assert not marker.exists() and p.returncode != 0, p.stderr[-700:]
            assert b"fixture/plugin" in p.stderr and b"allow-plugins" in p.stderr, p.stderr[-700:]


def resolve(archive, data, abandoned, skip, boundary=False):
    # Separate reference home. No credentials, repositories, executable
    # dependencies or installers. Only the synthetic pre-update marker runs.
    with tempfile.TemporaryDirectory() as root:
        work = Path(root)
        env = dict(HOME=root, PATH="/usr/bin:/bin", COMPOSER_DISABLE_NETWORK="1",
                   COMPOSER_HOME=str(work / "global"), COMPOSER_SKIP_SCRIPTS=skip)
        (work / "global").mkdir()
        (work / "global/config.json").write_bytes(data)
        now = datetime.datetime.now(datetime.timezone.utc)
        packages = []
        ages = ([("1.2.0", 24), ("1.1.0", 60), ("1.0.9", 71.5), ("1.0.5", 80), ("1.0.0", 120)]
                if boundary else [("1.2.0", 24), ("1.1.0", 96), ("1.0.0", 240)])
        for version, hours in ages:
            packages.append(dict(name="fixture/library", version=version, type="metapackage",
                                 abandoned=abandoned and hours == 24,
                                 time=(now - datetime.timedelta(hours=hours)).isoformat()))
        project = {"require": {"fixture/library": "*"},
                   "repositories": [{"type": "package", "package": packages}, {"packagist.org": False}],
                   "scripts": {"pre-update-cmd": "@php -r \"touch('event');\""}}
        (work / "composer.json").write_text(json.dumps(project))
        result = subprocess.run(["/usr/bin/php", archive, "--no-plugins", "--no-interaction",
                                 "update", "--no-install"], env=env, cwd=work,
                                capture_output=True, timeout=25)
        if (abandoned and result.returncode == 2 and b"because they are abandoned" in result.stderr
                and b"block-abandoned" in result.stderr and not (work / "composer.lock").exists()):
            return "refused", (work / "event").exists()
        assert result.returncode == 0, (archive.name, result.returncode)
        chosen = json.loads((work / "composer.lock").read_text())["packages"][0]["version"]
        if abandoned:
            # An abandoned release is named exactly when it is the one chosen.
            assert (b"is abandoned" in result.stderr) == (chosen == "1.2.0"), result.stderr[-700:]
        return chosen, (work / "event").exists()


def check(binary, archive, version, home):
    release = tuple(int(x) for x in version.split("."))
    supports_age = release >= (2, 11, 0)
    supports_audit = release >= (2, 9, 0)
    supports_skip = release >= (2, 8, 6)
    assert not home.exists()
    (home / "bin").mkdir(parents=True)
    tool = home / "bin/composer"
    shutil.copyfile(archive, tool)
    tool.chmod(0o755)
    env = dict(HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"), PATH=str(home / "bin") + ":/usr/bin:/bin",
               USER="dev", LANG="C", SHELL="/bin/sh")
    cfg = home / ".config/composer/config.json"
    cfg.parent.mkdir(parents=True)
    auth = cfg.with_name("auth.json")
    auth.write_text('{"http-basic":{"example.invalid":{"username":"dev","password":"PRIVATE_TEST"}}}')
    auth.chmod(0o600)
    original = snapshot(cfg.parent)[auth]

    def invoke(*args):
        return run_sch(binary, home, env, *args)

    options = ["--home-only", "--release-age-hours=168"]
    invoke("preflight", *options)
    invoke("apply", *options)
    applied = cfg.read_bytes()
    invoke("apply", *options)
    assert cfg.read_bytes() == applied
    config = json.loads(applied)["config"]
    assert config["policy"]["cooldown"]["period"] == 604800
    assert ("audit" in config) == (release >= (2, 7, 0))
    assert config.get("audit", {}).get("block-insecure", False) == supports_audit
    assert "block-abandoned" not in config.get("audit", {})
    rows = invoke("verify", "--json", "--release-age-hours=168")
    assert rows == invoke("verify", "--json", "--release-age-hours=168")
    assert version in rows["composer config in effect"]["detail"]
    assert rows["composer config in effect"]["evidence"] == "STATIC"
    assert rows["composer plugin execution blocked"]["status"] == "OK"
    assert rows["composer publish-age gate"]["status"] == ("OK" if supports_age else "GAP")
    assert rows["composer audit blocking"]["status"] == ("OK" if supports_audit else "GAP")

    # Real resolution and dispatch on precisely the settings written by sch.
    strict, ran = resolve(archive, applied, False, "pre-update-cmd")
    assert strict == ("1.0.0" if supports_age else "1.2.0") and ran != supports_skip
    config["policy"]["cooldown"]["period"] = 0
    relaxed = json.dumps({"config": config}).encode()
    loose, ran = resolve(archive, relaxed, False, "")
    assert loose == "1.2.0" and ran
    # An abandoned release is chosen and named. The control blocks them.
    audit, _ = resolve(archive, relaxed, True, "")
    assert audit == "1.2.0"
    if supports_audit:
        config["audit"]["block-abandoned"] = True
        blocked, _ = resolve(archive, json.dumps({"config": config}).encode(), True, "")
        assert blocked == ("refused" if release == (2, 9, 0) else "1.1.0")
        del config["audit"]["block-abandoned"]
    cfg.write_bytes(relaxed)
    assert invoke("verify", "--json", "--release-age-hours=168")["composer publish-age gate"]["status"] == "GAP"
    if supports_age:
        config["policy"]["cooldown"].update(period=604800, ignore={"0": "*"})
        exception = json.dumps({"config": config}).encode()
        cfg.write_bytes(exception)
        assert resolve(archive, exception, False, "")[0] == "1.2.0"
        assert invoke("verify", "--json", "--release-age-hours=168")["composer publish-age gate"]["status"] == "GAP"
    cfg.write_bytes(applied)
    plugin(archive, applied, True)
    plugin(archive, applied, False)
    print("PLUGIN", version, "approved marker ran, unapproved blocked", flush=True)
    if supports_age:
        wait = []
        for hours in (48, 71, 72, 73):
            invoke("apply", "--home-only", f"--release-age-hours={hours}")
            measured = cfg.read_bytes()
            assert json.loads(measured)["config"]["policy"]["cooldown"]["period"] == hours * 3600
            wait.append(resolve(archive, measured, False, "pre-update-cmd", boundary=True)[0])
        assert wait == ["1.1.0", "1.0.9", "1.0.5", "1.0.5"], wait
        print("WAIT composer", version, *wait, flush=True)
        invoke("apply", *options)
        assert cfg.read_bytes() == applied
    tool.write_bytes(tool.read_bytes() + b"\n")
    unknown = invoke("verify", "--json")
    assert unknown["composer config in effect"]["status"] == "WEAK"
    assert all(r["status"] != "OK" for key, r in unknown.items() if key.startswith("composer "))
    if version == "2.11.4":
        # Replacing the executable must never silently remove existing
        # protections. The file stays, and the rest of the apply goes on.
        # Check both the atomic and partial-apply paths.
        previous = snapshot(cfg.parent)
        records = {f: f.read_bytes() for f in home.rglob("record.json")}
        assert records
        for command in [("preflight",), ("apply",), ("apply", "--skip-refused")]:
            run_sch(binary, home, env, *command, "--home-only", "--release-age-hours=72", kept=True)
            assert snapshot(cfg.parent) == previous
            if command == ("preflight",):
                assert records == {f: f.read_bytes() for f in home.rglob("record.json")}
    invoke("remove", "--home-only")
    assert not cfg.exists() and snapshot(cfg.parent)[auth] == original
    print(version, strict, loose, audit, "skipped" if supports_skip else "ran", "PASS", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("archives", type=Path)
    args = parser.parse_args()
    if not __debug__ or os.geteuid() == 0 or set(os.listdir("/sys/class/net")) - {"lo"}:
        raise SystemExit("Use an unprivileged offline test container with assertions enabled")
    pins = [line.split() for line in args.manifest.read_text().splitlines()]
    assert pins and len(set(v for v, _ in pins)) == len(set(h for _, h in pins)) == len(pins)
    with tempfile.TemporaryDirectory(dir=Path.home()) as root:
        for version, digest in pins:
            path = args.archives / version / "composer.phar"
            assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
            with tempfile.TemporaryDirectory() as temp:
                result = subprocess.run(["/usr/bin/php", path.resolve(), "--no-plugins", "--no-scripts",
                                         "--no-ansi", "--version"], cwd=temp, timeout=25, capture_output=True,
                                        env=dict(PATH="/usr/bin:/bin", HOME=temp, COMPOSER_DISABLE_NETWORK="1"))
                assert result.returncode == 0 and version.encode() in result.stdout.split()
            check(args.binary.resolve(), path.resolve(), version, Path(root) / version)


if __name__ == "__main__":
    main()
