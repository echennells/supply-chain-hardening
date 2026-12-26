"""Exercise distribution packages offline in a fresh disposable user home."""
import datetime
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

SKIP = ("pre-install-cmd,post-install-cmd,pre-update-cmd,post-update-cmd,pre-status-cmd,"
        "post-status-cmd,pre-autoload-dump,post-autoload-dump,post-root-package-install,"
        "post-create-project-cmd,pre-archive-cmd,post-archive-cmd,pre-package-install,"
        "post-package-install,pre-package-update,post-package-update,pre-package-uninstall,"
        "post-package-uninstall,init,command,pre-file-download,post-file-download,"
        "pre-command-run,pre-pool-create,pre-operations-exec")


def resolve(env, configs, variant):
    with tempfile.TemporaryDirectory() as temp:
        home = Path(temp)
        session = dict(env, HOME=temp, COMPOSER_DISABLE_NETWORK="1", COMPOSER_SKIP_SCRIPTS=SKIP)
        if "XDG_CONFIG_HOME" in env:
            session["XDG_CONFIG_HOME"] = str(home / ".config")
        if variant == "control":
            session["COMPOSER_SKIP_SCRIPTS"] = SKIP.rsplit(",", 1)[0]
        for name, contents in configs.items():
            path = home / name
            path.parent.mkdir(parents=True)
            if variant != "applied":
                config = json.loads(contents)
                config["config"]["policy"]["cooldown"]["period"] = 0
                if variant == "blocked":
                    config["config"].setdefault("audit", {})["block-abandoned"] = True
                contents = json.dumps(config).encode()
            path.write_bytes(contents)
        tool = ["/usr/bin/composer", "--no-plugins", "--no-interaction", "--no-ansi"]
        actual = subprocess.check_output([*tool, "--no-scripts", "config", "--global", "home"],
                                         cwd=home, env=session, text=True, timeout=25)
        directory = Path(actual.strip().splitlines()[-1]).relative_to(home)
        assert directory / "config.json" in configs
        now = datetime.datetime.now(datetime.timezone.utc)
        packages = [dict(name="fixture/library", type="metapackage", version=v,
                         time=(now - datetime.timedelta(days=days)).isoformat(),
                         abandoned=days == 1 and variant in ("audit", "blocked"))
                    for v, days in [("1.2.0", 1), ("1.1.0", 4), ("1.0.0", 10)]]
        doc = {"require": {"fixture/library": "*"},
               "repositories": [{"type": "package", "package": packages}, {"packagist.org": False}],
               "scripts": {"pre-operations-exec": """@php -r "touch('event');" """}}
        project = home / "project"
        project.mkdir()
        (project / "composer.json").write_text(json.dumps(doc))
        p = subprocess.run([*tool, "update"], cwd=project, env=session, capture_output=True, timeout=40)
        assert p.returncode == 0, (variant, p.returncode)
        version = json.loads((project / "composer.lock").read_text())["packages"][0]["version"]
        if variant == "audit":
            assert b"is abandoned" in p.stderr, "the abandoned release was not named"
        return str(directory), version, (project / "event").exists()


def check(label, mode):
    if not __debug__ or os.getuid() != 1001 or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise SystemExit("use the disposable offline image")
    assert "NoNewPrivs:\t1" in Path("/proc/self/status").read_text()
    home = Path("/home/lab")
    assert home == Path.cwd() == Path.home()
    run_sch = runpy.run_path("/tracing.py")["run_sch"]
    env = dict(PATH="/usr/local/bin:/usr/bin:/bin", HOME=str(home), USER="lab", LANG="C", SHELL="/bin/sh")
    if mode == "xdg":
        env["XDG_CONFIG_HOME"] = str(home / ".config")
    choices = [Path(".composer/config.json"), Path(".config/composer/config.json")]
    assert not any((home / name).exists() for name in choices)

    def invoke(*args, session=env):
        return run_sch("/opt/sch", home, session, *args)

    opts = ["--home-only", "--release-age-hours=168"]
    invoke("preflight", *opts)
    invoke("apply", *opts)
    configs = {name: (home / name).read_bytes() for name in choices if (home / name).exists()}
    invoke("apply", *opts)
    assert configs == {name: (home / name).read_bytes() for name in choices if (home / name).exists()}
    verify = ["verify", "--json", "--release-age-hours=168"]
    rows = invoke(*verify, session=dict(env, COMPOSER_SKIP_SCRIPTS=SKIP))
    assert rows == invoke(*verify, session=dict(env, COMPOSER_SKIP_SCRIPTS=SKIP))
    missing = invoke(*verify, session=dict(env, COMPOSER_SKIP_SCRIPTS=SKIP.rsplit(",", 1)[0]))
    assert missing["composer lifecycle scripts blocked"]["status"] == "GAP"
    invoke("remove", "--home-only")
    assert not any((home / name).exists() for name in choices)

    # Only the reference phase launches Composer, outside the tested home.
    pin = runpy.run_path("/fingerprint.py")["fingerprint"]()
    assert " ".join(pin) in Path("/packages").read_text().splitlines()
    version = pin[0]
    item = rows["composer config in effect"]
    assert item["status"] == "OK" and item["evidence"] == "STATIC" and version in item["detail"]
    assert rows["composer plugin execution blocked"]["status"] == "OK"
    active, selected, ran = resolve(env, configs, "applied")
    assert resolve(env, configs, "control") == (active, "1.2.0", True)
    # sch leaves abandoned releases installable. The control blocks them, which
    # also shows whether this build has the audit block at all.
    _, audit, _ = resolve(env, configs, "audit")
    _, blocked, _ = resolve(env, configs, "blocked")
    assert selected in ("1.0.0", "1.2.0") and audit == "1.2.0" and blocked in ("1.1.0", "1.2.0")
    grades = {}
    for key, supported in [("publish-age gate", selected == "1.0.0"),
                           ("audit blocking", blocked == "1.1.0"), ("lifecycle scripts blocked", not ran)]:
        grades[key] = rows["composer " + key]["status"]
        assert grades[key] == ("OK" if supported else "GAP"), (key, supported, grades[key])
    print(json.dumps(dict(image=label, mode=mode, version=version, home=active,
                          selected=selected, audit=audit, blocked=blocked, event=ran, grades=grades)), flush=True)


if __name__ == "__main__":
    check(*sys.argv[1:3])
