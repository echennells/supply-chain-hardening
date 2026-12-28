"""Observe Go's choice of toolchain and checksum service and Cargo's Git transport."""
import io
import hashlib
import tarfile
import json
import os
import sys
import zipfile
from lab import HOME, apply, grade, registry, run, stamp


def go(version, env):
    assert run(["go", "version"], env).stdout.split()[2] == "go" + version
    path = HOME / ".config/go/env"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("GOSUMDB=off\n")
    assert run(["go", "env", "GOSUMDB"], env).stdout.strip() == "off"
    mod = b"module example.org/schlab\n\ngo 1.18\n"
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("example.org/schlab@v1.0.0/go.mod", mod)
        z.writestr("example.org/schlab@v1.0.0/lab.go", "package lab\n")
    files = {"/example.org/schlab/@v/v1.0.0.info": b'{"Version":"v1.0.0","Time":"2020-01-01T00:00:00Z"}',
             "/example.org/schlab/@v/v1.0.0.mod": mod,
             "/example.org/schlab/@v/v1.0.0.zip": data.getvalue(),
             "/sumdb/sum.golang.org/supported": b""}

    def respond(path, url):
        if path in files:
            return "application/octet-stream", files[path]

    with registry(respond) as (url, requests):
        for control in (True, False):
            args = dict(env, GOPROXY=url, GOMODCACHE=str(HOME / ("control" if control else "guarded")))
            if not control:
                # Existing values are deliberately preserved. Start with a clean file.
                path.unlink()
                apply(env)
                values = json.loads(run(["go", "env", "-json", "GOENV", "GOSUMDB", "GOTOOLCHAIN"],
                                        env).stdout)
                assert values["GOENV"] == str(path)
                assert values["GOSUMDB"] == "sum.golang.org"
                settings = [line for line in path.read_text().splitlines() if line.startswith("GOSUMDB=")]
                assert settings == ["GOSUMDB=sum.golang.org"], settings
            requests.clear()
            run(["go", "mod", "download", "example.org/schlab@v1.0.0"], args,
                exits=(0,) if control else (1,))
            assert any(p.endswith(".mod") for p in requests), requests
            if control:
                assert any(p.endswith(".zip") for p in requests), requests
            assert any("/lookup/example.org/schlab@v1.0.0" in p for p in requests) != control, requests
        # Separate caches distinguish a scoped checksum exception from reuse
        # of an already downloaded module. Both go through the same proxy.
        for label, scope in (("unrelated", "other.invalid"), ("matched", "example.org/schlab")):
            args = dict(env, GOPROXY=url, GONOSUMDB=scope, GOMODCACHE=str(HOME / label))
            requests.clear()
            run(["go", "mod", "download", "example.org/schlab@v1.0.0"], args,
                exits=(0,) if label == "matched" else (1,))
            assert any(p.endswith(".mod") for p in requests), requests
            lookup = any("/lookup/example.org/schlab@v1.0.0" in p for p in requests)
            assert lookup == (label == "unrelated"), requests
            if label == "matched":
                assert any(p.endswith(".zip") for p in requests), requests
        print(version, "checksum exception applied only to the matching module")
    if version.startswith("1.20."):
        print(version, "checksum lookup required, no automatic toolchain in this version")
        return
    assert values["GOTOOLCHAIN"] == "local"
    project = HOME / "project"
    project.mkdir()
    (project / "go.mod").write_text("module example.org/a\n\ngo 1.21.0\n\ntoolchain go1.99.0\n")
    # Record selection without ever fetching or executing another Go release.
    with registry(lambda path, url: None) as (url, requests):
        run(["go", "version"], dict(env, GOPROXY=url, GOTOOLCHAIN="auto"), project, (1,))
        assert any("go1.99.0" in p for p in requests), requests
        requests.clear()
        assert "go"+version in run(["go", "version"], dict(env, GOPROXY=url), project).stdout
        assert not requests
    print(version, "checksum lookup required, toolchain stayed local")


def crate_index():
    entries = []
    files = {}
    for version, hours in (("1.0.0", 120), ("2.0.0", 24)):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w:gz") as archive:
            manifest = f'[package]\nname="sch-example"\nversion="{version}"\n'
            for name, body in (("Cargo.toml", manifest.encode()), ("src/lib.rs", b"")):
                entry = tarfile.TarInfo(f"sch-example-{version}/{name}")
                entry.size = len(body)
                archive.addfile(entry, io.BytesIO(body))
        files[f"/sch-example/{version}/download"] = data.getvalue()
        entries.append(json.dumps(dict(name="sch-example", vers=version, deps=[],
                                       cksum=hashlib.sha256(data.getvalue()).hexdigest(),
                                       features={}, yanked=False, pubtime=stamp(hours))))
    files["/sc/h-/sch-example"] = ("\n".join(entries) + "\n").encode()

    def lookup(path, url):
        if path == "/config.json":
            return "application/json", json.dumps({"dl": url}).encode()
        if path in files:
            return "application/octet-stream", files[path]

    return lookup


def crate_project(case, spec, url, own_age=None):
    work = HOME / case
    (work / ".cargo").mkdir(parents=True)
    cfg = f'[registries.lab]\nindex="sparse+{url}/"\n'
    if own_age:
        cfg += f'min-publish-age="{own_age}"\n'
    (work / ".cargo/config.toml").write_text(cfg)
    (work / "lib.rs").touch()
    (work / "Cargo.toml").write_text(
        '[package]\nname="sample"\nversion="1.0.0"\n[lib]\npath="lib.rs"\n'
        f'[dependencies]\nsch-example={{version="{spec}",registry="lab"}}\n')
    return work


# Cargo's wait switched off for one command.
NO_WAIT = {"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE": "0"}


def selection(work):
    lock = work / "Cargo.lock"
    if not lock.exists():
        return "absent"
    match, = [v for v in ("1.0.0", "2.0.0")
              if f'name = "sch-example"\nversion = "{v}"' in lock.read_text()]
    return match


def native_age(env, url, version, requests):
    # Cargo 1.100 and later read the wait from sch's config.toml. A lock file
    # and a project's own setting for its registry go before it.
    for label, spec in (("any", "*"), ("pinned", "=2.0.0"), ("reuse", "*"), ("project", "*")):
        work = crate_project(label, spec, url, "0" if label == "project" else None)
        if label == "reuse":
            (work / "Cargo.lock").write_bytes((HOME / "latest/Cargo.lock").read_bytes())
        # A pre-existing lock must cause a real fetch. Give every case an
        # empty cache while preserving both of the user's generated files.
        cache = work / "cache"
        cache.mkdir()
        for name in ("config.toml", "cooldown.toml"):
            (cache / name).write_bytes((HOME / ".cargo" / name).read_bytes())
        requests.clear()
        fresh = dict(env, CARGO_HOME=str(cache))
        p = run(["cargo", "fetch"], fresh, work, exits=(0, 101))
        if version == "1.100.0" and label == "pinned":
            assert p.returncode == 101 and selection(work) == "absent"
            assert "version 2.0.0 is too new" in p.stderr and "minimum age 71 hours" in p.stderr
        else:
            expected = "1.0.0" if version == "1.100.0" and label == "any" else "2.0.0"
            assert p.returncode == 0 and selection(work) == expected, p.stderr
            assert f"/sch-example/{expected}/download" in requests, (label, requests)
        if version != "1.100.0":
            assert "publish-age" not in p.stderr, p.stderr
        print("NATIVE", version, label, selection(work))


def cooldown(version, env):
    assert run(["cargo", "-V"], env).stdout.split()[1] == "1.100.0"
    env["PATH"] = "/opt/cooldown/" + version + ":" + env["PATH"]
    assert run(["cargo", "cooldown", "--version"], env).stdout.strip() == "cargo-cooldown " + version
    apply(env)
    assert 'global-min-publish-age = "71 hours"' in (HOME / ".cargo/cooldown.toml").read_text()
    with registry(crate_index()) as (url, requests):
        for label, spec in (("plain", "*"), ("old", "=1.0.0"), ("any", "*"),
                            ("new", "=2.0.0"), ("reuse", "*")):
            work = crate_project(label, spec, url)
            if label == "reuse":
                (work / "Cargo.lock").write_bytes((HOME / "plain/Cargo.lock").read_bytes())
            # A copied lock alone can survive a no-op. Require fresh compiler
            # output from this project for every successful check.
            assert not (work / "target").exists()
            args = ["cargo", "check"] if label == "plain" else ["cargo", "cooldown", "check"]
            p = run(args, dict(env, **NO_WAIT) if label == "plain" else env, work, exits=(0, 1, 2, 101))
            artifacts = list(work.glob("target/**/libsample-*.rmeta"))
            if label == "new":
                assert not artifacts
                assert selection(work) == "absent"
                # Cargo's own wait from config.toml applies in the helper too.
                assert 'failed to select a version for the requirement `sch-example = "=2.0.0"`' in p.stderr
                if version == "0.3.5":
                    assert p.returncode == 1 and "minimum age 71 hours" in p.stderr
                else:
                    assert p.returncode == 101 and "versions found which didn't match: 1.0.0" in p.stderr
            else:
                expected = "2.0.0" if label in ("plain", "reuse") else "1.0.0"
                assert p.returncode == 0 and selection(work) == expected, p.stderr
                assert len(artifacts) == 1 and artifacts[0].stat().st_size > 0, (label, artifacts)
                if label == "plain":
                    assert "/sch-example/2.0.0/download" in requests
                if label == "old":
                    assert "/sch-example/1.0.0/download" in requests
            print("HELPER", version, label, selection(work))


def crates(env, version):
    with registry(crate_index()) as (url, requests):
        for case, spec in (("baseline", "=1.0.0"), ("latest", "*")):
            work = crate_project(case, spec, url)
            requests.clear()
            run(["cargo", "fetch"], dict(env, **NO_WAIT), work)
            wanted = "1.0.0" if case == "baseline" else "2.0.0"
            assert f"/sch-example/{wanted}/download" in requests, requests
            assert selection(work) == wanted
        native_age(env, url, version, requests)
    assert 'global-min-publish-age = "71 hours"' in (HOME / ".cargo/cooldown.toml").read_text()
    assert grade(env, "cargo publish-age gate") == ("WEAK" if version == "1.100.0" else "GAP")


def cargo(version, env):
    assert run(["cargo", "-V"], env).stdout.split()[1] == version
    repo = HOME / "repo"
    repo.mkdir()
    (repo / "Cargo.toml").write_text('[package]\nname="fixture"\nversion="1.0.0"\n[lib]\npath="lib.rs"\n')
    (repo / "lib.rs").touch()
    for command in (["init", "-q"], ["add", "."],
                    ["-c", "user.name=Lab", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture"]):
        run(["git", *command], env, repo)
    # Delegate to Git and record only successful fetches.
    git = HOME / "git"
    git.write_text('#!/bin/sh\n/usr/bin/git "$@" || exit $?\ncase " $* " in *" fetch "*) touch "$HOME/fetched" ;; esac\n')
    git.chmod(0o700)
    for label in ("before", "after"):
        if label == "after":
            apply(env)
        project = HOME / label
        project.mkdir()
        (project / "Cargo.toml").write_text(
            '[package]\nname="app"\nversion="1.0.0"\n[lib]\npath="lib.rs"\n'
            f'[dependencies]\nfixture={{git="{repo.as_uri()}", branch="{label}"}}\n')
        (project / "lib.rs").touch()
        run(["git", "branch", label], env, repo)
        run(["cargo", "generate-lockfile"], dict(env, PATH=str(HOME)+":"+env["PATH"]), project)
        assert 'name = "fixture"' in (project / "Cargo.lock").read_text()
        assert (HOME / "fetched").exists() == (label == "after"), (label, list((HOME / ".cargo").glob("*")))
    crates(env, version)
    print(version, "Git CLI selected after apply")


{"go": go, "cargo": cargo, "cooldown": cooldown}[sys.argv[1]](sys.argv[2], dict(os.environ))
