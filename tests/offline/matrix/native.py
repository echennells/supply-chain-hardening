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


def crates(env):
    # Plain Cargo does not run cargo-cooldown. Record both releases selected
    # by a real resolver and demand that the absent enforcement stays visible.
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

    with registry(lookup) as (url, requests):
        for case, spec in (("baseline", "=1.0.0"), ("latest", "*")):
            work = HOME / case
            (work / ".cargo").mkdir(parents=True)
            (work / ".cargo/config.toml").write_text(
                f'[registries.lab]\nindex="sparse+{url}/"\n')
            (work / "lib.rs").touch()
            (work / "Cargo.toml").write_text(
                '[package]\nname="sample"\nversion="1.0.0"\n[lib]\npath="lib.rs"\n'
                f'[dependencies]\nsch-example={{version="{spec}",registry="lab"}}\n')
            requests.clear()
            run(["cargo", "fetch"], env, work)
            wanted = "1.0.0" if case == "baseline" else "2.0.0"
            assert f"/sch-example/{wanted}/download" in requests, requests
            assert f'name = "sch-example"\nversion = "{wanted}"' in (work / "Cargo.lock").read_text()
    assert 'global-min-publish-age = "71 hours"' in (HOME / ".cargo/cooldown.toml").read_text()
    assert grade(env, "cargo publish-age gate") == "GAP"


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
    crates(env)
    print(version, "Git CLI selected after apply, plain Cargo fetched a 24h release, verified GAP")


{"go": go, "cargo": cargo}[sys.argv[1]](sys.argv[2], dict(os.environ))
