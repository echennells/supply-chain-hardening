"""Run with a built sch and a trusted scratch parent. No external registry."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(*args, path=None, expect=(0,), said="", **more):
    env = dict(HOME=str(home), PATH=path or active, LOG=str(log))
    result = subprocess.run(args, env=env, cwd=work, text=True,
                            capture_output=True, timeout=45, **more)
    if result.returncode not in expect or said not in result.stderr:
        raise RuntimeError((args, result.returncode, result.stdout[-600:], result.stderr[-600:]))
    return result.stdout


def rows(path=None):
    report = json.loads(run(sch, "verify", "--json", path=path, expect=(0, 1)))
    return {row["protection"]: row["status"] for row in report["rows"]}


def script(name, text):
    tool = tools / name
    tool.write_text("#!/bin/sh\n" + text)
    tool.chmod(0o700)


if os.geteuid() == 0 or not __debug__:
    raise SystemExit("run as an ordinary user with assertions enabled")
sch = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(dir=Path(sys.argv[2]).resolve()) as tmp:
    base = Path(tmp)
    home, tools, work, log = (base / name for name in ("home", "tools", "work", "log"))
    for d in (home, tools, work):
        d.mkdir(mode=0o700)
    names = ("bun", "bunx", "cargo", "composer", "deno", "npm")
    for name in names:
        script(name, """case "$1" in --version)
    case "${0##*/}" in deno) echo 'deno 2.8.3';; *) echo 1.4.5;; esac
    exit 0;;
esac
printf '%s\\n' "${0##*/}" "$@" >> "$LOG"
exit 17
""")
    wrappers = home / ".sch/bin"
    inactive = str(tools)
    active = f"{wrappers}:{inactive}"
    # Exercise the agent defaults without sudo or a real system installation.
    # The two environment exports are the only parts that require the system.
    agent = ("--agent-host", "--home-only", "--python-safe-path=false",
             "--uv-exclude-newer-env=false")
    record = home / ".config/supply-chain-hardening/record.json"
    (work / "Cargo.toml").touch()
    (work / "Cargo.lock").touch()
    script("demo-agent", """printf '%s\\n' "$PATH" >> "$LOG"
exec cargo build "$@"
""")
    run(sch, "exec", "--", "demo-agent", path=inactive, expect=(126,))
    assert not log.exists()
    run(sch, "apply", *agent, "--wrappers=false", path=inactive)
    assert not wrappers.exists()
    run(sch, "apply", "--home-only", path=inactive)  # does not forget that the wrappers were declined
    assert json.loads(record.read_text())["intent"]["wrappers_declined"]
    empty = base / "empty"
    empty.mkdir(mode=0o700)
    assert "no eligible tools" in run(sch, "apply", *agent, path=str(empty))
    assert not json.loads(record.read_text())["intent"].get("wrappers", False)
    run(sch, "apply", "--home-only", "--wrappers", path=str(empty), expect=(2,))
    preview = run(sch, "preflight", *agent, path=inactive)
    assert str(wrappers / "cargo") in preview and str(wrappers / "npm") not in preview
    assert not wrappers.exists()
    run(sch, "apply", *agent, path=inactive)
    assert {p.name for p in wrappers.iterdir()} == {*names[:-1], ".policy.json"}
    assert json.loads(record.read_text())["intent"]["wrappers"]
    assert not any((home / name).exists() for name in (".profile", ".bashrc", ".zshenv"))
    for command, path in [("demo-agent", inactive), (tools / "demo-agent", f"{inactive}:{wrappers}:{wrappers}")]:
        log.write_text("")
        run(sch, "exec", "--", command, "a b", "$(echo nope)", "", path=path, expect=(17,))
        assert log.read_text().splitlines() == [active, "cargo", "build", "--locked", "a b", "$(echo nope)", ""], log.read_text()
    log.write_text("")
    run(sch, "exec", "--", "bun", "run", "app", path=inactive, expect=(17,))
    assert log.read_text().splitlines() == ["bun", "--no-install", "-c=", "run", "app"]
    log.write_text("")
    run(sch, "exec", "--", tools / "cargo", "build", path=inactive, expect=(126,))
    run(sch, "exec", "--", "./demo-agent", path=inactive, expect=(126,))
    run(sch, "exec", "--", "demo-agent", path=f".:{inactive}", expect=(126,))
    # Check both an executable in the checkout and an external link to it.
    shadow = work / "cargo"
    shadow.write_text((tools / "cargo").read_text())
    shadow.chmod(0o700)
    (empty / "cargo").symlink_to(shadow)
    for directory in (work, empty):
        unsafe = f"{directory}:{inactive}"
        run(sch, "exec", "--", "demo-agent", path=unsafe, expect=(126,))
        for options in (agent, ("--home-only", "--wrappers")):
            said = run(sch, "preflight", *options, path=unsafe)
            assert "will not start " + str(directory / "cargo") in said, said[-900:]
    (empty / "cargo").unlink()
    shadow.unlink()
    (wrappers / "unrelated").write_text("unmanaged")
    run(sch, "exec", "--", "demo-agent", path=inactive, expect=(126,))
    (wrappers / "unrelated").unlink()
    assert log.read_text() == ""
    run(sch, "remove", "--home-only", path=inactive)
    assert not wrappers.exists()
    # Composer has a wrapper only on an agent's machine, or where it had one.
    options = (*agent, "--intel=sfw", "--release-age-hours=71")
    run(sch, "apply", *options, path=inactive, expect=(1, 2))
    assert not wrappers.exists()
    script("sfw", """printf '%s\\n' sfw >> "$LOG"
exec "$@"
""")
    run(sch, "preflight", *options, path=inactive)
    assert not wrappers.exists()
    run(sch, "apply", *options, path=inactive)
    assert {p.name for p in wrappers.iterdir()} == {*names, ".policy.json"}
    snapshot = {p: p.stat().st_ino for p in wrappers.iterdir()}
    run(sch, "apply", *options)
    assert all(p.stat().st_ino == inode for p, inode in snapshot.items())

    run(sch, "apply", "--home-only", "--wrappers", "--release-age-hours=71")  # Composer's stays
    run(sch, "apply", "--home-only", "--release-age-hours=71")
    assert json.loads((wrappers / ".policy.json").read_text())["intel"] == "sfw"

    for cmd, expected in [
        (["bun", "run", "a b", "$(echo nope)", ""], ["bun", "--no-install", "-c=", "run", "a b", "$(echo nope)", ""]),
        (["bunx", "demo"], ["bunx", "--no-install", "demo"]),
        (["deno", "x", "tool"], ["deno", "x", "--ignore-scripts", "--minimum-dependency-age=P3D", "tool"]),
        (["composer", "install"], ["composer", "--no-plugins", "--no-scripts", "install"]),
        (["composer", "test", "--filter", "A"], ["composer", "--no-plugins", "test", "--filter", "A"]),
        (["cargo", "build"], ["sfw", "cargo", "build", "--locked"]),
        (["npm", "ci"], ["sfw", "npm", "ci"]),
        (["npm", "config", "list"], ["npm", "config", "list"]),
    ]:
        log.write_text("")
        run(*cmd, expect=(17,))
        assert log.read_text().splitlines() == expected, (cmd, log.read_text())
    log.write_text("")
    run(sch, "exec", "--", "npm", "ci", path=inactive, expect=(17,))
    assert log.read_text().splitlines() == ["sfw", "npm", "ci"]
    log.write_text("")
    verified = rows()
    assert all(verified[n + " PATH wrapper"] == "OK" for n in names), verified
    assert "sfw" not in log.read_text()
    deno = tools / "deno"
    current = deno.read_text()
    for version in ("2.4.4", "2.8.2", "unknown"):
        deno.write_text(current.replace("2.8.3", version))
        assert rows()["deno PATH wrapper"] == "WEAK"
        assert rows(inactive)["deno PATH wrapper"] == "GAP"
    deno.write_text(current.replace("2.8.3", "2.4.4"))
    run(sch, "apply", *options)
    log.write_text("")
    run("deno", "run", "a.ts", expect=(17,))
    assert log.read_text().splitlines() == ["deno", "run", "a.ts"]
    assert rows()["deno PATH wrapper"] == "WEAK"
    run("deno", "x", "tool", expect=(126,), said="cannot leave out install scripts")
    deno.write_text(current)
    assert rows()["deno PATH wrapper"] == "WEAK"
    run(sch, "apply", *options)
    assert rows()["deno PATH wrapper"] == "OK"
    for name in ("bun", "bunx"):
        (tools / name).write_text((tools / name).read_text().replace("1.4.5", "1.1.43"))
    old = rows()
    assert (old["bunx fetch-and-execute blocked"], old["bunx PATH wrapper"]) == ("GAP", "WEAK"), old
    for name in ("bun", "bunx"):
        (tools / name).write_text((tools / name).read_text().replace("1.1.43", "1.4.5"))
    assert rows()["bunx fetch-and-execute blocked"] == "OK"
    # A descriptor of the caller reaches the tool, and so does a longer wait.
    script("npm", 'case "$1" in --version) echo 11.12.0; exit;; esac\n/bin/cat <&"$2" >> "$LOG"\n')
    script("sfw", """printf '%s\\n' sfw >> "$LOG"
exec "$@"
""")
    reader, writer = os.pipe()
    os.write(writer, b"from a pipe\n")
    os.close(writer)
    log.write_text("")
    run("npm", "ci", str(reader), pass_fds=(reader,))
    os.close(reader)
    assert log.read_text().splitlines() == ["sfw", "from a pipe"], log.read_text()
    script("npm", """case "$1" in --version) echo 1.4.5; exit 0;; esac
printf '%s\\n' npm "$@" >> "$LOG"
exit 17
""")
    npmrc = home / ".npmrc"
    mine = npmrc.read_text()
    npmrc.write_text(mine.replace("min-release-age=3", "min-release-age=30"))
    assert npmrc.read_text() != mine
    log.write_text("")
    run("deno", "run", "a.ts", expect=(17,))
    assert log.read_text().splitlines() == ["deno", "run", "--minimum-dependency-age=P30D", "a.ts"]
    npmrc.write_text(mine)
    # A tool that is gone: its wrapper says so, and nothing else stops.
    (tools / "composer").rename(base / "composer")
    run("composer", "install", expect=(127,), said="not installed")
    assert rows()["composer PATH wrapper"] == "N/A"
    run(sch, "exec", "--", "demo-agent", expect=(17,))
    run(sch, "apply", *options)
    (wrappers / "composer").unlink()
    run(sch, "exec", "--", "demo-agent", expect=(17,))
    (base / "composer").rename(tools / "composer")
    run(sch, "exec", "--", "demo-agent", expect=(126,), said="composer")
    run(sch, "apply", *options)
    # Entries of PATH that sch does not follow, after the tools.
    for tail in (":", ":~/bin", ":./node_modules/.bin"):
        run(sch, "apply", *options, path=active + tail)
        run(sch, "exec", "--", "demo-agent", path=inactive + tail, expect=(17,))
    # A run that was cut off: the copies are there, the record is not.
    kept = record.read_text()
    record.unlink()
    (wrappers / ".sch-tmp-0123456789abcdef").write_text("half")
    run(sch, "apply", *options)
    (wrappers / ".sch-tmp-0123456789abcdef").unlink()
    before, after = ({f for f in json.loads(text)["files"] if "/.sch/" in f} for text in (kept, record.read_text()))
    assert before == after and before, before ^ after
    # Another build of sch.
    other = base / "sch"
    other.write_bytes(sch.read_bytes() + b"\0")
    other.chmod(0o755)
    assert json.loads(run(other, "verify", "--json", expect=(0, 1)))["rows"] and "another build" in run(other, "verify", expect=(0, 1))
    assert rows()["cargo PATH wrapper"] == "OK"
    assert rows(inactive)["bun PATH wrapper"] == "GAP"
    assert rows(f"{tools}:{active}")["bun PATH wrapper"] == "GAP"
    policy = wrappers / ".policy.json"
    saved = policy.read_text()
    policy.write_text("{}")
    run("cargo", "build", expect=(126,))
    run(sch, "exec", "--", "demo-agent", path=inactive, expect=(126,))
    assert rows()["cargo PATH wrapper"] == "GAP"
    policy.unlink()
    run(sch, "apply", "--home-only", "--wrappers", expect=(1, 2))
    assert not policy.exists()
    run(sch, "apply", *options)
    assert policy.read_text() == saved
    (tools / "sfw").unlink()
    log.write_text("")
    run("npm", "install", "demo", expect=(126,))
    run(sch, "exec", "--", "demo-agent", path=inactive, expect=(126,))
    assert log.read_text() == ""
    assert rows()["npm PATH wrapper"] == "GAP"
    run(sch, "apply", "--home-only", "--wrappers", expect=(1, 2))
    run(sch, "apply", "--home-only", "--wrappers", "--intel=none")
    log.write_text("")
    run("npm", "ci", expect=(17,))
    assert log.read_text().splitlines() == ["npm", "ci"]
    run(sch, "remove", "--home-only", "--dry-run")
    assert all(p.exists() for p in snapshot)
    run(sch, "remove", "--home-only")
    assert not any(p.exists() for p in snapshot)
    run(sch, "apply", "--home-only", "--wrappers", path=inactive)
    assert not (wrappers / "npm").exists() and not (wrappers / "composer").exists()
    (wrappers / "bun").write_text("edited")
    assert rows()["bun PATH wrapper"] == "GAP"
    log.write_text("")
    run(sch, "exec", "--", "demo-agent", path=inactive, expect=(126,))
    assert log.read_text() == ""
    run(sch, "apply", "--home-only", "--wrappers", expect=(1, 2))
    run(sch, "remove", "--home-only", expect=(1,))
    assert (wrappers / "bun").read_text() == "edited"
    assert all((tools / name).is_file() for name in names)
    assert not (wrappers / "cargo").exists()
    (wrappers / "bun").unlink()
    run(sch, "remove", "--home-only")
    # A home behind a link, as on some servers.
    way = base / "way"
    way.symlink_to(home)
    real, home = home, way
    linked = f"{way}/.sch/bin:{inactive}"
    run(sch, "apply", "--home-only", "--wrappers", path=inactive)
    log.write_text("")
    run("cargo", "build", path=linked, expect=(17,))
    run(sch, "exec", "--", "demo-agent", path=inactive, expect=(17,))
    assert log.read_text().splitlines().count("cargo") == 2, log.read_text()
    assert rows(linked)["cargo PATH wrapper"] == "OK"
    run(sch, "remove", "--home-only", path=linked)
    home = real
    assert not (wrappers / "cargo").exists()
    print("wrapper activation, routing, verification, drift, and removal passed")
