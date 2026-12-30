"""Run with a built sch and a trusted scratch parent. No external registry."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(*args, path=None, expect=(0,)):
    env = dict(HOME=str(home), PATH=path or active, LOG=str(log))
    result = subprocess.run(args, env=env, cwd=work, text=True,
                            capture_output=True, timeout=45)
    if result.returncode not in expect:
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
    script("demo-agent", """printf '%s\\n' "$PATH" >> "$LOG"
exec cargo build "$@"
""")
    run(sch, "exec", "--", "demo-agent", path=inactive, expect=(126,))
    assert not log.exists()
    run(sch, "apply", *agent, "--wrappers=false", path=inactive)
    assert not wrappers.exists()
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
    assert log.read_text().splitlines() == ["bun", "--no-install", "run", "app"]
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
        run(sch, "preflight", *agent, path=unsafe, expect=(2,))
    (empty / "cargo").unlink()
    shadow.unlink()
    (wrappers / "unrelated").write_text("unmanaged")
    run(sch, "exec", "--", "demo-agent", path=inactive, expect=(126,))
    (wrappers / "unrelated").unlink()
    assert log.read_text() == ""
    run(sch, "remove", "--home-only", path=inactive)
    assert not wrappers.exists()
    options = ("--home-only", "--intel=sfw", "--release-age-hours=71")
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

    run(sch, "apply", "--home-only", "--wrappers", "--release-age-hours=71")
    run(sch, "apply", "--home-only", "--release-age-hours=71")
    assert json.loads((wrappers / ".policy.json").read_text())["intel"] == "sfw"

    for cmd, expected in [
        (["bun", "run", "a b", "$(echo nope)", ""], ["bun", "--no-install", "run", "a b", "$(echo nope)", ""]),
        (["bunx", "demo"], ["bunx", "--no-install", "demo"]),
        (["deno", "x", "tool"], ["deno", "x", "--ignore-scripts", "--minimum-dependency-age=P3D", "tool"]),
        (["composer", "install"], ["composer", "--no-plugins", "--no-scripts", "install"]),
        (["composer", "test"], ["composer", "--no-plugins", "run-script", "test"]),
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
    for version in ("2.8.2", "unknown"):
        deno.write_text(current.replace("2.8.3", version))
        assert rows()["deno PATH wrapper"] == "WEAK"
        assert rows(inactive)["deno PATH wrapper"] == "GAP"
    deno.write_text(current)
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
    assert not (wrappers / "npm").exists()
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
    print("wrapper activation, routing, verification, drift, and removal passed")
