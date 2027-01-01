"""Ordinary persistent Linux account, a second user, and a shared profile.

Run only inside the disposable tests/env container. See tests/env/run.sh.
"""
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys

PROFILE = Path("/etc/profile.d/supply-chain-hardening.sh")
SYSTEM = [PROFILE, Path("/etc/environment"), Path("/etc/npmrc"),
          Path("/etc/pip.conf"), Path("/etc/uv/uv.toml")]
SECOND = "mallory"  # The image's ordinary account without sudo.
failures = []


def expect(ok, description):
    print("PASS" if ok else "FAIL", description)
    if not ok:
        failures.append(description)


def call(*args, user="dev", login=False, codes=(0,)):
    home = "/home/" + user
    env = dict(HOME=home, USER=user, LOGNAME=user, SHELL="/bin/bash",
               LANG="C.UTF-8", PATH="/usr/local/bin:/usr/bin:/bin")
    cmd = ["setpriv", "--reuid=" + user, "--regid=" + user, "--init-groups"]
    if login:
        cmd += ["/bin/bash", "--noprofile", "--norc", "-c",
                'set -e; . "$1"; shift; exec "$@"', "session", str(PROFILE)]
    p = subprocess.run(cmd + list(args), cwd=home, env=env, text=True,
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=75)
    if p.returncode not in codes:
        raise RuntimeError(f"{user}: {args[0]} exited {p.returncode}, expected {codes}")
    return p


def snapshot():
    return [(p.read_bytes(), p.stat().st_mode) if p.exists() else None for p in SYSTEM]


def home_state(home):
    return sorted((str(p.relative_to(home)), p.lstat().st_mode, p.lstat().st_size,
                   p.lstat().st_mtime_ns) for p in home.rglob("*"))


def grades(*settings):
    p = call("env", *settings, "sch", "verify", "--json", login=True, codes=(0, 1))
    return {r["protection"]: r["status"] for r in json.loads(p.stdout)["rows"]}


def profile(python, uv):
    # The second account has never run sch with administrator permissions.
    for user in ("dev", SECOND):
        result = call("python3", "-c",
                      "import os,sys;print(int(sys.flags.safe_path),"
                      "int('UV_EXCLUDE_NEWER' in os.environ))", user=user, login=True)
        expect(result.stdout.strip() == f"{int(python)} {int(uv)}",
               f"{user} sees Python safe path={python}, uv cutoff={uv}")


def main():
    if os.getuid() != 0 or not Path("/in-bin/sch").is_file():
        raise RuntimeError("Use the Linux scenario in tests/env/run.sh")
    subprocess.run(["install", "-m", "0755", "/in-bin/sch", "/usr/local/bin/sch"], check=True)
    before = snapshot()
    call("sudo", "-n", "true", user=SECOND, codes=(1,))
    personal = Path("/home") / SECOND / ".npmrc"
    expect(not personal.exists(), "second account starts clean")
    personal_before = home_state(personal.parent)
    p = call("sch", "apply", "--dry-run", user=SECOND, codes=(1,))
    expect("sch preflight --home-only" in p.stdout + p.stderr,
           "dry run explains the personal option after sudo fails")
    p = call("sch", "apply", user=SECOND, codes=(1,))
    expect("--home-only" in p.stdout + p.stderr, "explains the limited option after sudo fails")
    expect(home_state(personal.parent) == personal_before and snapshot() == before,
           "no writes after sudo failure")
    call("sch", "apply", "--home-only", user=SECOND)
    expect(personal.is_file() and snapshot() == before, "home-only leaves system files alone")
    expect(call("npm", "config", "get", "ignore-scripts", user=SECOND).stdout.strip() == "true",
           "npm reads the second user's config without the system layer")
    p = call("sch", "verify", "--home-only", user=SECOND, codes=(2,))
    expect("Run sch verify as your user" in p.stderr, "ordinary users keep tool verification")
    p = call("sch", "verify", "--json", user=SECOND, codes=(0, 1))
    r = json.loads(p.stdout)
    npm = [(row["status"], row["evidence"]) for row in r["rows"]
           if row["protection"] == "npm lifecycle scripts blocked"]
    expect("explained_in" not in r and "npm" in r["result"]["tools_seen"]
           and npm == [("OK", "PARSED")],
           "ordinary verify still checks tools without sudo")
    # A familiar file format cannot prove the account left sch's output intact.
    composer = personal.parent / ".composer/config.json"
    yarn = personal.parent / ".yarnrc.yml"
    original = {p: p.read_bytes() for p in (composer, yarn)}
    edited = {composer: re.sub(rb'"period": [0-9]+', b'"period": 17', original[composer]), yarn: b""}
    for path, data in edited.items():
        expect(data != original[path], f"edit changes {path.name}")
        path.write_bytes(data)
    edited_state = home_state(personal.parent)
    for action in ("preflight", "apply"):
        p = call("sch", action, "--home-only", user=SECOND, codes=(1,))
        expect(all(str(path) in p.stdout and path.read_bytes() == data for path, data in edited.items())
               and home_state(personal.parent) == edited_state and snapshot() == before,
               f"{action} preserves personal edits without sudo")
    for path, data in original.items():
        path.write_bytes(data)
    call("sch", "remove", "--home-only", user=SECOND)
    expect(not personal.exists() and snapshot() == before, "home-only removal is local")

    # A full install could use this external directory. A personal one
    # must keep its record inside HOME, even when verify sees the redirect.
    outside = Path("/home") / (SECOND + "-settings")
    outside.mkdir(mode=0o700)
    owner = personal.parent.stat()
    os.chown(outside, owner.st_uid, owner.st_gid)
    session = ("env", "XDG_CONFIG_HOME=" + str(outside), "sch")
    call(*session, "apply", "--home-only", "--release-age-hours=72", user=SECOND)
    expect(not any(outside.iterdir()) and snapshot() == before,
           "home-only apply leaves the external directory and system alone")
    p = call(*session, "verify", "--json", user=SECOND, codes=(0, 1))
    r = json.loads(p.stdout)
    expect(r["min_age_hours"] == 72 and
           all(row["protection"] != "system layer rebuild drift" for row in r["rows"]),
           "ordinary verify finds the personal window with an external XDG directory")
    call(*session, "remove", "--home-only", user=SECOND)
    expect(not personal.exists() and snapshot() == before,
           "external XDG home-only removal leaves the system alone")

    p = call("sch", "preflight", "--agent-host")
    expect("does not test sudo access" in p.stdout + p.stderr,
           "preview explains the sudo requirement")
    expect("all users who load" in p.stdout and snapshot() == before,
           "preflight describes the shared profile without writing")
    call("sch", "preflight", "--agent-host", "--home-only", codes=(2,))
    p = call("sch", "apply")
    expect("system-wide setting for all users" not in p.stderr, "ordinary apply omits profile warning")
    profile(False, False)
    full = snapshot()
    expect(full != before and PROFILE.is_file(), "full install wrote the profile")
    base = grades()
    for key in ("npm lifecycle scripts blocked", "env layer propagation"):
        expect(base.get(key) == "OK", key + " positive control")
    for change in ("GIT_AUTHOR_NAME=example", "GIT_PAGER=cat", "BASH_VERSION=5.2",
                   "XDG_BIN_HOME=/home/dev/.local/bin", "XDG_DESKTOP_DIR=/home/dev/Desktop"):
        current = grades(change)
        expect(all(current.get(k) == "OK" for k, v in base.items() if v == "OK"),
               "metadata preserves OK rows: " + change.split("=")[0])
    for scope in (["--home-only"], []):
        call("sch", "apply", *scope, login=True)
        expect(snapshot() == full, f"stable system files after repeat {scope}")
        expect(grades() == base, f"stable grades after repeat {scope}")

    call("sch", "apply", "--home-only", "--release-age-hours=72", login=True)
    result = json.loads(call("sch", "verify", "--json", login=True, codes=(0, 1)).stdout)
    windows = [row for row in result["rows"] if row["protection"] == "recorded release windows"]
    expect(snapshot() == full and result["min_age_hours"] == 72 and len(windows) == 1
           and windows[0]["status"] == "WEAK" and "48h" in windows[0]["detail"]
           and "72h" in windows[0]["detail"], "a real window change is reported once")
    call("sch", "apply", login=True)
    expect(grades() == base and snapshot() == full, "aligning the windows clears the warning")

    p = call("sch", "apply", "--agent-host", "--python-safe-path")
    expect(all(msg in p.stderr for msg in ("all users", "Python sibling imports", "project cutoff")),
           "successful apply warns about both settings")
    profile(True, True)
    p = call("sch", "apply", "--agent-host")
    expect("project cutoff" in p.stderr and "Python sibling imports" not in p.stderr,
           "an agent host leaves Python alone unless asked")
    profile(False, True)
    p = call("sch", "apply")
    expect("system-wide setting for all users" not in p.stderr, "ordinary apply omits profile warning")
    profile(False, False)
    call("sch", "remove")
    expect(snapshot() == before, "removal restores original system settings")

    # With two user records, the second personal change can produce the
    # same file hashes as the first. It is still the latest request.
    outside = Path("/home/dev-settings")
    outside.mkdir(mode=0o700)
    owner = Path("/home/dev").stat()
    os.chown(outside, owner.st_uid, owner.st_gid)
    session = ("env", "XDG_CONFIG_HOME=" + str(outside), "sch")
    # Two records can cover the same physical files. Check both removal
    # orders, both first writers, and changes to BOTH release windows.
    home = Path("/home/dev")
    record = home / ".config/supply-chain-hardening/record.json"
    external = outside / "supply-chain-hardening/record.json"
    originals = {home / ".config/pip/pip.conf": b"[global]\nprogress-bar = off\n",
                 home / ".npmrc": b"# personal\nfund=false\n",
                 home / ".config/go/env": b"GOPROXY=https://proxy.golang.org\n"}
    for dest, data in originals.items():
        call("mkdir", "-p", str(dest.parent))
        with dest.open("xb") as f:
            os.fchown(f.fileno(), owner.st_uid, owner.st_gid)
            os.fchmod(f.fileno(), 0o600)
            f.write(data)

    for first_home, remove_home in ((False, True), (False, False), (True, False), (True, True)):
        # A stronger window may later replace a personal age that the
        # first apply preserved. Never delete the only copy of that line.
        npm = home / ".npmrc"
        originals[npm] = b"min-release-age=3\n" if first_home else b"# personal\nfund=false\n"
        npm.write_bytes(originals[npm])
        recent = {}
        for index, hours in enumerate((48, 72, 48, 72, 96, 120), 1):
            personal = first_home == (index % 2 == 1)
            scope = ["--home-only"] if personal else []
            request = (*session, "apply", *scope, "--accept-user-overwrite", f"--release-age-hours={hours}")
            call(*request)
            result = json.loads(call(*session, "verify", "--json", codes=(0, 1)).stdout)
            windows = [r for r in result["rows"] if r["protection"] == "recorded release windows"]
            expect(result["min_age_hours"] == hours and len(windows) == int(index > 1),
                   f"external XDG pass {index} checks the latest {hours}h request")
            active = record if personal else external
            files = json.loads(active.read_text())["files"]
            recent[personal] = {Path(p): entry["sha256"] for p, entry in files.items()}
            expect(all(hashlib.sha256(p.read_bytes()).hexdigest() == sha for p, sha in recent[personal].items()),
                   "each digest covers the active installation")
        previous = home_state(home) + home_state(outside)
        call(*request)
        expect(home_state(home) + home_state(outside) == previous, "repeat creates no backups or record writes")
        for step, personal in enumerate((remove_home, not remove_home)):
            remove = (*session, "remove", *(["--home-only"] if personal else []))
            previous = home_state(home) + home_state(outside)
            call(*remove, "--dry-run")
            expect(home_state(home) + home_state(outside) == previous, "preview preserves files and records")
            call(*remove)
            if step == 0:
                expect(all(p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest() == sha
                           for p, sha in recent[not personal].items()), "remaining scope has its own settings")
        expect(all(p.is_file() and p.read_bytes() == data and p.stat().st_mode & 0o777 == 0o600
                   for p, data in originals.items()), "original personal bytes and modes restored")
        expect(not external.exists() and not record.exists() and snapshot() == before, "both records removed")
        expect(not any(p.exists() for p in recent[True].keys() | recent[False].keys() if p not in originals),
               "all newly installed files are gone")
        expect(not any(home.rglob("*~")) and not any(outside.rglob("*~")), "no temporary copies left")
    # Settings can appear after sch first created the file. A no-op
    # repeat records those bytes. A stronger policy can then displace them.
    for mixed in (False, True):
        npm.unlink()
        call(*session, "apply", "--accept-user-overwrite", "--home-only", "--release-age-hours=48")
        added = b"min-release-age=4\n"
        with npm.open("ab") as f:
            f.write(added)
        call(*session, "apply", "--accept-user-overwrite", "--home-only", "--release-age-hours=48")
        expect(added in npm.read_bytes(), "the first policy keeps the personal age")
        scope = [] if mixed else ["--home-only"]
        call(*session, "apply", "--accept-user-overwrite", *scope, "--release-age-hours=120")
        expect(added not in npm.read_bytes(), "the stronger policy displaces the personal age")
        call(*session, "remove", "--home-only")
        if mixed:
            call(*session, "remove")
        expect(npm.is_file() and npm.read_bytes() == added, "restored setting added after first install")

    # A personal age can outlast the first policy of each installation.
    npm.write_bytes(added)
    call(*session, "apply", "--accept-user-overwrite", "--release-age-hours=48")
    call(*session, "apply", "--home-only", "--accept-user-overwrite", "--release-age-hours=72")
    entry = json.loads(record.read_text())["files"][str(npm)]
    copy = home / entry["backup"]
    expect(entry["backup_has_block"] and added in npm.read_bytes(), "personal age still present")
    parked = copy.with_suffix(".saved")
    copy.rename(parked)
    previous = home_state(home) + home_state(outside)
    for command in ("preflight", "apply"):
        result = call(*session, command, "--accept-user-overwrite", "--release-age-hours=120", codes=(1,))
        expect(copy.name in result.stdout and previous == home_state(home) + home_state(outside)
               and added in npm.read_bytes(), "missing original blocks a change through the other scope")
    parked.rename(copy)
    call(*session, "apply", "--home-only", "--accept-user-overwrite", "--release-age-hours=120")
    call(*session, "remove")
    call(*session, "remove", "--home-only")
    expect(npm.read_bytes() == added and not any(home.rglob("*~")), "no surplus private npm copy")

    for scope in ([], ["--home-only"]):
        call(*session, "apply", "--accept-user-overwrite", *scope, "--release-age-hours=48")
    call(*session, "remove")
    call(*session, "apply", "--accept-user-overwrite", "--home-only", "--release-age-hours=120")
    call(*session, "remove", "--home-only")
    expect(npm.read_bytes() == added and not any(home.rglob("*~")), "last installation keeps first backup")

    # Only the uv directory is shared. The two record directories differ.
    uv = home / ".config/uv"
    call("mkdir", "-p", str(uv))
    (outside / "uv").symlink_to(uv)
    call(*session, "apply", "--accept-user-overwrite")
    call(*session, "apply", "--home-only", "--accept-user-overwrite")
    call(*session, "remove")
    expect((uv / "uv.toml").exists(), "aliased uv file stays installed")
    call(*session, "remove", "--home-only")
    expect(not (uv / "uv.toml").exists(), "last removal removes aliased uv file")
    # Repeat with a directory created by the home installation.
    # A private record with unexpected permissions must protect even
    # externally spelled aliases, including during a partial removal.
    uv.rmdir()
    call(*session, "apply", "--home-only", "--accept-user-overwrite")
    call(*session, "apply", "--accept-user-overwrite")
    saved = (uv / "uv.toml").read_bytes()
    record.chmod(0o400)
    call(*session, "remove", codes=(1,))
    expect((uv / "uv.toml").read_bytes() == saved, "a refused peer record protects aliased files")
    record.chmod(0o600)
    call(*session, "remove", "--home-only")
    call(*session, "remove")
    expect(not uv.exists() and (outside / "uv").is_symlink(),
           "remove empty directory created by first scope and preserve personal symlink")
    (outside / "uv").unlink()

    cargo = home / ".cargo"
    call("mkdir", "-p", str(cargo))
    cargo_before = set(cargo.iterdir())
    (outside / "cargo").symlink_to(cargo)
    linked = ("env", "CARGO_HOME=" + str(outside / "cargo"), *session)
    call(*linked, "apply", "--accept-user-overwrite")
    call(*linked, "apply", "--home-only", "--accept-user-overwrite")
    call(*linked, "remove")
    expect(all((cargo / name).is_file() for name in ("config.toml", "cooldown.toml")),
           "aliased Cargo settings stay installed")
    call(*linked, "remove", "--home-only")
    expect(set(cargo.iterdir()) == cargo_before, "last removal removes aliased Cargo files")
    call(*session, "apply", "--accept-user-overwrite", "--release-age-hours=48")
    call(*session, "apply", "--home-only", "--accept-user-overwrite", "--release-age-hours=72")
    call(*linked, "apply", "--accept-user-overwrite", "--release-age-hours=96")
    call(*session, "remove", "--home-only")
    files = json.loads(external.read_text())["files"]
    expect(all(str(outside / "cargo" / name) not in files and
               hashlib.sha256((cargo / name).read_bytes()).hexdigest() ==
               files[str(cargo / name)]["sha256"] for name in ("config.toml", "cooldown.toml")),
           "a new Cargo alias retains one current history per file")
    call(*session, "remove")
    expect(set(cargo.iterdir()) == cargo_before, "changing the Cargo alias leaves no extra files")
    (outside / "cargo").unlink()

    # The chosen Cargo directory can start out absent. Its default name
    # is a personal symlink and may disappear before uninstall.
    separate = Path("/home/cargo-dev")
    separate.mkdir(mode=0o700)
    os.chown(separate, owner.st_uid, owner.st_gid)
    call("ln", "-s", "rust", str(separate / ".cargo"))
    custom = ("env", "HOME=" + str(separate), "CARGO_HOME=" + str(separate / "rust"), *session)
    call(*custom, "apply")
    previous = external.read_bytes()
    call(*custom, "apply")
    expect(external.read_bytes() == previous, "unchanged Cargo path is stable after first creation")
    call(*custom, "apply", "--home-only", "--release-age-hours=72")
    call(*custom, "remove")
    call(*custom, "remove", "--home-only")
    expect(not (separate / "rust").exists(), "originally absent Cargo directory removed")
    call("mkdir", str(separate / "rust"))
    config = separate / "rust/config.toml"
    call("touch", str(config))
    config.write_bytes(b"[build]\njobs = 2\n")
    call(*custom, "apply", "--accept-user-overwrite")
    call(*custom, "apply", "--home-only", "--accept-user-overwrite")
    call("env", "HOME=" + str(separate), *session, "apply", "--home-only", "--accept-user-overwrite")
    call(*custom, "remove")
    (separate / ".cargo").unlink()
    call(*custom, "remove", "--home-only")
    expect(config.read_bytes() == b"[build]\njobs = 2\n" and not any(separate.rglob("*~")),
           "explicit Cargo path survives removal of unrelated default symlink")

    # Both names may be links. Neither is the owner of the history.
    call("ln", "-s", "rust", str(separate / ".cargo"))
    other = separate / "cargo-alt"
    call("ln", "-s", "rust", str(other))
    standalone = ("env", "HOME=" + str(separate), *session)
    call(*standalone, "apply", "--home-only", "--accept-user-overwrite")
    call("env", "CARGO_HOME=" + str(other), *standalone, "apply", "--home-only")
    other.unlink()
    call(*standalone, "remove", "--home-only")
    expect(config.read_bytes() == b"[build]\njobs = 2\n" and not any(separate.rglob("*~")),
           "a second symlink cannot orphan the personal file")
    (separate / ".cargo").unlink()
    call(*standalone, "apply", "--home-only")
    (separate / ".cargo").chmod(0o777)
    changed = ("env", "CARGO_HOME=" + str(separate / "fresh"), *standalone,
               "apply", "--home-only", "--release-age-hours=72")
    call(*changed, "--dry-run")
    call(*changed)
    # A different existing user configuration is independent as well.
    call(*custom, "apply", "--home-only", "--accept-user-overwrite")
    (separate / ".cargo").chmod(0o700)
    call(*standalone, "remove", "--home-only")
    expect(config.read_bytes() == b"[build]\njobs = 2\n", "distinct existing configuration restored")
    expect(not (separate / "fresh").exists(), "a new directory agrees with the preview")

    # Search permission suffices to identify the unused directory.
    parent = separate / "paths"
    call("mkdir", str(parent))
    old = parent / "old"
    call("env", "CARGO_HOME=" + str(old), *standalone, "apply", "--home-only")
    old.chmod(0o777)
    parent.chmod(0o100)
    call(*custom, "apply", "--home-only", "--accept-user-overwrite")
    parent.chmod(0o700)
    old.chmod(0o700)
    call(*standalone, "remove", "--home-only")
    expect(config.read_bytes() == b"[build]\njobs = 2\n", "search-only parent permits distinct configuration")

    # An untrusted ancestor can hide a link to the current directory.
    links = separate / "links"
    call("mkdir", str(links))
    call("ln", "-s", "../rust", str(links / "cargo"))
    prior = ("env", "CARGO_HOME=" + str(links / "cargo"), *standalone)
    call(*prior, "apply", "--home-only", "--accept-user-overwrite")
    previous = home_state(separate / "rust")
    links.chmod(0o777)
    call(*custom, "apply", "--home-only", "--release-age-hours=72", codes=(1,))
    expect(previous == home_state(separate / "rust"), "hidden alias blocks changes before writing")
    links.chmod(0o700)
    call(*prior, "apply", "--home-only", "--release-age-hours=96")
    call(*prior, "remove", "--home-only")
    expect(config.read_bytes() == b"[build]\njobs = 2\n" and not (separate / "rust/cooldown.toml").exists(),
           "trusted again, the original location remains removable")

    # A valid alias can resolve to bytes which cannot round-trip in JSON.
    odd = separate / os.fsdecode(b"cargo-\xff")
    call("mkdir", str(odd))
    for link in (".cargo", "cargo-alt"):
        call("ln", "-s", odd.name, str(separate / link))
    call(*standalone, "apply")
    previous = external.read_bytes()
    call("env", "CARGO_HOME=" + str(other), *standalone, "apply", codes=(1,))
    expect(external.read_bytes() == previous, "unrepresentable resolved path preserves previous record")
    call(*standalone, "remove")
    expect(not any(odd.iterdir()), "original alias remains removable")

    call(*session, "apply", "--home-only", "--accept-user-overwrite")
    previous = record.read_bytes()
    call(*session, "apply", "--accept-user-overwrite")
    call(*session, "apply", "--home-only", "--accept-user-overwrite")
    expect(record.read_bytes() == previous, "no-op first writer preserves policy time and record")
    call(*session, "remove")
    call(*session, "remove", "--home-only")

    npm.write_bytes(b"# personal\n")
    call(*session, "apply", "--accept-user-overwrite", "--release-age-hours=48")
    previous = external.read_bytes()
    for hours in (72, 48):
        call(*session, "apply", "--home-only", "--accept-user-overwrite", f"--release-age-hours={hours}")
    call(*session, "apply", "--accept-user-overwrite", "--release-age-hours=48")
    expect(external.read_bytes() == previous, "return to the initial window preserves an unchanged record")
    call(*session, "remove")
    call(*session, "remove", "--home-only")
    expect(npm.read_bytes() == b"# personal\n", "personal npm settings survive a return to the initial window")

    npm.write_bytes(b"")
    call(*session, "apply", "--accept-user-overwrite", "--release-age-hours=48")
    call(*session, "apply", "--accept-user-overwrite", "--home-only", "--release-age-hours=72")
    call(*session, "remove")
    call(*session, "remove", "--home-only")
    expect(npm.is_file() and npm.read_bytes() == b"", "original empty npm file preserved")
    npm.write_bytes(added)

    # An external path can be another spelling of the home record.
    alias = Path("/home/alias-config")
    alias.symlink_to(home / ".config")
    same = ("env", "XDG_CONFIG_HOME=" + str(alias), "sch")
    call(*same, "apply", "--home-only", "--accept-user-overwrite")
    call(*same, "remove", "--home-only")
    expect(not record.exists() and npm.read_bytes() == added, "a record cannot be its own peer")

    for hours in (48, 72, 96):
        scope = ["--home-only"] if hours == 72 else []
        call(*same, "apply", *scope, "--accept-user-overwrite", f"--release-age-hours={hours}")
    call(*same, "remove")
    expect(not record.exists() and not any(home.rglob("*~")) and npm.read_bytes() == added,
           "alternating scopes via an XDG alias keep one history")

    # Cleanup must compare resolved directories on both sides.
    linked_home = Path("/home/linked-dev")
    linked_home.symlink_to(home)
    session = ("env", "HOME=" + str(linked_home), *session)
    npm.write_bytes(b"ignore-scripts=false\n# synthetic private setting\n")
    before_npm = npm.read_bytes()
    for hours in (48, 72, 96, 120):
        scope = ["--home-only"] if hours in (72, 120) else []
        call(*session, "apply", *scope, "--accept-user-overwrite", f"--release-age-hours={hours}")
    call(*session, "remove", "--home-only")
    call(*session, "remove")
    expect(npm.read_bytes() == before_npm and not any(home.rglob("*~")) and not any(outside.rglob("*~")),
           "no personal backup is orphaned under a symlinked home")
    expect(not external.exists() and not record.exists() and snapshot() == before, "all scopes removed")
    print(f"RESULT: FAIL ({len(failures)})" if failures else "RESULT: PASS")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
