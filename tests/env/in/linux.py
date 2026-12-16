"""Ordinary persistent Linux account, a second user, and a shared profile.

Run only inside the disposable tests/env container. See tests/env/run.sh.
"""
import json
import os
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

    p = call("sch", "apply", "--agent-host")
    expect(all(msg in p.stderr for msg in ("all users", "Python sibling imports", "project cutoff")),
           "successful apply warns about both settings")
    profile(True, True)
    p = call("sch", "apply", "--agent-host", "--python-safe-path=false")
    expect("project cutoff" in p.stderr and "Python sibling imports" not in p.stderr,
           "apply warnings reflect overrides")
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
    for index, hours in enumerate((48, 72, 48, 72), 1):
        scope = ["--home-only"] if hours == 72 else []
        call(*session, "apply", *scope, f"--release-age-hours={hours}")
        result = json.loads(call(*session, "verify", "--json", codes=(0, 1)).stdout)
        windows = [r for r in result["rows"] if r["protection"] == "recorded release windows"]
        expect(result["min_age_hours"] == hours and len(windows) == int(index > 1),
               f"external XDG pass {index} checks the latest {hours}h request")
    record = Path("/home/dev/.config/supply-chain-hardening/record.json")
    previous = record.stat().st_mtime_ns
    call(*session, "apply", "--home-only", "--release-age-hours=72")
    expect(record.stat().st_mtime_ns == previous, "an identical repeat preserves the record timestamp")
    print(f"RESULT: FAIL ({len(failures)})" if failures else "RESULT: PASS")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
