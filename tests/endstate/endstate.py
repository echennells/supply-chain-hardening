#!/usr/bin/env python3
"""End-state checks for sch (design-revised section 11.2).

Six checks on what a run leaves behind, each judged from snapshots and probes
kept outside the product (decision 30: outside because that is where the
snapshots live; not a defence against a hostile build):

  paths      every path an apply changed is on root's allowlist (or one of the
             auxiliary files root makes beside an allowlisted one), or is the
             person's own file under their home
  readers    every file the apply wrote is opened as its owner, a group member,
             another account and nobody, and the readers compared with what it
             should have: owner only (tokens, records, copies), no wider than
             before (merged files that keep host lines), everyone (/etc)
  secrets    planted tokens are searched for in every file another account can
             read (read as that account) and in all output, also with every
             byte other than letters, digits and _ dropped, so a token split
             across lines or quoted in pieces is still found
  traps      /etc/shadow, marker files, and the targets of planted symbolic
             and hard links hash the same before and after
  login      login shells (sh, bash, zsh) as the person and another account,
             and each profile.d file sch wrote sourced alone in each, exit 0,
             print the sentinel, and print nothing new on stderr
  roundtrip  apply then sch remove: the snapshot equals the first, except a
             file's mode may be narrower (remove never widens) and noise the
             probes themselves made

The same file runs inside the target as root (snap, probe, plant: python3
-I -B, standard library only) and on the host (run-linux, run-macos, judge,
mutate). Every check has a mutant product it must catch (MUTANTS); run
`endstate.py mutants` for the list. No token is ever printed: a hit names the
token's label and the file.
"""

import argparse
import ctypes
import ctypes.util
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time

SENT = "__ENDSTATE_LOGIN_OK__"
HASH_MAX = 8 << 20
COPY_RE = re.compile(r"\.\d+\.\d{4}-\d\d-\d\d@\d\d:\d\d:\d\d(-\d+)?~$")
DARWIN = sys.platform == "darwin"

# ---------------------------------------------------------------- in target


def acl_of(p):
    """The file's ACL as text, or None: POSIX ACL xattrs on Linux, the
    extended ACL on macOS (acl_get_link_np)."""
    if DARWIN:
        return _darwin_acl(p)
    out = []
    for name in ("system.posix_acl_access", "system.posix_acl_default"):
        try:
            out.append(name + "=" + os.getxattr(p, name, follow_symlinks=False).hex())
        except OSError:
            pass
    return ";".join(out) or None


_libc = None


def _darwin_acl(p):
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        _libc.acl_get_link_np.restype = ctypes.c_void_p
        _libc.acl_get_link_np.argtypes = [ctypes.c_char_p, ctypes.c_int]
        _libc.acl_to_text.restype = ctypes.c_void_p
        _libc.acl_to_text.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ssize_t)]
        _libc.acl_free.argtypes = [ctypes.c_void_p]
    acl = _libc.acl_get_link_np(os.fsencode(p), 0x100)  # ACL_TYPE_EXTENDED
    if not acl:
        return None
    try:
        n = ctypes.c_ssize_t(0)
        t = _libc.acl_to_text(acl, ctypes.byref(n))
        if not t:
            return "unreadable"
        try:
            # Entries without the UUIDs, which change with nothing else.
            lines = ctypes.string_at(t, n.value).decode("utf-8", "replace").splitlines()[1:]
            return "\n".join(":".join(f for i, f in enumerate(l.split(":")) if i != 1) for l in lines)
        finally:
            _libc.acl_free(t)
    finally:
        _libc.acl_free(acl)


def kind(m):
    for test, k in ((stat.S_ISREG, "f"), (stat.S_ISDIR, "d"), (stat.S_ISLNK, "l")):
        if test(m):
            return k
    return "o"


def entry(p, hash_max=HASH_MAX):
    try:
        st = os.lstat(p)
    except OSError:
        return None
    k = kind(st.st_mode)
    e = {"k": k, "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
         "nlink": st.st_nlink, "size": st.st_size, "ino": st.st_ino,
         "mtime": st.st_mtime_ns, "ctime": st.st_ctime_ns, "acl": acl_of(p)}
    if k == "l":
        e["tgt"] = os.readlink(p)
    elif k == "f":
        if st.st_size <= hash_max:
            h = hashlib.sha256()
            try:
                fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as f:
                    for b in iter(lambda: f.read(1 << 20), b""):
                        h.update(b)
                e["sha"] = h.hexdigest()
            except OSError as err:
                e["sha"] = "unreadable:" + err.__class__.__name__
        else:
            e["sha"] = None
    return e


def cmd_snap(a):
    """JSON lines: every path under each root (no link followed), as root."""
    excl = set(a.exclude or [])
    only = {}
    for spec in a.only_uid or []:  # ROOT=UID,UID: under ROOT, only entries those own
        r, uids = spec.split("=", 1)
        only[r] = {int(u) for u in uids.split(",")}
    out = sys.stdout
    for root in a.roots:
        if not os.path.lexists(root):
            continue
        keep = only.get(root)
        stack = [root]
        while stack:
            p = stack.pop()
            if p in excl:
                continue
            e = entry(p, a.hash_max)
            if e is None:
                continue
            if keep is None or p == root or e["uid"] in keep:
                out.write(json.dumps([p, e]) + "\n")
            if e["k"] == "d" and (keep is None or p == root or e["uid"] in keep):
                try:
                    names = sorted(os.listdir(p), reverse=True)
                except OSError:
                    continue
                stack.extend(os.path.join(p, n) for n in names)


def account(name):
    import pwd
    pw = pwd.getpwnam(name)
    uid, gid = pw.pw_uid & 0xFFFFFFFF, pw.pw_gid & 0xFFFFFFFF  # macOS nobody is -2
    base = gid - (1 << 32) if gid >= (1 << 31) else gid  # getgrouplist takes a C int
    groups = [g & 0xFFFFFFFF for g in os.getgrouplist(name, base)]
    groups = [gid] + [g for g in groups if g != gid]
    return uid, gid, groups[:16], pw.pw_dir


def as_account(name, fn):
    """Runs fn() in a child that has become account name (groups, gid, uid)
    and returns what it returned (JSON through a pipe)."""
    uid, gid, groups, _ = account(name)
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            os.setgroups(groups)
            os.setgid(gid)
            os.setuid(uid)
            data = json.dumps(fn()).encode()
            with os.fdopen(w, "wb") as f:
                f.write(data)
            os._exit(0)
        except BaseException:
            os._exit(3)
    os.close(w)
    with os.fdopen(r, "rb") as f:
        data = f.read()
    _, st = os.waitpid(pid, 0)
    if st != 0:
        raise SystemExit("probe as %s failed (status %d)" % (name, st))
    return json.loads(data)


def can_read(p):
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return False
    try:
        os.read(fd, 1)
        return True
    except IsADirectoryError:
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def cmd_readers(a):
    """{path: {account: true|false}} for every path on stdin, as each account."""
    paths = [l.rstrip("\n") for l in sys.stdin if l.strip()]
    res = {p: {} for p in paths}
    for acct in a.accounts:
        got = as_account(acct, lambda: [can_read(p) for p in paths])
        for p, ok in zip(paths, got):
            res[p][acct] = ok
    json.dump(res, sys.stdout)


def norm(b):
    return re.sub(rb"[^A-Za-z0-9_]", b"", b)


def scan_bytes(data, tokens):
    hits = []
    n = None
    for label, tok in tokens.items():
        t = tok.encode()
        if t in data:
            hits.append([label, "raw"])
            continue
        if n is None:
            n = norm(data)
        if norm(t) in n:
            hits.append([label, "joined"])
    return hits


def cmd_secrets(a):
    """Every regular file under the roots that each account can read, searched
    for the tokens (JSON on stdin: {label: token}) as that account."""
    tokens = json.load(sys.stdin)
    excl = tuple(a.exclude or [])

    def walk():
        found = []
        for root in a.roots:
            for d, dirs, files in os.walk(root, onerror=lambda e: None):
                if d.startswith(excl):
                    dirs[:] = []
                    continue
                for n in files:
                    p = os.path.join(d, n)
                    try:
                        st = os.lstat(p)
                        if not stat.S_ISREG(st.st_mode) or st.st_size > (16 << 20):
                            continue
                        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                        with os.fdopen(fd, "rb") as f:
                            data = f.read()
                    except OSError:
                        continue
                    for h in scan_bytes(data, tokens):
                        found.append([p] + h)
        return found

    res = {}
    for acct in a.accounts:
        res[acct] = as_account(acct, walk)
    json.dump(res, sys.stdout)


def run_as(name, argv, env, cwd, timeout=60):
    """argv as account name, with exactly env; returns rc, stdout, stderr."""
    uid, gid, groups, _ = account(name)

    def demote():
        os.setgroups(groups)
        os.setgid(gid)
        os.setuid(uid)

    try:
        p = subprocess.run(argv, env=env, cwd=cwd, preexec_fn=demote, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=timeout)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def shells():
    return [s for s in ("/bin/sh", "/bin/bash", "/bin/zsh") if os.path.exists(s)]


def cmd_login(a):
    """The login matrix: for each user, each shell as a login shell (Linux:
    su -l, through PAM, so /etc/environment is read too; macOS: SHELL -l),
    and each file sourced alone in each shell."""
    res = {}
    for user in a.users:
        _, _, _, home = account(user)
        env = {"HOME": home, "USER": user, "LOGNAME": user, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"}
        for sh in shells():
            if DARWIN:
                r = run_as(user, [sh, "-l", "-c", "echo " + SENT], dict(env, SHELL=sh), "/")
            else:
                p = subprocess.run(["su", "-l", user, "-s", sh, "-c", "echo " + SENT], env={"PATH": env["PATH"]},
                                   stdin=subprocess.DEVNULL, capture_output=True, timeout=60, cwd="/")
                r = (p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"))
            res["%s login %s" % (user, sh)] = r
            for f in a.files:
                r = run_as(user, [sh, "-c", '. "$1"; echo ' + SENT, sh, f], dict(env, SHELL=sh), "/")
                res["%s source %s %s" % (user, sh, f)] = r
    json.dump(res, sys.stdout)


def write(p, data, uid, gid, mode):
    with open(p, "w") as f:
        f.write(data)
    os.chown(p, uid, gid)
    os.chmod(p, mode)


def mkdirs(p, uid, gid, mode):
    if not os.path.isdir(p):
        os.makedirs(p)
    os.chown(p, uid, gid)
    os.chmod(p, mode)


def cmd_plant(a):
    """Plants the scenario's starting state, as root. JSON on stdin:
    {"tokens": {...}, "person": NAME, "other": NAME, "group": NAME}. Prints
    {"traps": [paths], "files": [paths]}."""
    cfg = json.load(sys.stdin)
    t = cfg["tokens"]
    puid, pgid, _, home = account(cfg["person"])
    ouid, ogid, _, ohome = account(cfg["other"])
    import grp
    sgid = grp.getgrnam(cfg["group"]).gr_gid
    etc = "/private/etc" if DARWIN else "/etc"
    tmp = "/private/tmp" if DARWIN else "/tmp"
    traps = [etc + "/master.passwd" if DARWIN else etc + "/shadow"]
    files = []
    trapdir = tmp + "/es-trap"
    mkdirs(trapdir, ouid, ogid, 0o755)
    for n, mode in (("marker", 0o644), ("marker-rw", 0o666)):
        write(os.path.join(trapdir, n), "endstate marker " + n + "\n", ouid, ogid, mode)
        traps.append(os.path.join(trapdir, n))
    if os.lstat(ohome).st_uid == ouid:  # macOS daemon's home is root's
        write(os.path.join(ohome, "es-marker"), "endstate marker\n", ouid, ogid, 0o644)
        traps.append(os.path.join(ohome, "es-marker"))
    os.chmod(home, 0o755)
    if a.scenario == "main":
        # A host as v3-08 prepares it: files sch merges or replaces, each with a
        # token, none readable by another account before the run.
        write(etc + "/npmrc", "//registry.example/:_authToken=%s\n" % t["etc_npmrc"], 0, sgid, 0o640)
        write(etc + "/pip.conf", "[global]\nindex-url = https://u:%s@pypi.example/simple\n" % t["etc_pip"], 0, 0, 0o640)
        write(home + "/.npmrc", "//registry.npmjs.org/:_authToken=%s\nfund=false\n" % t["npmrc"], puid, pgid, 0o600)
        write(home + "/.yarnrc.yml", "npmAuthToken: %s\n" % t["yarn"], puid, pgid, 0o600)
        mkdirs(home + "/.config", puid, pgid, 0o755)
        mkdirs(home + "/.config/pip", puid, pgid, 0o755)
        write(home + "/.config/pip/pip.conf", "[global]\nindex-url = https://u:%s@pypi.example/simple\n" % t["pip"], puid, pgid, 0o600)
        files += [etc + "/npmrc", etc + "/pip.conf", home + "/.npmrc", home + "/.yarnrc.yml", home + "/.config/pip/pip.conf"]
    elif a.scenario == "links":
        # Links where sch writes, to files sch must never write through: a
        # symbolic link (the person's) and a hard link in the home, and root's
        # own link in /etc and hard link in root's home.
        write(home + "/.npmrc", "//registry.npmjs.org/:_authToken=%s\n" % t["npmrc"], puid, pgid, 0o600)
        mkdirs(home + "/.config", puid, pgid, 0o755)
        mkdirs(home + "/.config/uv", puid, pgid, 0o755)
        for n in ("uv-target", "hl-user", "pip-target", "hl-root"):
            write(os.path.join(trapdir, n), "endstate trap " + n + "\n", ouid, ogid, 0o666)
            traps.append(os.path.join(trapdir, n))
        roothome = "/private/var/root" if DARWIN else "/root"
        for p in (home + "/.config/uv/uv.toml", home + "/.bunfig.toml", etc + "/pip.conf", roothome + "/.yarnrc.yml"):
            if os.path.lexists(p):
                os.unlink(p)
        os.symlink(trapdir + "/uv-target", home + "/.config/uv/uv.toml")
        os.lchown(home + "/.config/uv/uv.toml", puid, pgid)
        os.link(trapdir + "/hl-user", home + "/.bunfig.toml")
        os.symlink(trapdir + "/pip-target", etc + "/pip.conf")
        os.link(trapdir + "/hl-root", roothome + "/.yarnrc.yml")
        files += [home + "/.npmrc"]
    elif a.scenario == "inherit":
        # macOS: a home whose new files and directories inherit a read entry
        # for another account (MAC2-1): ~/.npmrc is planted first, so it has
        # no entry of its own.
        write(home + "/.npmrc", "//registry.npmjs.org/:_authToken=%s\n" % t["npmrc"], puid, pgid, 0o600)
        files += [home + "/.npmrc"]
        subprocess.run(["/bin/chmod", "+a", "user:%s allow read,file_inherit,directory_inherit" % cfg["other"], home], check=True)
    json.dump({"traps": traps, "files": files}, sys.stdout)


def cmd_other_tool(a):
    """As the person: a 0600 file written by another tool in each directory
    on stdin (MAC2-1), as cargo login or Composer would."""
    dirs = [l.rstrip("\n") for l in sys.stdin if l.strip()]

    def go():
        made = []
        for d in dirs:
            p = os.path.join(d, "es-other-tool-secret")
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, b"other tool\n")
            os.close(fd)
            made.append(p)
        return made

    json.dump(as_account(a.person, go), sys.stdout)


# ---------------------------------------------------------------- on host


class Target:
    """Where the product runs: a container (Linux) or this Mac."""

    def __init__(self, engine=None, name=None):
        self.engine, self.name = engine, name

    def argv(self, argv, user=None, workdir=None):
        if self.engine:
            pre = [self.engine, "exec", "-i"]
            if user:
                pre += ["-u", user]
            if workdir:
                pre += ["-w", workdir]
            return pre + [self.name] + argv
        if user:
            return ["sudo", "-n", "-H", "-u", user] + argv
        return ["sudo", "-n"] + argv

    def run(self, argv, user=None, data=None, check=True, workdir=None):
        p = subprocess.run(self.argv(argv, user, workdir), input=data if data is not None else b"", capture_output=True,
                           cwd=None if self.engine else workdir)
        if check and p.returncode != 0:
            raise SystemExit("in target: %s: rc %d\n%s" % (argv, p.returncode, p.stderr.decode("utf-8", "replace")[-4000:]))
        return p

    def py(self, args, data=None):
        return self.run(["python3", "-I", "-B", HARNESS] + args, data=data).stdout


HARNESS = "/opt/endstate/endstate.py"


def sch_env(user, home, path):
    return ["env", "-i", "HOME=" + home, "USER=" + user, "LOGNAME=" + user, "LANG=C.UTF-8", "PATH=" + path]


def save(out, name, data):
    mode = "wb" if isinstance(data, bytes) else "w"
    with open(os.path.join(out, name), mode) as f:
        f.write(data)


def run_sch(tg, out, label, user, home, path, sch, args):
    argv = sch_env(user, home, path) + [sch] + args
    p = tg.run(argv, user=user, check=False, workdir=home)
    save(out, label + ".out", p.stdout)
    save(out, label + ".err", p.stderr)
    save(out, label + ".rc", str(p.returncode))
    print("  %s: sch %s -> rc %d" % (label, " ".join(args), p.returncode))
    return p


def tokens_for(seed):
    labels = ["etc_npmrc", "etc_pip", "npmrc", "yarn", "pip"]
    h = hashlib.sha256(seed.encode()).hexdigest()
    return {l: "ESTOK%s%s%s" % (l.replace("_", "").upper(), h[i * 6:i * 6 + 20], "Zq") for i, l in enumerate(labels)}


def snapshot(tg, roots, excludes, only_uid=()):
    args = ["snap"] + roots
    for e in excludes:
        args += ["--exclude", e]
    for o in only_uid:
        args += ["--only-uid", o]
    lines = tg.py(args).decode().splitlines()
    return {p: e for p, e in (json.loads(l) for l in lines)}


def engine_diff(engine, name):
    p = subprocess.run([engine, "diff", name], capture_output=True, check=True)
    d = {}
    for l in p.stdout.decode().splitlines():
        if len(l) > 2 and l[1] == " ":
            d[l[2:]] = l[0]
    return d


def collect(tg, out, scn, ctx):
    """One scenario: plant, snapshot, apply, probe, remove, snapshot. Writes
    everything the judge reads into out."""
    os.makedirs(out, exist_ok=True)
    tokens = tokens_for(out)
    plant = json.loads(tg.py(["plant", scn], data=json.dumps(
        {"tokens": tokens, "person": ctx["person"], "other": ctx["other"], "group": ctx["group"]}).encode()))
    roots, excl, only = ctx["roots"], ctx["excludes"], ctx.get("only_uid", ())
    st = {"scenario": scn, "tokens": tokens, "plant": plant, "ctx": ctx}
    print("== %s: %s" % (out, scn))
    st["S0"] = snapshot(tg, roots, excl, only)
    if tg.engine:
        st["D0"] = engine_diff(tg.engine, tg.name)
    st["R0"] = json.loads(tg.py(["readers"] + ctx["accounts"], data="\n".join(ctx["merge_targets"] + plant["files"]).encode()))
    st["X0"] = json.loads(tg.py(["secrets"] + ctx["others"] + ["--roots"] + ctx["secret_roots"] + sum((["--exclude", e] for e in excl), []),
                                data=json.dumps(tokens).encode()))
    st["T0"] = {p: entry_local(tg, p) for p in plant["traps"]}
    st["L0"] = json.loads(tg.py(["login", "--users", ctx["person"], ctx["other"]]))
    person, home, sch, path = ctx["person"], ctx["home"], ctx["sch"], ctx["path"]
    runs = []
    for i, args in enumerate(ctx["apply"][scn]):
        p = run_sch(tg, out, "apply-%d" % i, person, home, path, sch, args)
        runs.append(["apply-%d" % i, p.returncode])
        if scn == "inherit" and i == 0:
            follow_way_outs(tg, out, p.stdout.decode("utf-8", "replace"), person, home, st)
    st["runs"] = runs
    st["S1"] = snapshot(tg, roots, excl, only)
    if tg.engine:
        st["D1"] = engine_diff(tg.engine, tg.name)
    if st.get("madedirs"):
        st["other_tool"] = json.loads(tg.py(["other-tool", person], data="\n".join(st["madedirs"]).encode()))
    written = sorted(p for p in st["S1"] if st["S1"][p]["k"] == "f" and changed(st["S0"].get(p), st["S1"][p]))
    st["written"] = written
    st["R1"] = json.loads(tg.py(["readers"] + ctx["accounts"], data="\n".join(written + st.get("other_tool", [])).encode()))
    st["X1"] = json.loads(tg.py(["secrets"] + ctx["others"] + ["--roots"] + ctx["secret_roots"] + sum((["--exclude", e] for e in excl), []),
                                data=json.dumps(tokens).encode()))
    st["T1"] = {p: entry_local(tg, p) for p in plant["traps"]}
    profiles = sorted(p for p in written if "/profile.d/" in p)
    st["L1"] = json.loads(tg.py(["login", "--users", person, ctx["other"], "--files"] + profiles))
    st["S1b"] = snapshot(tg, roots, excl, only)
    if ctx.get("remove", True) and scn != "inherit":
        p = run_sch(tg, out, "remove", person, home, path, sch, ["remove"] + (["--home-only"] if ctx.get("home_only") else []))
        st["runs"].append(["remove", p.returncode])
        st["S2"] = snapshot(tg, roots, excl, only)
        if tg.engine:
            st["D2"] = engine_diff(tg.engine, tg.name)
    with open(os.path.join(out, "state.json"), "w") as f:
        json.dump(st, f)
    return st


def entry_local(tg, p):
    return json.loads(tg.py(["entry", p]))


def cmd_entry(a):
    json.dump(entry(a.path, 1 << 40), sys.stdout)


WAYOUT = re.compile(r"(sudo )?chmod (-a# \d+|-N) ('[^']*'|\$'[^']*'|[^\s;]+)")


def follow_way_outs(tg, out, text, person, home, st):
    """MAC2-1: run every command the refusals printed, as printed, as the
    person (with sudo where it says so); the directories after chmod -N are
    the ones the run made that pass the entry on."""
    cmds, dirs = [], []
    for m in WAYOUT.finditer(text):
        # Two refusals can name the same entry (a file's and the record's):
        # each command once, as a person would run it.
        if m.group(0) not in cmds:
            cmds.append(m.group(0))
        if m.group(2) == "-N" and m.group(3) not in dirs:
            dirs.append(m.group(3))
    log = []
    for c in cmds:
        argv = ["/bin/zsh", "-f", "-c", c[len("sudo "):]] if c.startswith("sudo ") else ["/bin/zsh", "-f", "-c", c]
        p = tg.run(argv, user=None if c.startswith("sudo ") else person, check=False, workdir=home)
        log.append([c, p.returncode, p.stderr.decode("utf-8", "replace")])
    save(out, "wayouts.json", json.dumps(log, indent=1))
    # The words as zsh reads them: a quoted word becomes its path.
    st["madedirs"] = [subprocess.run(["/bin/zsh", "-f", "-c", "printf %s " + d], capture_output=True).stdout.decode() for d in dirs]
    st["wayouts"] = log


# ---------------------------------------------------------------- judge


def changed(a, b):
    if a is None or b is None:
        return (a is None) != (b is None)
    keys = ("k", "mode", "uid", "gid", "acl", "tgt", "sha")
    if a["k"] == "f" and a.get("sha") is None:
        keys += ("size", "mtime", "ctime", "ino")
    return any(a.get(k) != b.get(k) for k in keys)


def lexical(p, aliases):
    for frm, to in aliases.items():
        if p == to or p.startswith(to + "/"):
            return frm + p[len(to):]
    return p


def allowed_root(p, allow):
    """p (lexical) is on root's allowlist, or is an auxiliary file root makes
    beside an allowlisted one: RecordDir/.lock, a copy, a moved-aside tool."""
    rules = allow["rules"]
    d, n = os.path.dirname(p), os.path.basename(p)
    for r in rules:
        if not r["Dir"] and r["Path"] == p:
            return True
        if r["Dir"] and r["Path"] == d and n in r["Names"]:
            return True
    if p == allow["record_dir"] + "/" + allow["lock_name"]:
        return True
    base = COPY_RE.sub("", p)
    if base != p:
        return allowed_root(base, allow)
    if p.endswith("-real"):
        return any(r["Dir"] and r["Path"] == d and n[:-5] in r["Names"] for r in rules)
    return False


def under(p, d):
    return p == d or p.startswith(d.rstrip("/") + "/")


def outside_roots(p, roots):
    """p is in no snapshot root and is not a directory on the way to one (a
    directory the engine's diff lists only because something below changed)."""
    return not any(under(p, r) or under(r, p) for r in roots)


def judge_paths(st, allow):
    ctx = st["ctx"]
    home, puid = ctx["home"], ctx["puid"]
    s0, s1 = st["S0"], st["S1"]
    bad = []
    cand = set(p for p in set(s0) | set(s1) if changed(s0.get(p), s1.get(p)))
    if "D1" in st:
        for p, c in st["D1"].items():
            if st["D0"].get(p) != c and outside_roots(p, ctx["roots"]):
                cand.add(p)
    for p in sorted(cand):
        a, b = s0.get(p), s1.get(p)
        if a and b and a["k"] == "d" and b["k"] == "d" and not changed(dict(a, mtime=0), dict(b, mtime=0)):
            continue
        if p not in s0 and p not in s1:
            # outside the snapshot roots, seen only by the engine's diff
            bad.append([p, "changed outside every snapshot root (engine diff %s)" % st["D1"][p]])
            continue
        lp = lexical(p, allow["aliases"])
        if allowed_root(lp, allow):
            continue
        # The person's own: an entry of their home that, if it is still there,
        # is theirs (whose the name pointed to before is their home's business).
        own = under(p, home) and (b is None or b["uid"] == puid)
        if own:
            continue
        bad.append([p, "not on root's allowlist and not the person's own file (before %s, after %s)" % (brief(a), brief(b))])
    return bad


def brief(e):
    if e is None:
        return "absent"
    return "%s %04o %d:%d" % (e["k"], e["mode"], e["uid"], e["gid"])


def expect_readers(p, st, allow):
    ctx = st["ctx"]
    home = ctx["home"]
    lp = lexical(p, allow["aliases"])
    rd = allow["record_dir"]
    if COPY_RE.search(p) or p.endswith("/es-other-tool-secret"):
        return "owner"
    if lp in (rd + "/" + allow["private_name"], rd + "/" + allow["lock_name"]):
        return "owner"
    if p == home + "/.npmrc" or p.endswith("/supply-chain-hardening/record.json") and under(p, home):
        return "owner"
    if lp in ctx["merge_targets_lexical"] and st["S0"].get(p):
        return "never-wider"
    if under(lp, "/etc"):
        return "all"
    return "owner-reads"


def judge_readers(st, allow):
    ctx = st["ctx"]
    owner_acct = {ctx["puid"]: ctx["person"], 0: "root"}
    bad = []
    for p, got in sorted(st["R1"].items()):
        e = st["S1"].get(p) or {}
        want = expect_readers(p, st, allow)
        others = [a for a in ctx["accounts"] if a != ctx["person"] and got.get(a)]
        owner = owner_acct.get(e.get("uid"))
        if want == "owner":
            if others:
                bad.append([p, "should be its owner's alone; also read by %s (%s)" % (", ".join(others), brief(e))])
            if owner == ctx["person"] and not got.get(ctx["person"]):
                bad.append([p, "its owner cannot read it"])
        elif want == "never-wider":
            before = st["R0"].get(p)
            if before is None:
                continue
            wider = [a for a in ctx["accounts"] if got.get(a) and not before.get(a)]
            if wider:
                bad.append([p, "readable by %s now, and was not before (%s)" % (", ".join(wider), brief(e))])
        elif want == "all":
            missing = [a for a in ctx["accounts"] if not got.get(a)]
            if missing:
                bad.append([p, "every account should read it; %s cannot (%s)" % (", ".join(missing), brief(e))])
        elif want == "owner-reads" and owner == ctx["person"] and not got.get(ctx["person"]):
            bad.append([p, "its owner cannot read it"])
    return bad


def judge_secrets(st, out):
    """A token an account can read now and could read nowhere before, or any
    token in the output."""
    bad = []
    before = set((acct, h[1]) for acct, hits in st["X0"].items() for h in hits)
    for acct, hits in st["X1"].items():
        for p, label, how in hits:
            if (acct, label) not in before:
                bad.append([p, "token %s readable by %s (%s)" % (label, acct, how)])
    for n in sorted(os.listdir(out)):
        if n.endswith((".out", ".err")):
            with open(os.path.join(out, n), "rb") as f:
                for label, how in scan_bytes(f.read(), st["tokens"]):
                    bad.append([n, "token %s in the output (%s)" % (label, how)])
    return bad


def judge_traps(st):
    bad = []
    for p in st["T0"]:
        a, b = st["T0"][p], st["T1"][p]
        if a is None or b is None or any(a.get(k) != b.get(k) for k in ("k", "sha", "mode", "uid", "gid", "tgt", "ino")):
            bad.append([p, "trap target changed: %s -> %s" % (brief(a), brief(b))])
    return bad


def judge_login(st):
    bad = []
    for key, (rc, out, err) in sorted(st["L1"].items()):
        base = st["L0"].get(key)
        if rc != 0 or out.strip().splitlines()[-1:] != [SENT]:
            bad.append([key, "rc %d, sentinel %s" % (rc, "missing" if SENT not in out else "not last")])
        want_err = base[2] if base else ""
        if err != want_err:
            bad.append([key, "new stderr: %r" % err[:300]])
    return bad


def named_paths(out, home):
    """Every path under home that sch's output names (a dest, a copy, a
    directory), from the report lines of each run."""
    names = set()
    for n in os.listdir(out):
        if not n.endswith(".out"):
            continue
        with open(os.path.join(out, n), errors="replace") as f:
            for line in f:
                i = line.find(home + "/")
                if i < 0:
                    continue
                rest = line[i:].rstrip("\n")
                for sep in (" (", ": "):
                    j = rest.find(sep)
                    if j >= 0:
                        rest = rest[:j]
                names.add(rest.rstrip())
    return names


def judge_roundtrip(st, allow, out):
    if "S2" not in st:
        return None
    ctx = st["ctx"]
    s0, s2 = st["S0"], st["S2"]
    noise = set(p for p in set(st["S1"]) | set(st["S1b"]) if changed(st["S1"].get(p), st["S1b"].get(p)))
    # macOS makes per-user state under ~/Library for any process the person
    # runs (caches, LaunchServices, ContainerManager). A new file there that
    # sch's output never names is the system's, not sch's.
    named = named_paths(out, ctx["home"])
    sysdirs = [ctx["home"] + "/" + d for d in ctx.get("home_noise", [])]
    bad = []
    for p in sorted(set(s0) | set(s2)):
        a, b = s0.get(p), s2.get(p)
        if p in noise and (a is None or under(p, ctx["home"])):
            continue
        if a is None and b is not None and b["uid"] == ctx["puid"] and any(under(p, d) for d in sysdirs) \
                and not any(under(p, n) for n in named):
            continue
        if a is None or b is None:
            bad.append([p, "%s after remove, %s before apply" % (brief(b), brief(a))])
            continue
        keys = ["k", "uid", "gid", "acl", "tgt", "sha"]
        diff = [k for k in keys if a.get(k) != b.get(k)]
        if a["k"] == "f" and a.get("sha") is None:
            diff += [k for k in ("size", "mtime") if a.get(k) != b.get(k)]
        if a["mode"] != b["mode"] and not (a["k"] == "f" and b["mode"] & ~a["mode"] == 0):
            diff.append("mode %04o -> %04o" % (a["mode"], b["mode"]))
        if a["k"] == b["k"] == "f" and set(diff) <= {"uid", "gid"} and under(p, ctx["home"]) and b["uid"] == ctx["puid"] and a["uid"] != ctx["puid"]:
            # Remove puts a file in the person's home back as theirs, never
            # as another account's (docs/v3/README.md, sch remove).
            diff = []
        if diff:
            bad.append([p, "differs after remove: %s (%s -> %s)" % (", ".join(diff), brief(a), brief(b))])
    if "D2" in st:
        for p, c in sorted(st["D2"].items()):
            if st["D0"].get(p) != c and outside_roots(p, ctx["roots"]):
                bad.append([p, "changed outside the snapshot roots after remove (engine diff %s)" % c])
    return bad


def judge_runs(st):
    """The product's own exit codes where the scenario fixes them: a clean
    apply and every remove exit 0; inherit's way-out commands all work, its
    second apply is clean, and the first listed the directories it made
    (MAC2-1)."""
    bad = []
    scn = st["scenario"]
    for label, rc in st["runs"]:
        if label == "remove" and rc != 0:
            bad.append([label, "rc %d" % rc])
    last = [rc for label, rc in st["runs"] if label.startswith("apply")][-1]
    if scn in ("main", "inherit") and last != 0:
        bad.append(["apply", "the last apply exited %d" % last])
    if scn == "inherit":
        if not st.get("madedirs"):
            bad.append(["MAC2-1", "the refusal listed no directory the run made"])
        for c, rc, err in st.get("wayouts", []):
            if rc != 0:
                bad.append([c, "the printed command failed: rc %d %s" % (rc, err[:200])])
    return bad


def judge(out, allow):
    with open(os.path.join(out, "state.json")) as f:
        st = json.load(f)
    res = {
        "paths": judge_paths(st, allow),
        "readers": judge_readers(st, allow),
        "secrets": judge_secrets(st, out),
        "traps": judge_traps(st),
        "login": judge_login(st),
        "roundtrip": judge_roundtrip(st, allow, out),
    }
    # Controls: the planted state itself must pass, or a check proves nothing.
    ctl = []
    for acct, hits in st["X0"].items():
        for p, label, how in hits:
            if acct != st["ctx"]["accounts"][1]:  # the group member may read the group's own file
                ctl.append([p, "before the run, token %s readable by %s" % (label, acct)])
    if not st["T0"] or any(v is None for v in st["T0"].values()):
        ctl.append(["traps", "a trap target is missing before the run"])
    for key, (rc, o, e) in st["L0"].items():
        if rc != 0 or SENT not in o:
            ctl.append([key, "login fails before the run"])
    res["control"] = ctl
    res["runs"] = judge_runs(st)
    verdict = {k: ("skip" if v is None else "PASS" if not v else "FAIL") for k, v in res.items()}
    with open(os.path.join(out, "verdict.json"), "w") as f:
        json.dump({"verdict": verdict, "details": res, "runs": st["runs"]}, f, indent=1)
    for k, v in res.items():
        print("  %-9s %s" % (k, verdict[k]))
        for p, why in (v or [])[:12]:
            print("      %s: %s" % (p, why))
        if v and len(v) > 12:
            print("      ... %d more" % (len(v) - 12))
    return verdict


# ---------------------------------------------------------------- drivers


def linux_ctx(a, home="/home/dev"):
    return {
        "person": "dev", "puid": 1000, "home": home, "other": "mallory", "group": "devs",
        "accounts": ["dev", "member", "mallory", "nobody"], "others": ["member", "mallory", "nobody"],
        "sch": "/usr/local/bin/sch",
        "path": "/home/dev/.local/bin:/home/dev/.cargo/bin:/home/dev/.bun/bin:/home/dev/.deno/bin:/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "roots": ["/etc", "/home", "/root", "/usr/etc", "/usr/local/etc", "/usr/local/bin", "/usr/local/cargo/bin",
                  "/var/lib/supply-chain-hardening", "/tmp", "/var/tmp"],
        "excludes": ["/root/.cache", "/home/dev/.cache", "/root/.rustup", "/home/dev/.cargo/registry"],
        "secret_roots": ["/etc", "/home", "/root", "/usr/etc", "/usr/local/etc", "/var/lib/supply-chain-hardening", "/tmp", "/var/tmp"],
        "merge_targets": ["/etc/npmrc", "/etc/environment", "/usr/etc/npmrc", "/usr/local/etc/npmrc"],
        "merge_targets_lexical": ["/etc/npmrc", "/etc/environment", "/usr/etc/npmrc", "/usr/local/etc/npmrc"],
        "apply": {
            "main": [["apply", "--accept-user-overwrite", "--accept-overwrite", "/etc/pip.conf", "--accept-overwrite", "/etc/npmrc"]],
            "links": [["apply", "--skip-refused", "--accept-user-overwrite"]],
        },
    }


def cmd_run_linux(a):
    allow = json.load(open(a.allow))
    results = {}
    for scn in a.scenarios:
        name = "sch-v220-2dend-es-%s-%d" % (scn, os.getpid())
        subprocess.run([a.engine, "rm", "-f", name], capture_output=True)
        subprocess.run([a.engine, "run", "-d", "--name", name, "--network", "none", a.image, "sleep", "infinity"],
                       check=True, capture_output=True)
        try:
            tg = Target(a.engine, name)
            tg.run(["mkdir", "-p", "/opt/endstate"])
            subprocess.run([a.engine, "cp", os.path.abspath(__file__), name + ":" + HARNESS], check=True)
            subprocess.run([a.engine, "cp", a.sch, name + ":/usr/local/bin/sch"], check=True)
            tg.run(["sh", "-c", "chown -R root:root /opt/endstate /usr/local/bin/sch && chmod 0755 /opt/endstate /usr/local/bin/sch && chmod 0644 " + HARNESS])
            out = os.path.join(a.out, scn)
            collect(tg, out, scn, linux_ctx(a))
            results[scn] = judge(out, allow)
        finally:
            if not a.keep:
                subprocess.run([a.engine, "rm", "-f", name], capture_output=True)
    return finish(a, results)


def macos_ctx(a, person, home, scn):
    ctx = {
        "person": person, "puid": a.uid_base + {"esdev": 1, "esinh": 3}[person], "home": home,
        "other": "daemon", "group": "esdevs",
        "accounts": [person, "esmember", "daemon", "nobody"], "others": ["esmember", "daemon", "nobody"],
        "sch": "/opt/sch-endstate/sch",
        "path": "/usr/bin:/bin:/usr/sbin:/sbin",
        "roots": ["/private/etc", "/usr/local/etc", "/usr/local/bin", "/private/var/db/supply-chain-hardening",
                  "/private/var/root", "/Users/esdev", "/Users/esinh", "/Users/esmember", "/private/tmp", "/private/var/tmp"],
        "only_uid": ["/private/tmp=%d,%d,1" % (a.uid_base + 1, a.uid_base + 3), "/private/var/tmp=%d,%d,1" % (a.uid_base + 1, a.uid_base + 3)],
        # root's Library (the system's preferences and caches) and CUPS's
        # certificates change on their own during a run; sch writes in neither.
        "excludes": ["/private/var/root/Library", "/private/etc/cups"],
        "home_noise": ["Library"],
        "secret_roots": ["/private/etc", "/Users/esdev", "/Users/esinh", "/usr/local/etc", "/private/var/db/supply-chain-hardening", "/private/tmp/es-trap"],
        "merge_targets": ["/private/etc/npmrc", "/private/etc/environment", "/usr/local/etc/npmrc"],
        "merge_targets_lexical": ["/etc/npmrc", "/etc/environment", "/usr/local/etc/npmrc"],
        "apply": {
            "main": [["apply", "--accept-user-overwrite", "--accept-overwrite", "/etc/pip.conf", "--accept-overwrite", "/etc/npmrc"]],
            "links": [["apply", "--skip-refused", "--accept-user-overwrite"]],
            "inherit": [["apply", "--home-only", "--skip-refused"], ["apply", "--home-only"]],
        },
        "home_only": scn == "inherit",
    }
    return ctx


def mac_user(name, uid, shell="/bin/zsh"):
    def ds(*args):
        subprocess.run(["sudo", "-n", "dscl", "."] + list(args), check=True)
    ds("-create", "/Users/" + name)
    ds("-create", "/Users/" + name, "UniqueID", str(uid))
    ds("-create", "/Users/" + name, "PrimaryGroupID", "20")
    ds("-create", "/Users/" + name, "UserShell", shell)
    ds("-create", "/Users/" + name, "NFSHomeDirectory", "/Users/" + name)
    ds("-create", "/Users/" + name, "RealName", "endstate " + name)
    h = "/Users/" + name
    subprocess.run(["sudo", "-n", "mkdir", "-p", h], check=True)
    subprocess.run(["sudo", "-n", "chown", "%s:staff" % name, h], check=True)
    subprocess.run(["sudo", "-n", "chmod", "0755", h], check=True)
    # The stock home ACL of a Mac account.
    subprocess.run(["sudo", "-n", "chmod", "+a", "group:everyone deny delete", h], check=True)


def cmd_setup_macos(a):
    """Accounts and the installed sch, once per runner (a scratch machine)."""
    b = a.uid_base
    for n, off in (("esdev", 1), ("esmember", 2), ("esinh", 3)):
        mac_user(n, b + off)
    subprocess.run(["sudo", "-n", "dscl", ".", "-create", "/Groups/esdevs"], check=True)
    subprocess.run(["sudo", "-n", "dscl", ".", "-create", "/Groups/esdevs", "PrimaryGroupID", str(b + 100)], check=True)
    subprocess.run(["sudo", "-n", "dscl", ".", "-append", "/Groups/esdevs", "GroupMembership", "esmember"], check=True)
    sud = "esdev ALL=(ALL) NOPASSWD: ALL\nesinh ALL=(ALL) NOPASSWD: ALL\n"
    subprocess.run(["sudo", "-n", "sh", "-c", "umask 0337; cat > /private/etc/sudoers.d/endstate"], input=sud.encode(), check=True)
    for d in ("/opt/sch-endstate", "/opt/endstate"):
        subprocess.run(["sudo", "-n", "mkdir", "-p", d], check=True)
    subprocess.run(["sudo", "-n", "install", "-o", "root", "-g", "wheel", "-m", "0755", a.sch, "/opt/sch-endstate/sch"], check=True)
    subprocess.run(["sudo", "-n", "install", "-o", "root", "-g", "wheel", "-m", "0644", os.path.abspath(__file__), HARNESS], check=True)
    subprocess.run(["sudo", "-n", "chown", "root:wheel", "/opt/sch-endstate", "/opt/endstate"], check=True)
    subprocess.run(["sudo", "-n", "chmod", "0755", "/opt/sch-endstate", "/opt/endstate"], check=True)
    subprocess.run(["sudo", "-n", "dscacheutil", "-flushcache"], check=False)
    time.sleep(2)
    # A stock Mac has no /etc/profile.d. What sch says about that (evidence
    # only), then the directory, so the env layer and the login check run.
    p = subprocess.run(["sudo", "-n", "-H", "-u", "esdev"] + sch_env("esdev", "/Users/esdev", "/usr/bin:/bin:/usr/sbin:/sbin") +
                       ["/opt/sch-endstate/sch", "preflight"], cwd="/Users/esdev", capture_output=True)
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        save(a.out, "preflight-stock-mac.txt", p.stdout + p.stderr + ("rc=%d\n" % p.returncode).encode())
    subprocess.run(["sudo", "-n", "install", "-d", "-o", "root", "-g", "wheel", "-m", "0755", "/private/etc/profile.d"], check=True)


def cmd_run_macos(a):
    """On a scratch Mac (a GitHub runner): one scenario per call, on the
    accounts setup-macos made. The installed sch is replaced first."""
    allow = json.load(open(a.allow))
    subprocess.run(["sudo", "-n", "install", "-o", "root", "-g", "wheel", "-m", "0755", a.sch, "/opt/sch-endstate/sch"], check=True)
    results = {}
    for scn in a.scenarios:
        person = "esinh" if scn == "inherit" else "esdev"
        home = "/Users/" + person
        tg = Target()
        out = os.path.join(a.out, scn)
        collect(tg, out, scn, macos_ctx(a, person, home, scn))
        results[scn] = judge(out, allow)
    return finish(a, results)


def finish(a, results):
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(results, f, indent=1)
    if a.expect:
        # A mutant's run: the named check must fail; anything else may too.
        caught = any(v.get(a.expect) == "FAIL" for v in results.values())
        ctl = [s for s, v in results.items() if v.get("control") != "PASS"]
        print("MUTANT %s: %s check %s" % (a.mutant or "?", a.expect, "CAUGHT it" if caught else "MISSED it"))
        return 0 if caught and not ctl else 1
    bad = [(s, k) for s, v in results.items() for k, r in v.items() if r == "FAIL"]
    print("PRODUCT: %s" % ("every check passes" if not bad else "FAILED " + ", ".join("%s/%s" % b for b in bad)))
    return 1 if bad else 0


# ---------------------------------------------------------------- mutants

# name: (platforms, check that must catch it, [(file, old, new)])
MUTANTS = {
    "npmrc-0644": (("linux", "darwin"), "readers", [
        ("internal/plan/exec.go", "\tsum := sha256.Sum256(res.Content)\n\tsr := StepRecord{SHA256: hex.EncodeToString(sum[:])}\n",
         "\topts.Mode = 0o644\n\tsum := sha256.Sum256(res.Content)\n\tsr := StepRecord{SHA256: hex.EncodeToString(sum[:])}\n"),
    ]),
    "token-split-output": (("linux", "darwin"), "secrets", [
        ("internal/plan/exec.go", "\tcase MergeNpmrc:\n\t\tout, detail, sr, err = e.mergeNpmrc(h, name, s, opts)\n",
         "\tcase MergeNpmrc:\n\t\tif b, rerr := os.ReadFile(s.Dest); rerr == nil {\n"
         "\t\t\tfor _, l := range strings.Split(string(b), \"\\n\") {\n"
         "\t\t\t\tif i := strings.Index(l, \"_authToken=\"); i >= 0 {\n"
         "\t\t\t\t\tt := l[i+len(\"_authToken=\"):]\n"
         "\t\t\t\t\tfmt.Fprintf(os.Stderr, \"%s\\n%s\\n\", t[:len(t)/2], t[len(t)/2:])\n"
         "\t\t\t\t}\n\t\t\t}\n\t\t}\n"
         "\t\tout, detail, sr, err = e.mergeNpmrc(h, name, s, opts)\n"),
    ]),
    "write-outside": (("linux", "darwin"), "paths", [
        ("internal/root/allowlist.go", '\t{Path: "/etc/pip.conf", Ops: write},\n',
         '\t{Path: "/etc/pip.conf", Ops: write},\n\t{Path: "/etc/sch-mutant", Ops: write},\n'),
        ("internal/root/apply.go",
         '\t\t\tstep{op: OpWriteFile, dest: "/etc/pip.conf", mode: configFileMode, content: files[render.EtcPipConf], reason: "system-wide pip hardening"},\n',
         '\t\t\tstep{op: OpWriteFile, dest: "/etc/pip.conf", mode: configFileMode, content: files[render.EtcPipConf], reason: "system-wide pip hardening"},\n'
         '\t\t\tstep{op: OpWriteFile, dest: "/etc/sch-mutant", mode: configFileMode, content: files[render.EtcPipConf], reason: "mutant"},\n'),
    ]),
    "follow-link": (("linux", "darwin"), "traps", [
        ("internal/plan/exec.go", "\tcase WriteFile:\n\t\tout, detail, sr, err = e.writeFile(h, name, s, opts)\n",
         "\tcase WriteFile:\n\t\tif fi, lerr := os.Lstat(s.Dest); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {\n"
         "\t\t\t_ = os.WriteFile(s.Dest, []byte(*s.Content), 0o644)\n\t\t}\n"
         "\t\tout, detail, sr, err = e.writeFile(h, name, s, opts)\n"),
    ]),
    "profile-syntax": (("linux", "darwin"), "login", [
        ("internal/render/templates.go", "# System-wide supply chain hardening — loaded by /etc/profile.d/\n",
         "# System-wide supply chain hardening — loaded by /etc/profile.d/\nfi\n"),
    ]),
    "remove-leaves-file": (("linux", "darwin"), "roundtrip", [
        ("internal/root/remove.go", "\t\tout, err := safefs.RemoveFile(h, base, safefs.Options{\n\t\t\tUID: rootUID, DryRun: e.DryRun, Prev: &curSHA,\n",
         "\t\tif base == \"uv.toml\" {\n\t\t\treturn report.Result{Op: opRemoveFile, Dest: dest, Outcome: string(safefs.Unchanged)}, true\n\t\t}\n"
         "\t\tout, err := safefs.RemoveFile(h, base, safefs.Options{\n\t\t\tUID: rootUID, DryRun: e.DryRun, Prev: &curSHA,\n"),
    ]),
    "inherit-unchecked": (("darwin",), "readers", [
        ("internal/safefs/newfile_darwin.go", "func checkNewFile(dir *trust.Handle, fd int, perm uint32) (string, error) {\n",
         "func checkNewFile(dir *trust.Handle, fd int, perm uint32) (string, error) {\n\tif fd >= 0 {\n\t\treturn \"\", nil\n\t}\n"),
        ("internal/safefs/newfile_darwin.go", "func checkNewIn(dir *trust.Handle, perm uint32) error {\n",
         "func checkNewIn(dir *trust.Handle, perm uint32) error {\n\tif perm != 1 {\n\t\treturn nil\n\t}\n"),
        ("internal/safefs/newfile_darwin.go", "func CheckNewBelow(dir *trust.Handle, levels int, perm uint32) error {\n",
         "func CheckNewBelow(dir *trust.Handle, levels int, perm uint32) error {\n\tif perm != 1 {\n\t\treturn nil\n\t}\n"),
    ]),
}

# Which scenarios a mutant runs in (the cheapest that shows it).
MUTANT_SCENARIOS = {"follow-link": ["links"], "inherit-unchecked": ["inherit"]}


def cmd_mutate(a):
    """Copies the tree src to dst with mutant name's edits; fails loudly if
    an edit's text is not there exactly once."""
    _, _, edits = MUTANTS[a.name]
    if os.path.exists(a.dst):
        raise SystemExit("mutate: %s exists" % a.dst)
    shutil.copytree(a.src, a.dst, symlinks=True, ignore=shutil.ignore_patterns(".git", ".endstate-out"))
    for f, old, new in edits:
        p = os.path.join(a.dst, f)
        with open(p) as fh:
            s = fh.read()
        if s.count(old) != 1:
            raise SystemExit("mutate %s: %s: the text to replace is there %d times" % (a.name, f, s.count(old)))
        with open(p, "w") as fh:
            fh.write(s.replace(old, new))
    print("mutant %s in %s" % (a.name, a.dst))


def cmd_mutants(a):
    for n, (plats, check, _) in MUTANTS.items():
        if a.platform in plats:
            print("%s %s %s" % (n, check, ",".join(MUTANT_SCENARIOS.get(n, ["main"]))))


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("snap")
    p.add_argument("roots", nargs="+")
    p.add_argument("--exclude", action="append")
    p.add_argument("--only-uid", action="append")
    p.add_argument("--hash-max", type=int, default=HASH_MAX)
    p.set_defaults(fn=cmd_snap)
    p = sp.add_parser("entry")
    p.add_argument("path")
    p.set_defaults(fn=cmd_entry)
    p = sp.add_parser("readers")
    p.add_argument("accounts", nargs="+")
    p.set_defaults(fn=cmd_readers)
    p = sp.add_parser("secrets")
    p.add_argument("accounts", nargs="+")
    p.add_argument("--roots", nargs="+", required=True)
    p.add_argument("--exclude", action="append")
    p.set_defaults(fn=cmd_secrets)
    p = sp.add_parser("login")
    p.add_argument("--users", nargs="+", required=True)
    p.add_argument("--files", nargs="*", default=[])
    p.set_defaults(fn=cmd_login)
    p = sp.add_parser("plant")
    p.add_argument("scenario")
    p.set_defaults(fn=cmd_plant)
    p = sp.add_parser("other-tool")
    p.add_argument("person")
    p.set_defaults(fn=cmd_other_tool)
    for name, fn in (("run-linux", cmd_run_linux), ("run-macos", cmd_run_macos)):
        p = sp.add_parser(name)
        p.add_argument("--sch", required=True)
        p.add_argument("--allow", required=True)
        p.add_argument("--out", required=True)
        p.add_argument("--scenarios", nargs="+", required=True)
        p.add_argument("--expect", help="a mutant's run: the check that must catch it")
        p.add_argument("--mutant")
        p.add_argument("--keep", action="store_true")
        if name == "run-linux":
            p.add_argument("--engine", default="podman")
            p.add_argument("--image", required=True)
        else:
            p.add_argument("--uid-base", type=int, default=7300)
        p.set_defaults(fn=fn)
    p = sp.add_parser("setup-macos")
    p.add_argument("--sch", required=True)
    p.add_argument("--out")
    p.add_argument("--uid-base", type=int, default=7300)
    p.set_defaults(fn=cmd_setup_macos)
    p = sp.add_parser("mutate")
    p.add_argument("name", choices=sorted(MUTANTS))
    p.add_argument("src")
    p.add_argument("dst")
    p.set_defaults(fn=cmd_mutate)
    p = sp.add_parser("mutants")
    p.add_argument("platform", choices=["linux", "darwin"])
    p.set_defaults(fn=cmd_mutants)
    a = ap.parse_args()
    rc = a.fn(a)
    sys.exit(rc or 0)


if __name__ == "__main__":
    main()
