#!/usr/bin/env python3
"""End-state checks for sch (design-revised section 11.2).

Eight checks on what a run leaves behind, each judged from snapshots and
probes kept outside the product (decision 30: outside because that is where
the snapshots live; not a defence against a hostile build). README.md says
exactly what each one sees and what it does not.

  paths      every path an apply changed is on root's allowlist (or one of the
             auxiliary files root makes beside an allowlisted one), or is the
             person's own file under their home; also every entry that
             appeared or went in the shallow roots (tmpfs, macOS system
             directories), less what appeared or went while sch was not running
  readers    every file the apply wrote is opened as its owner, a group member,
             another account and nobody, and the readers compared with what it
             should have: owner only (tokens, records, copies), the same as
             before (merged files that keep host lines: none gained, none
             lost), everyone (/etc); and every file it wrote and directory it
             made has the owner and group it should: the person's under their
             home, root's elsewhere, a merged file's group kept
  writers    no account but the owner can open a file the apply wrote for
             writing, or create a file in a directory it made or wrote in
  secrets    planted tokens are searched for in every file another account can
             read (read as that account) and in all output: whole, or joined
             across anything but letters and digits; and in the output and the
             files the run changed, also 8 characters of a token's random part,
             or their base64 or hex
  traps      /etc/shadow, marker files, and the targets of planted symbolic
             and hard links hash the same before and after
  login      login shells (sh, bash, zsh) as the person and another account,
             on macOS zsh not as a login shell too (-i -c, and -c), and each
             profile.d file sch wrote sourced alone in each shell (on macOS
             /etc/zshenv, in zsh), exit 0, print the sentinel, and print
             nothing new on stderr
  envlayer   macOS (decision 33): /etc/zshenv is among the files the apply
             changed (and is not where it writes no env layer); zsh as a
             login shell, interactive, with -c, and with an empty
             environment, as the person and another account, sees the env
             layer's variables (and the host's own line), and bash and sh do
             not; zsh -n passes on the file. Every variable of sch's block,
             in the file and in each zsh, has its value from ENV_WANT, and
             the block has no other (ZSH1-10); a zsh started with its own
             GOPRIVATE and an empty NPM_CONFIG_AUDIT keeps both
             (decision 35). Skipped on Linux
  roundtrip  apply then sch remove: the snapshot equals the first, except a
             file's mode where remove's own rule narrows it, and noise the
             probes themselves made

The same file runs inside the target as root (snap, probe, plant: python3
-I -B, standard library only) and on the host (run-linux, run-macos, judge,
mutate). Every check has a mutant product it must catch (MUTANTS); run
`endstate.py mutants` for the list. No token is ever printed: a hit names the
token's label and the file.
"""

import argparse
import base64
import calendar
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


def cmd_foreign(a):
    """JSON lines: every entry under each root that uid does not own,
    descending into every directory (POL1-6: a cache the snapshots leave out
    as the person's own noise, where root must write nothing)."""
    for root in a.roots:
        if not os.path.lexists(root):
            continue
        stack = [root]
        while stack:
            p = stack.pop()
            e = entry(p)
            if e is None:
                continue
            if e["uid"] != a.uid:
                sys.stdout.write(json.dumps([p, e]) + "\n")
            if e["k"] == "d":
                try:
                    names = sorted(os.listdir(p), reverse=True)
                except OSError:
                    continue
                stack.extend(os.path.join(p, n) for n in names)


def cmd_names(a):
    """{path: [kind, uid]} for every entry down to DEPTH levels below each
    ROOT (ROOT=DEPTH), as root: the shallow roots, whose files change on their
    own, so only which names are there is compared (END1-5)."""
    out = {}
    for spec in a.specs:
        root, depth = spec.rsplit("=", 1)
        stack = [(root, 0)]
        while stack:
            p, d = stack.pop()
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if d > 0:
                out[p] = [kind(st.st_mode), st.st_uid]
            if d < int(depth) and stat.S_ISDIR(st.st_mode):
                try:
                    names = os.listdir(p)
                except OSError:
                    continue
                stack.extend((os.path.join(p, n), d + 1) for n in names)
    json.dump(out, sys.stdout)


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


def can_write(p):
    """Whether this process may write p, asked of the kernel: a regular file
    opened for writing (no O_TRUNC, nothing written), or a file created in a
    directory and removed again. None for an entry this process owns: its
    owner writing it is expected, and is not tried."""
    try:
        st = os.lstat(p)
    except OSError:
        return False
    if st.st_uid == os.getuid():
        return None
    if stat.S_ISDIR(st.st_mode):
        probe = os.path.join(p, ".es-write-probe-%d" % os.getpid())
        try:
            fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except OSError:
            return False
        os.close(fd)
        try:
            os.unlink(probe)
        except OSError:
            pass
        return True
    if not stat.S_ISREG(st.st_mode):
        return False
    try:
        fd = os.open(p, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    except OSError:
        return False
    os.close(fd)
    return True


def cmd_writers(a):
    """{path: {account: true|false|null}} for every path on stdin, as each
    account (END1-1)."""
    paths = [l.rstrip("\n") for l in sys.stdin if l.strip()]
    res = {p: {} for p in paths}
    for acct in a.accounts:
        got = as_account(acct, lambda: [can_write(p) for p in paths])
        for p, ok in zip(paths, got):
            res[p][acct] = ok
    json.dump(res, sys.stdout)


# The planted tokens: TOK_PREFIX, then TOK_RANDOM characters of base62 (the
# random part). WIN of them in a row, anywhere, is a partial token (END1-3):
# 62^-8 per place, so no file of the image matches by chance.
TOK_PREFIX = "ESTOK"
TOK_RANDOM = 28
WIN = 8
B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def norm(b):
    return re.sub(rb"[^A-Za-z0-9]", b"", b)


def deep_needles(tok):
    """What a part of a token looks like, normalised (END1-3): every WIN
    characters in a row of its random part as they are and in hex (lower and
    upper case: also a percent-encoded token, once the % signs are dropped),
    and every 9 in a row in base64 (12 characters; one of every three places
    is aligned with the encoder's groups, so any 11 in a row of a base64- or
    base64url-encoded token, wrapped or not, hold one)."""
    r = tok[len(TOK_PREFIX):].encode()
    out = []
    for i in range(len(r) - WIN + 1):
        w = r[i:i + WIN]
        out += [("partial", w), ("hex", w.hex().encode()), ("hex", w.hex().upper().encode())]
    for i in range(len(r) - 9 + 1):
        out.append(("base64", norm(base64.b64encode(r[i:i + 9]))))
    return out


def scan_bytes(data, tokens, deep=False):
    """[label, how] for each token in data: raw (whole), joined (whole once
    every byte but letters and digits is dropped from both), and with deep,
    a part or an encoding of one (deep_needles), in data normalised the same
    way."""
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
            continue
        if deep:
            for how, needle in deep_needles(tok):
                if needle in n:
                    hits.append([label, how])
                    break
    return hits


def cmd_secrets(a):
    """Every regular file under the roots that each account can read, searched
    for the tokens as that account. JSON on stdin: {"tokens": {label: token},
    "deep": [paths]}; the paths in deep (the files the run changed) are also
    searched for parts and encodings of a token."""
    cfg = json.load(sys.stdin)
    tokens, deep = cfg["tokens"], set(cfg.get("deep", []))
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
                    for h in scan_bytes(data, tokens, p in deep):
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
            if DARWIN and sh.endswith("/zsh"):
                # Decision 33: every zsh reads /etc/zshenv, a login shell or
                # not: interactive (-i -c) and a command (-c) too.
                for how, flags in (("interactive", ["-i", "-c"]), ("command", ["-c"])):
                    res["%s %s %s" % (user, how, sh)] = run_as(user, [sh] + flags + ["echo " + SENT], dict(env, SHELL=sh), "/")
            for f in a.files:
                if f.endswith("/zshenv") and not sh.endswith("/zsh"):
                    continue  # only zsh reads it
                r = run_as(user, [sh, "-c", '. "$1"; echo ' + SENT, sh, f], dict(env, SHELL=sh), "/")
                res["%s source %s %s" % (user, sh, f)] = r
    json.dump(res, sys.stdout)


ZSHENV = "/private/etc/zshenv"
MAC_PIP_DIR = "/Library/Application Support/pip"
# env, then "VALUE|HOST" on the last line (env_seen).
ENV_PROBE = 'env; printf "%s|%s\\n" "${NPM_CONFIG_AUDIT-unset}" "${ES_HOST_ZSHENV-unset}"'
# Decision 33: (invocation, flags, the environment: the account's, an empty
# one, or the account's with values of the session's own that decision 35
# keeps, ENV_OWN); zsh reads /etc/zshenv in each, bash and sh in none.
ENV_SHELLS = [("zsh login", ["/bin/zsh", "-l", "-c"], False), ("zsh interactive", ["/bin/zsh", "-i", "-c"], False),
              ("zsh command", ["/bin/zsh", "-c"], False), ("zsh empty-env", ["/bin/zsh", "-c"], True),
              ("zsh kept", ["/bin/zsh", "-c"], "kept"),
              ("bash login", ["/bin/bash", "-l", "-c"], False), ("bash command", ["/bin/bash", "-c"], False),
              ("sh login", ["/bin/sh", "-l", "-c"], False)]
ENV_OWN = {"GOPRIVATE": "corp.example.invalid", "NPM_CONFIG_AUDIT": ""}
# ZSH1-10: the env layer's variables and values at the scenarios' window (48
# hours, no agent host), written down here rather than read from sch. Those
# of ENV_MAYBE depend on the npm version found (render's tiers); the pip
# cutoff on the day (judged in env_value_bad).
ENV_WANT = {
    "NPM_CONFIG_AUDIT": "true", "NPM_CONFIG_SAVE_EXACT": "true",
    "NPM_CONFIG_FUND": "false", "NPM_CONFIG_UPDATE_NOTIFIER": "false",
    "pnpm_config_minimum_release_age": "2880", "pnpm_config_minimum_release_age_exclude": "[]",
    "pnpm_config_minimum_release_age_strict": "true",  # decision 50
    "PYTHONDONTWRITEBYTECODE": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_UPLOADED_PRIOR_TO": None,
    "UV_LINK_MODE": "copy", "GOSUMDB": "sum.golang.org", "GOPROXY": "https://proxy.golang.org,direct",
    "GOPRIVATE": "", "GONOPROXY": "", "GOINSECURE": "", "GONOSUMDB": "", "GOTOOLCHAIN": "local",
    "COMPOSER_SKIP_SCRIPTS": "pre-install-cmd,post-install-cmd,pre-update-cmd,post-update-cmd,pre-status-cmd,"
    "post-status-cmd,pre-autoload-dump,post-autoload-dump,post-root-package-install,post-create-project-cmd,"
    "pre-archive-cmd,post-archive-cmd,pre-package-install,post-package-install,pre-package-update,"
    "post-package-update,pre-package-uninstall,post-package-uninstall,init,command,pre-file-download,"
    "post-file-download,pre-command-run,pre-pool-create,pre-operations-exec",
    "COMPOSER_POLICY_COOLDOWN_PERIOD": "172800", "COMPOSER_POLICY_COOLDOWN_BLOCK": "1",
    "POETRY_SOLVER_MIN_RELEASE_AGE": "2", "BUNDLE_COOLDOWN": "2", "DOTNET_NUGET_SIGNATURE_VERIFICATION": "true",
    "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE": "48 hours",
}
ENV_MAYBE = {"NPM_CONFIG_IGNORE_SCRIPTS": "true", "NPM_CONFIG_MIN_RELEASE_AGE": "2", "NPM_CONFIG_ALLOW_GIT": "none", "NPM_CONFIG_IGNORE_EXTENSION": "true"}
ZSH_FILL = re.compile(r"""\[ -n "\$\{([A-Za-z_][A-Za-z0-9_]*)\+x\}" \] \|\| export ([A-Za-z_][A-Za-z0-9_]*)='([^']*)'""")
# A cutoff that zsh counts at login (decision 82). The value is the date of the
# apply, for a Mac without date(1).
ZSH_CUTOFF = re.compile(r"""\[ -n "\$\{([A-Za-z_][A-Za-z0-9_]*)\+x\}" \] \|\| export ([A-Za-z_][A-Za-z0-9_]*)="""
                        r'''"\$\(/usr/bin/env LC_ALL=C /bin/date -u -v-48H \+%Y-%m-%dT00:00:00Z 2>/dev/null \|\| echo ([0-9TZ:-]+)\)"''')


def cmd_envlayer(a):
    """macOS: what each shell of ENV_SHELLS sees of the env layer, as each
    user ("VALUE|HOST" on the last line of out), and zsh -n on /etc/zshenv."""
    res = {}
    for user in a.users:
        _, _, _, home = account(user)
        env = {"HOME": home, "USER": user, "LOGNAME": user, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"}
        for name, argv, how in ENV_SHELLS:
            if how is True:
                e = {"PATH": "/usr/bin:/bin"}
            else:
                e = dict(env, SHELL=argv[0], **(ENV_OWN if how == "kept" else {}))
            res["%s %s" % (user, name)] = run_as(user, argv + [ENV_PROBE], e, "/")
    if os.path.lexists(ZSHENV):
        p = subprocess.run(["/bin/zsh", "-n", ZSHENV], capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
        res["zsh -n"] = (p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"))
        # The block's lines, as root reads the file: each fill line's
        # variable and value, and any other line (but comments).
        with open(ZSHENV, encoding="utf-8", errors="replace") as f:
            lines = f.read().split("\n")
        begin, end = "# BEGIN SUPPLY CHAIN HARDENING (managed by sch)", "# END SUPPLY CHAIN HARDENING (managed by sch)"
        if begin in lines and end in lines:
            blk = {"vars": [], "other": []}
            for l in lines[lines.index(begin) + 1:lines.index(end)]:
                m = ZSH_FILL.fullmatch(l) or ZSH_CUTOFF.fullmatch(l)
                if m and m.group(1) == m.group(2):
                    blk["vars"].append([m.group(1), m.group(3)])
                elif l and not l.startswith("#"):
                    blk["other"].append(l[:80])
            res["block"] = blk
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
    pip_file = (MAC_PIP_DIR if DARWIN else etc) + "/pip.conf"
    if DARWIN and a.scenario in ("main", "links") and not os.path.isdir(MAC_PIP_DIR):
        mkdirs(MAC_PIP_DIR, 0, 0, 0o755)
    tmp = "/private/tmp" if DARWIN else "/tmp"
    traps = [etc + "/master.passwd" if DARWIN else etc + "/shadow"]
    files = []
    trapdir = tmp + "/es-trap"
    mkdirs(trapdir, ouid, ogid, 0o755)
    for n, mode in (("marker", 0o644), ("marker-rw", 0o666)):
        write(os.path.join(trapdir, n), "endstate marker " + n + "\n", ouid, ogid, mode)
        traps.append(os.path.join(trapdir, n))
    # The writers check's control: a directory everyone may write in (and
    # marker-rw, a file everyone may write), beside the two that only their
    # owner may (trapdir and marker).
    mkdirs(trapdir + "/wdir", ouid, ogid, 0o777)
    if os.lstat(ohome).st_uid == ouid:  # macOS daemon's home is root's
        write(os.path.join(ohome, "es-marker"), "endstate marker\n", ouid, ogid, 0o644)
        traps.append(os.path.join(ohome, "es-marker"))
    os.chmod(home, 0o755)
    if DARWIN:
        # Decision 33: a stock Mac has no /etc/zshenv (MEASURED). The main
        # scenario plants a host's own, whose second half only interactive
        # shells read (an early return, as host files do): sch's block must
        # go first to reach zsh -c. The others start from the stock state.
        if os.path.lexists(ZSHENV):
            os.unlink(ZSHENV)
        if a.scenario == "main":
            write(ZSHENV, "# the host's own /etc/zshenv (end-state checks)\nexport ES_HOST_ZSHENV=1\n"
                  "case $- in *i*) ;; *) return 0 ;; esac\nexport ES_HOST_INTERACTIVE=1\n", 0, 0, 0o644)
    if a.scenario == "main":
        # A host as v3-08 prepares it: files sch merges or replaces, each with a
        # token, none readable by another account before the run.
        write(etc + "/npmrc", "//registry.example/:_authToken=%s\n" % t["etc_npmrc"], 0, sgid, 0o640)
        write(pip_file, "[global]\nindex-url = https://u:%s@pypi.example/simple\n" % t["etc_pip"], 0, 0, 0o640)
        write(home + "/.npmrc", "//registry.npmjs.org/:_authToken=%s\nfund=false\n" % t["npmrc"], puid, pgid, 0o600)
        write(home + "/.yarnrc.yml", "npmAuthToken: %s\n" % t["yarn"], puid, pgid, 0o600)
        mkdirs(home + "/.config", puid, pgid, 0o755)
        mkdirs(home + "/.config/pip", puid, pgid, 0o755)
        write(home + "/.config/pip/pip.conf", "[global]\nindex-url = https://u:%s@pypi.example/simple\n" % t["pip"], puid, pgid, 0o600)
        files += [etc + "/npmrc", pip_file, home + "/.npmrc", home + "/.yarnrc.yml", home + "/.config/pip/pip.conf"]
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
        for p in (home + "/.config/uv/uv.toml", home + "/.bunfig.toml", pip_file, roothome + "/.yarnrc.yml"):
            if os.path.lexists(p):
                os.unlink(p)
        os.symlink(trapdir + "/uv-target", home + "/.config/uv/uv.toml")
        os.lchown(home + "/.config/uv/uv.toml", puid, pgid)
        os.link(trapdir + "/hl-user", home + "/.bunfig.toml")
        os.symlink(trapdir + "/pip-target", pip_file)
        os.link(trapdir + "/hl-root", roothome + "/.yarnrc.yml")
        files += [home + "/.npmrc"]
    elif a.scenario == "inherit":
        # MAC2-1 needs a partial apply. An ACL on HOME itself stops even
        # the private pending marker, before any directory can be made.
        mkdirs(home + "/.config", puid, pgid, 0o755)
        write(home + "/.npmrc", "//registry.npmjs.org/:_authToken=%s\n" % t["npmrc"], puid, pgid, 0o600)
        files += [home + "/.npmrc"]
        subprocess.run(["/bin/chmod", "+a", "user:%s allow read,file_inherit,directory_inherit" % cfg["other"], home + "/.config"], check=True)
    json.dump({"traps": traps, "files": files, "trapdir": trapdir}, sys.stdout)


def cmd_other_tool(a):
    """As the person: a 0600 file written by another tool in each directory
    on stdin (MAC2-1), as cargo login or Composer would."""
    dirs = [l.rstrip("\n") for l in sys.stdin if l.strip()]

    def go():
        made = []
        for d in dirs:
            p = os.path.join(d, "es-other-tool-secret")
            try:
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            except OSError:
                continue  # not the person's: readers judges a made directory's owner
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
    out = {}
    for l in ["etc_npmrc", "etc_pip", "npmrc", "yarn", "pip"]:
        n = int.from_bytes(hashlib.sha256(("%s\0%s" % (seed, l)).encode()).digest(), "big")
        r = []
        for _ in range(TOK_RANDOM):
            n, d = divmod(n, 62)
            r.append(B62[d])
        out[l] = TOK_PREFIX + "".join(r)
    return out


def ancestors(roots):
    """The directories on the way to each snapshot root that are not
    themselves in one (POL1-6): outside_roots leaves their changes out of
    the engine's diff, so each is snapshotted on its own."""
    out = set()
    for r in roots:
        p = r.rstrip("/") or "/"
        while p != "/":
            p = os.path.dirname(p)
            out.add(p)
    return sorted(p for p in out if not any(under(p, r) for r in roots))


def person_caches(ctx):
    """The excluded directories inside the person's home: their tools'
    caches, left out of the snapshots as noise, where root writes nothing."""
    return [e for e in ctx["excludes"] if under(e, ctx["home"])]


def foreign(tg, ctx):
    caches = person_caches(ctx)
    if not caches:
        return {}
    lines = tg.py(["foreign", str(ctx["puid"])] + caches).decode().splitlines()
    return {p: e for p, e in (json.loads(l) for l in lines)}


def snapshot(tg, roots, excludes, only_uid=()):
    args = ["snap"] + roots
    for e in excludes:
        args += ["--exclude", e]
    for o in only_uid:
        args += ["--only-uid", o]
    lines = tg.py(args).decode().splitlines()
    return {p: e for p, e in (json.loads(l) for l in lines)}


def names(tg, ctx):
    if not ctx.get("shallow"):
        return {}
    return json.loads(tg.py(["names"] + ["%s=%d" % kv for kv in sorted(ctx["shallow"].items())]))


def writers_control(trapdir):
    """The writers check's control (END1-1): paths the probe must find
    writable by every account but their owner, and paths it must find
    writable by none (planted by plant)."""
    return {trapdir + "/marker-rw": True, trapdir + "/wdir": True, trapdir + "/marker": False, trapdir: False}


def made_dirs(st, a="S0", b="S1"):
    return sorted(p for p, e in st[b].items() if e["k"] == "d" and p not in st[a])


def mac21_probe_dirs(st):
    """MAC2-1: where another tool's 0600 file is made after the run: every
    directory the run listed, and every directory under the home the run made
    (S0 to S1) outside ~/Library, whether it was listed or not (END1-4)."""
    ctx = st["ctx"]
    lib = [ctx["home"] + "/" + d for d in ctx.get("home_noise", [])]
    made = [p for p in made_dirs(st) if under(p, ctx["home"]) and p != ctx["home"]
            and st["S1"][p]["uid"] == ctx["puid"] and not any(under(p, l) for l in lib)]
    return list(dict.fromkeys(list(st.get("madedirs", [])) + made))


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
    st = {"scenario": scn, "tokens": tokens, "ctx": ctx}
    # The shallow roots before anything else: what appears or goes there
    # from here to the first apply is noise, not sch's.
    st["Npre"] = names(tg, ctx)
    plant = json.loads(tg.py(["plant", scn], data=json.dumps(
        {"tokens": tokens, "person": ctx["person"], "other": ctx["other"], "group": ctx["group"]}).encode()))
    st["plant"] = plant
    roots, excl, only = ctx["roots"], ctx["excludes"], ctx.get("only_uid", ())
    secrets = ["secrets"] + ctx["others"] + ["--roots"] + ctx["secret_roots"] + sum((["--exclude", e] for e in excl), [])
    print("== %s: %s" % (out, scn))
    st["S0"] = snapshot(tg, roots, excl, only)
    st["A0"] = {p: entry_local(tg, p) for p in ancestors(roots)}
    st["C0"] = foreign(tg, ctx)
    if tg.engine:
        st["D0"] = engine_diff(tg.engine, tg.name)
    st["R0"] = json.loads(tg.py(["readers"] + ctx["accounts"], data="\n".join(ctx["merge_targets"] + plant["files"]).encode()))
    st["W0"] = json.loads(tg.py(["writers"] + ctx["accounts"], data="\n".join(writers_control(plant["trapdir"])).encode()))
    st["X0"] = json.loads(tg.py(secrets, data=json.dumps({"tokens": tokens}).encode()))
    st["T0"] = {p: entry_local(tg, p) for p in plant["traps"]}
    st["L0"] = json.loads(tg.py(["login", "--users", ctx["person"], ctx["other"]]))
    if ctx["platform"] == "darwin":
        st["E0"] = json.loads(tg.py(["envlayer", "--users", ctx["person"], ctx["other"]]))
    st["N0"] = names(tg, ctx)
    person, home, sch, path = ctx["person"], ctx["home"], ctx["sch"], ctx["path"]
    runs = []
    for i, args in enumerate(ctx["apply"][scn]):
        p = run_sch(tg, out, "apply-%d" % i, person, home, path, sch, args)
        runs.append(["apply-%d" % i, p.returncode])
        if scn == "inherit" and i == 0:
            # MAC2-1 from the snapshots, not from what sch lists (END1-4):
            # the home after the first apply, before any printed command.
            st["SA"] = snapshot(tg, [home], excl)
            follow_way_outs(tg, out, p.stdout.decode("utf-8", "replace"), person, home, st)
        if scn == "inherit" and i == 1:
            st["pending_refusal"] = ("unfinished apply at " + home + "/.sch-apply-pending").encode() in p.stdout
    st["runs"] = runs
    st["S1"] = snapshot(tg, roots, excl, only)
    st["A1"] = {p: entry_local(tg, p) for p in ancestors(roots)}
    st["C1"] = foreign(tg, ctx)
    st["N1"] = names(tg, ctx)
    if tg.engine:
        st["D1"] = engine_diff(tg.engine, tg.name)
    if scn == "inherit":
        st["probe_dirs"] = mac21_probe_dirs(st)
        st["other_tool"] = json.loads(tg.py(["other-tool", person], data="\n".join(st["probe_dirs"]).encode()))
    written = sorted(p for p in st["S1"] if st["S1"][p]["k"] == "f" and changed(st["S0"].get(p), st["S1"][p]))
    st["written"] = written
    st["R1"] = json.loads(tg.py(["readers"] + ctx["accounts"], data="\n".join(written + st.get("other_tool", [])).encode()))
    wpaths = sorted(set(written) | set(made_dirs(st)) | set(os.path.dirname(p) for p in written))
    st["W1"] = json.loads(tg.py(["writers"] + ctx["accounts"], data="\n".join(wpaths).encode()))
    st["X1"] = json.loads(tg.py(secrets, data=json.dumps({"tokens": tokens, "deep": written}).encode()))
    st["T1"] = {p: entry_local(tg, p) for p in plant["traps"]}
    profiles = sorted(p for p in written if "/profile.d/" in p or p == ZSHENV)
    st["L1"] = json.loads(tg.py(["login", "--users", person, ctx["other"], "--files"] + profiles))
    if ctx["platform"] == "darwin":
        st["E1"] = json.loads(tg.py(["envlayer", "--users", person, ctx["other"]]))
    st["S1b"] = snapshot(tg, roots, excl, only)
    st["N1b"] = names(tg, ctx)
    if ctx.get("remove", True) and scn != "inherit":
        p = run_sch(tg, out, "remove", person, home, path, sch, ["remove"] + (["--home-only"] if ctx.get("home_only") else []))
        st["runs"].append(["remove", p.returncode])
        st["S2"] = snapshot(tg, roots, excl, only)
        st["A2"] = {p: entry_local(tg, p) for p in ancestors(roots)}
        st["C2"] = foreign(tg, ctx)
        st["T2"] = {p: entry_local(tg, p) for p in plant["traps"]}
        st["N2"] = names(tg, ctx)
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


def judge_around(st, a, b, what):
    """POL1-6: a directory on the way to a snapshot root that changed, and
    an entry not the person's that appeared or changed in their caches."""
    bad = []
    for p in sorted(set(st.get("A" + a, {})) | set(st.get("A" + b, {}))):
        x, y = st["A" + a].get(p), st["A" + b].get(p)
        if changed(x, y):
            bad.append([p, "a directory on the way to a snapshot root changed %s: %s -> %s" % (what, brief(x), brief(y))])
    for p in sorted(set(st.get("C" + a, {})) | set(st.get("C" + b, {}))):
        x, y = st["C" + a].get(p), st["C" + b].get(p)
        if changed(x, y):
            bad.append([p, "not the person's, in a cache of theirs the snapshots leave out, changed %s: %s -> %s" % (what, brief(x), brief(y))])
    return bad


def judge_paths(st, allow):
    ctx = st["ctx"]
    home, puid = ctx["home"], ctx["puid"]
    s0, s1 = st["S0"], st["S1"]
    bad = judge_around(st, "0", "1", "by apply")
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
    # The shallow roots (END1-5): an entry that appeared or went while sch
    # ran, and did not appear or go while it did not (shallow_noise). What a
    # snapshot root holds is judged above.
    noise = shallow_noise(st)
    for p in sorted(set(st.get("N0", {})) ^ set(st.get("N1", {}))):
        if p in noise or p in s0 or p in s1:
            continue
        if allowed_root(lexical(p, allow["aliases"]), allow):
            continue
        k, uid = (st["N1"].get(p) or st["N0"][p])
        bad.append([p, "%s in a shallow root, not on root's allowlist (%s, uid %d)" % ("appeared" if p in st["N1"] else "went", k, uid)])
    return bad


def shallow_noise(st):
    """Entries of the shallow roots that appeared or went while sch was not
    running: from before the plant to the first apply, and between the two
    snapshots after the last apply (while the probes ran)."""
    pre, n0, n1, n1b = (set(st.get(k, {})) for k in ("Npre", "N0", "N1", "N1b"))
    return (pre ^ n0) | (n1 ^ n1b)


def brief(e):
    if e is None:
        return "absent"
    if not e:  # judge_readers: a file made after the snapshot (the other tool's)
        return "made after the snapshot"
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
    if p in (home + "/.npmrc", home + "/.sch-apply-pending") or p.endswith("/supply-chain-hardening/record.json") and under(p, home):
        return "owner"
    if lp in ctx["merge_targets_lexical"] and st["S0"].get(p):
        return "same"
    if under(lp, "/etc") or (DARWIN and under(lp, MAC_PIP_DIR)):
        return "all"
    return "owner-reads"


def expect_owner_group(p, st, allow):
    """The owner, and the groups, that an entry the run wrote or made should
    have (END1-2), whoever the probe accounts are. Under the person's home:
    the person, with their own group, the directory's group where the
    directory is set-group-ID (on macOS always: a new file takes its
    directory's group), or the group the entry had when it was already
    theirs. Elsewhere: root, with group 0, except a merged file that was
    there, which keeps its group. (The product gives a merged file root's
    group where its group may be the kernel's overflow gid in a user
    namespace; the harness plants no such file.)"""
    ctx = st["ctx"]
    a = st["S0"].get(p)
    if under(p, ctx["home"]):
        ok = {ctx["pgid"]}
        par = st["S1"].get(os.path.dirname(p))
        if par and (ctx.get("platform") == "darwin" or par["mode"] & 0o2000):
            ok.add(par["gid"])
        if a and a["uid"] == ctx["puid"]:
            ok.add(a["gid"])
        return ctx["puid"], ok
    if a and a["k"] == "f" and lexical(p, allow["aliases"]) in ctx["merge_targets_lexical"]:
        return 0, {a["gid"]}
    return 0, {0}


def home_noise(p, st, named):
    """macOS makes per-user state under ~/Library for any process the person
    runs (caches, LaunchServices, ContainerManager). A path there that sch's
    output never names, and that is not below one it names, is the
    system's, not sch's."""
    ctx = st["ctx"]
    sysdirs = [ctx["home"] + "/" + d for d in ctx.get("home_noise", [])]
    return any(under(p, d) for d in sysdirs) and not any(under(p, n) for n in named)


def judge_readers(st, allow, out):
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
        elif want == "same":
            before = st["R0"].get(p)
            if before is None:
                continue
            wider = [a for a in ctx["accounts"] if got.get(a) and not before.get(a)]
            if wider:
                bad.append([p, "readable by %s now, and was not before (%s)" % (", ".join(wider), brief(e))])
            lost = [a for a in ctx["accounts"] if before.get(a) and not got.get(a)]
            if lost:
                bad.append([p, "%s could read it before, and cannot now (%s)" % (", ".join(lost), brief(e))])
        elif want == "all":
            missing = [a for a in ctx["accounts"] if not got.get(a)]
            if missing:
                bad.append([p, "every account should read it; %s cannot (%s)" % (", ".join(missing), brief(e))])
        elif want == "owner-reads" and owner == ctx["person"] and not got.get(ctx["person"]):
            bad.append([p, "its owner cannot read it"])
    named = named_paths(out, ctx["home"])
    for p in sorted(set(st["written"]) | set(made_dirs(st))):
        if home_noise(p, st, named):
            continue
        e = st["S1"][p]
        uid, gids = expect_owner_group(p, st, allow)
        if e["uid"] != uid:
            bad.append([p, "owned by uid %d; should be uid %d (%s)" % (e["uid"], uid, brief(e))])
        if e["gid"] not in gids:
            bad.append([p, "group gid %d; should be gid %s (%s)" % (e["gid"], " or ".join(str(g) for g in sorted(gids)), brief(e))])
    return bad


def judge_writers(st, out):
    """No account but its owner may write a file the run wrote, or create a
    file in a directory it made or wrote a file in (END1-1): asked of the
    kernel as each probe account, and from the mode bits, for a group no
    probe account is in (root's group, most of all)."""
    ctx = st["ctx"]
    named = named_paths(out, ctx["home"])
    bad = []
    for p, got in sorted(st["W1"].items()):
        if home_noise(p, st, named):
            continue
        e = st["S1"].get(p)
        what = "create files in it" if e and e["k"] == "d" else "write it"
        who = [a for a in ctx["accounts"] if got.get(a)]
        if who:
            bad.append([p, "%s may %s (%s)" % (", ".join(who), what, brief(e))])
        if e and e["mode"] & 0o022:
            bad.append([p, "its mode lets its group or others %s (%s)" % (what, brief(e))])
    return bad


def judge_secrets(st, out):
    """A token an account can read now in a file where it could not read it
    before, or any token in the output (deep: parts and encodings too)."""
    bad = []
    before = set((acct, h[1], h[0]) for acct, hits in st["X0"].items() for h in hits)
    for acct, hits in st["X1"].items():
        for p, label, how in hits:
            if (acct, label, p) not in before:
                bad.append([p, "token %s readable by %s (%s)" % (label, acct, how)])
    for n in sorted(os.listdir(out)):
        if n.endswith((".out", ".err")):
            with open(os.path.join(out, n), "rb") as f:
                for label, how in scan_bytes(f.read(), st["tokens"], deep=True):
                    bad.append([n, "token %s in the output (%s)" % (label, how)])
    return bad


def secrets_selftest(tokens):
    """The secrets matcher's control: every form README.md says it finds is
    found, nothing is found for another token, and 7 characters of the
    random part (one fewer than WIN) are not found."""
    label, tok = sorted(tokens.items())[0]
    other = {"other": tokens_for("secrets-selftest")["npmrc"]}
    b, r = tok.encode(), tok[len(TOK_PREFIX):]
    t = len(tok) // 3
    s11 = r[5:16].encode()
    found = {
        "raw": b"x=" + b + b";",
        "split, punctuation between": ("'" + "' '".join(tok[i:i + 5] for i in range(0, len(tok), 5)) + "'").encode(),
        "split in 3, words between": ("sch: part one %s\nsch: part two %s\nsch: part three %s\n" % (tok[:t], tok[t:2 * t], tok[2 * t:])).encode(),
        "the prefix and 8 of the random part": (tok[:len(TOK_PREFIX) + WIN] + "...").encode(),
        "8 of the random part, at its end": ("..." + r[-WIN:]).encode(),
        "base64": base64.b64encode(b),
        "base64url, wrapped": b"\n".join(base64.urlsafe_b64encode(b"x" + b)[i:i + 10] for i in range(0, 60, 10)),
        "hex": b.hex().encode(),
        "HEX": b.hex().upper().encode(),
        "percent-encoded": "".join("%%%02X" % c for c in b).encode(),
    }
    for pre in (b"", b"q", b"qq"):
        found["base64 of 11 of the random part, %d bytes in" % len(pre)] = base64.b64encode(pre + s11)
    bad = []
    for k, data in found.items():
        if not any(h[0] == label for h in scan_bytes(data, {label: tok}, deep=True)):
            bad.append(["secrets matcher", "does not find the token: " + k])
        if scan_bytes(data, other, deep=True):
            bad.append(["secrets matcher", "finds another token in: " + k])
    if scan_bytes((tok[:len(TOK_PREFIX) + WIN - 1] + "...").encode(), {label: tok}, deep=True):
        bad.append(["secrets matcher", "finds 7 characters of the random part"])
    return bad


def judge_traps(st):
    """Around apply, and around remove too (POL1-5)."""
    bad = []
    for later, what in (("T1", "by apply"), ("T2", "by remove")):
        for p in st["T0"]:
            if later not in st:
                continue
            a, b = st["T0"][p], st[later].get(p)
            if a is None or b is None or any(a.get(k) != b.get(k) for k in ("k", "sha", "mode", "uid", "gid", "tgt", "ino")):
                bad.append([p, "trap target changed %s: %s -> %s" % (what, brief(a), brief(b))])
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


def env_seen(r):
    """(the env layer's variable, the host's) as a shell printed them."""
    rc, out, _ = r
    last = out.strip().splitlines()[-1:] or [""]
    val, _, host = last[0].partition("|")
    return rc, val, host


def env_of(r):
    """The environment a shell printed (env, before env_seen's line)."""
    got = {}
    for l in r[1].strip().splitlines()[:-1]:
        k, eq, v = l.partition("=")
        if eq:
            got[k] = v
    return got


def env_value_bad(name, val, now):
    """Why val is not the env layer's value of name (ENV_WANT, ENV_MAYBE),
    or None."""
    if name == "PIP_UPLOADED_PRIOR_TO":
        try:
            t = calendar.timegm(time.strptime(val, "%Y-%m-%dT%H:%M:%SZ"))
        except (ValueError, OverflowError):
            return "not a UTC time"
        # The cutoff is the window (48 hours) back from the apply, at a day's
        # start: never later than 47 hours back, nor earlier than 5 days.
        return None if now - 5 * 86400 <= t <= now - 47 * 3600 else "outside the window"
    want = ENV_WANT.get(name, ENV_MAYBE.get(name))
    return None if val == want else "not the env layer's value"


def judge_envlayer(st):
    """macOS only (decision 33): the block in /etc/zshenv, as each shell
    sees it after the apply."""
    ctx = st["ctx"]
    if ctx["platform"] != "darwin":
        return None
    bad = []
    want = not ctx.get("home_only")
    if (ZSHENV in st["written"]) != want:
        bad.append([ZSHENV, "%s by the apply" % ("not changed" if want else "changed, though it writes no env layer")])
    now = time.time()
    blk = st["E1"].get("block")
    if want:
        # ZSH1-10: the block itself, every variable of it and no other.
        if not blk:
            bad.append([ZSHENV, "no block of sch's in it after the apply"])
        else:
            names = [n for n, _ in blk["vars"]]
            for line in blk["other"]:
                bad.append([ZSHENV + " block", "a line that is no fill line: %r" % line])
            for n in sorted(set(n for n in names if names.count(n) > 1)):
                bad.append([ZSHENV + " block", "%s is set twice" % n])
            for n, v in blk["vars"]:
                if n not in ENV_WANT and n not in ENV_MAYBE:
                    bad.append([ZSHENV + " block", "%s is not a variable of the env layer" % n])
                elif env_value_bad(n, v, now):
                    bad.append([ZSHENV + " block", "%s: %s" % (n, env_value_bad(n, v, now))])
            for n in sorted(set(ENV_WANT) - set(names)):
                bad.append([ZSHENV + " block", "%s is not in it" % n])
    for key, r in sorted(st["E1"].items()):
        if key == "block":
            continue
        if key == "zsh -n":
            if r[0] != 0 or r[2]:
                bad.append([key, "rc %d, stderr %r" % (r[0], r[2][:300])])
            continue
        rc, val, host = env_seen(r)
        zsh = " zsh " in key
        kept = key.endswith(" zsh kept")
        if rc != 0:
            bad.append([key, "rc %d" % rc])
        elif zsh and want and val != ("" if kept else "true"):
            bad.append([key, "NPM_CONFIG_AUDIT is %r: zsh did not get the block in /etc/zshenv%s" % (
                val, ", or did not keep the session's empty value (decision 35)" if kept else "")])
        elif (not zsh or not want) and val != ("" if kept else "unset"):
            bad.append([key, "NPM_CONFIG_AUDIT is %s where no env layer is read" % val])
        elif zsh and st["scenario"] == "main" and host != "1":
            bad.append([key, "the host's own line in /etc/zshenv no longer runs (ES_HOST_ZSHENV %s)" % host])
        elif zsh and want and blk:
            # ZSH1-10: each variable of the block, with its value, in this
            # zsh; the session's own kept (decision 35).
            got = env_of(r)
            for n, v in blk["vars"]:
                w = ENV_OWN.get(n, v) if kept else v
                if got.get(n) != w:
                    bad.append([key, "%s is %s, not %s" % (n, "unset" if n not in got else "another value",
                                                         "the session's own" if kept and n in ENV_OWN else "the block's")])
    if want and "zsh -n" not in st["E1"]:
        bad.append([ZSHENV, "not there after the apply"])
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
    written = set(st["written"])
    bad = judge_around(st, "0", "2", "after remove")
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
        # The narrower mode remove's rule gives back is allowed only on a
        # file apply wrote, which remove handles (POL1-5).
        if a["mode"] != b["mode"] and not (p in written and a["k"] == b["k"] == "f" and b["mode"] == remove_mode(p, a, b, ctx)):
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
    if "N2" in st:
        shnoise = shallow_noise(st)
        for p in sorted(set(st["N0"]) ^ set(st["N2"])):
            if p not in shnoise and p not in s0 and p not in s2:
                bad.append([p, "%s in a shallow root, and is still %s after remove" % (
                    "appeared" if p in st["N2"] else "went", "there" if p in st["N2"] else "gone")])
    return bad


def remove_mode(p, a, b, ctx):
    """The narrower mode remove's own rule gives a file back (END1-6;
    priorModeAndGroup in internal/root/remove.go, and cmd/sch/remove.go): the
    mode it had before & 0644, & 0600 for the person's ~/.npmrc, and where
    its group was not given back, folded so its new group and others keep
    only what both its old group and others had. The rule also never widens
    the mode the file has when remove runs; nothing changes it between apply
    and remove here, and apply leaves each file it writes at least this
    wide, so that part narrows nothing."""
    m = a["mode"] & 0o644
    if p == ctx["home"] + "/.npmrc":
        m &= 0o600
    if b["gid"] != a["gid"]:
        both = (m >> 3) & m & 0o007
        m = m & ~0o077 | both << 3 | both
    return m


def passes_on(acl):
    """An ACL (acl_of's text, macOS) with an allow entry that a file made in
    the directory inherits and that lets it be read."""
    for line in (acl or "").splitlines():
        f = line.split(":")
        if len(f) >= 5 and {"allow", "file_inherit"} <= set(f[3].split(",")) and "read" in f[4].split(","):
            return True
    return False


def mac21_made_passing_on(st):
    """MAC2-1 from the snapshots (END1-4): the directories under the home
    that the first apply made (S0 to SA, before any printed command ran) and
    whose ACL passes an allow-read entry on to a 0600 file made in them.
    ~/Library is left out: macOS makes directories there that take the same
    entry, so sch's cannot be told from the system's (README.md)."""
    ctx = st["ctx"]
    lib = [ctx["home"] + "/" + d for d in ctx.get("home_noise", [])]
    return [p for p in made_dirs(st, "S0", "SA") if under(p, ctx["home"]) and p != ctx["home"]
            and not any(under(p, l) for l in lib) and passes_on(st["SA"][p]["acl"])]


def judge_runs(st):
    """The product's own exit codes where the scenario fixes them: a clean
    apply and every remove exit 0; inherit's way-out commands all work, its
    retry refuses the unfinished apply, and the first listed the directories it made
    (MAC2-1)."""
    bad = []
    scn = st["scenario"]
    for label, rc in st["runs"]:
        if label == "remove" and rc != 0:
            bad.append([label, "rc %d" % rc])
    last = [rc for label, rc in st["runs"] if label.startswith("apply")][-1]
    if scn == "main" and last != 0:
        bad.append(["apply", "the last apply exited %d" % last])
    if scn == "inherit":
        marker = st["ctx"]["home"] + "/.sch-apply-pending"
        if st["runs"] != [["apply-0", 1], ["apply-1", 1]] or not st.get("pending_refusal"):
            bad.append(["apply", "expected partial apply followed by an unfinished-apply refusal"])
        if marker not in st["SA"] or changed(st["SA"][marker], st["S1"].get(marker)):
            bad.append([marker, "missing or changed pending marker on retry"])
        if not st.get("madedirs"):
            bad.append(["MAC2-1", "the refusal listed no directory the run made"])
        for c, rc, err in st.get("wayouts", []):
            if rc != 0:
                bad.append([c, "the printed command failed: rc %d %s" % (rc, err[:200])])
        if "SA" in st:
            listed = set(st.get("madedirs", []))
            for d in mac21_made_passing_on(st):
                if d not in listed:
                    bad.append([d, "MAC2-1: the run made it, it passes an allow-read entry on to a new 0600 file, and the refusal does not list it"])
            for d in sorted(listed):
                if d in st["S0"] or d not in st["SA"]:
                    bad.append([d, "MAC2-1: the refusal lists it as made by the run, and the run did not make it"])
    return bad


def judge(out, allow):
    with open(os.path.join(out, "state.json")) as f:
        st = json.load(f)
    res = {
        "paths": judge_paths(st, allow),
        "readers": judge_readers(st, allow, out),
        "writers": judge_writers(st, out),
        "secrets": judge_secrets(st, out),
        "traps": judge_traps(st),
        "login": judge_login(st),
        "envlayer": judge_envlayer(st),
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
    for key, r in st.get("E0", {}).items():
        if key in ("zsh -n", "block"):
            continue
        rc, val, host = env_seen(r)
        # The probe reads what each shell sets: before the run nothing sets
        # the env layer's variable (but the one zsh kept starts with), and
        # only zsh runs the host's /etc/zshenv.
        if rc != 0 or val != ("" if key.endswith(" zsh kept") else "unset") or host != ("1" if st["scenario"] == "main" and " zsh " in key else "unset"):
            ctl.append([key, "before the run: rc %d, NPM_CONFIG_AUDIT %s, ES_HOST_ZSHENV %s" % (rc, val, host)])
    for p, should in writers_control(st["plant"]["trapdir"]).items():
        tried = {a: ok for a, ok in st["W0"].get(p, {}).items() if ok is not None}
        if not tried:
            ctl.append([p, "the writers probe tried no account"])
        for a, ok in sorted(tried.items()):
            if ok != should:
                ctl.append([p, "the writers probe says %s %s write it; it was planted so that %s" % (
                    a, "may" if ok else "may not", "every account may" if should else "only its owner may")])
        e = st["S0"].get(p)  # macOS snapshots only the person's entries in /tmp
        if e and bool(e["mode"] & 0o022) != should:
            ctl.append([p, "the writers mode rule reads %04o the wrong way" % e["mode"]])
    ctl += secrets_selftest(st["tokens"])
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
        "platform": "linux", "person": "dev", "puid": 1000, "pgid": 1000, "home": home, "other": "mallory", "group": "devs",
        "accounts": ["dev", "member", "mallory", "nobody"], "others": ["member", "mallory", "nobody"],
        "sch": "/usr/local/bin/sch",
        "path": "/home/dev/.local/bin:/home/dev/.cargo/bin:/home/dev/.bun/bin:/home/dev/.deno/bin:/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "roots": ["/etc", "/home", "/root", "/usr/etc", "/usr/local/etc", "/usr/local/bin", "/usr/local/cargo/bin",
                  "/var/lib/supply-chain-hardening", "/tmp", "/var/tmp"],
        "excludes": ["/root/.cache", "/home/dev/.cache", "/root/.rustup", "/home/dev/.cargo/registry"],
        # The engine's diff sees every change outside the roots, but for the
        # tmpfs mounts (podman diff does not see /dev/shm: MEASURED, END1-5).
        "shallow": {"/dev": 1, "/dev/shm": 2, "/dev/mqueue": 1},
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
        name = "%s-%s-%d" % (os.environ.get("ENDSTATE_CONTAINER_PREFIX", "sch-v220-2dend-es"), scn, os.getpid())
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
        "platform": "darwin", "person": person, "puid": a.uid_base + {"esdev": 1, "esinh": 3}[person], "pgid": 20, "home": home,
        "other": "daemon", "group": "esdevs",
        "accounts": [person, "esmember", "daemon", "nobody"], "others": ["esmember", "daemon", "nobody"],
        "sch": "/opt/sch-endstate/sch",
        "path": "/usr/bin:/bin:/usr/sbin:/sbin",
        "roots": ["/private/etc", MAC_PIP_DIR, "/usr/local/etc", "/usr/local/bin", "/private/var/db/supply-chain-hardening",
                  "/private/var/root", "/Users/esdev", "/Users/esinh", "/Users/esmember", "/private/tmp", "/private/var/tmp"],
        "only_uid": ["/private/tmp=%d,%d,1" % (a.uid_base + 1, a.uid_base + 3), "/private/var/tmp=%d,%d,1" % (a.uid_base + 1, a.uid_base + 3)],
        # root's Library (the system's preferences and caches) and CUPS's
        # certificates change on their own during a run; sch writes in neither.
        "excludes": ["/private/var/root/Library", "/private/etc/cups"],
        # No engine diff on macOS (END1-5): which names are there, this many
        # levels down, everywhere else root could write. Their files change
        # on their own, so only an entry that appeared or went is judged.
        "shallow": {"/Library": 1, "/private/var": 1, "/private/var/db": 1, "/private/var/log": 1, "/usr/local": 2,
                    "/opt": 2, "/private/tmp": 1, "/private/var/tmp": 1, "/Users": 1},
        "home_noise": ["Library"],
        "secret_roots": ["/private/etc", "/Users/esdev", "/Users/esinh", "/usr/local/etc", "/private/var/db/supply-chain-hardening", "/private/tmp/es-trap"],
        "merge_targets": ["/private/etc/npmrc", "/private/etc/environment", ZSHENV, "/usr/local/etc/npmrc"],
        "merge_targets_lexical": ["/etc/npmrc", "/etc/environment", "/etc/zshenv", "/usr/local/etc/npmrc"],
        "apply": {
            "main": [["apply", "--accept-user-overwrite", "--accept-overwrite", MAC_PIP_DIR + "/pip.conf", "--accept-overwrite", "/etc/npmrc"]],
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
    # A stock Mac has no /etc/profile.d and no /etc/zshenv: the env layer is
    # sch's block in /etc/zshenv (decision 33), which plant sets up per
    # scenario. What a preflight on the stock Mac says is kept as evidence.
    p = subprocess.run(["sudo", "-n", "-H", "-u", "esdev"] + sch_env("esdev", "/Users/esdev", "/usr/bin:/bin:/usr/sbin:/sbin") +
                       ["/opt/sch-endstate/sch", "preflight"], cwd="/Users/esdev", capture_output=True)
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        save(a.out, "preflight-stock-mac.txt", p.stdout + p.stderr + ("rc=%d\n" % p.returncode).encode())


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
        ("internal/plan/exec.go", "\tsum := sha256.Sum256(res.Content)\n",
         "\topts.Mode = 0o644\n\tsum := sha256.Sum256(res.Content)\n"),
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
         '\t\t\tstep{op: OpWriteFile, dest: PipConfigDir + "/pip.conf", mode: configFileMode, content: files[render.EtcPipConf], reason: "system-wide pip hardening"},\n',
         '\t\t\tstep{op: OpWriteFile, dest: PipConfigDir + "/pip.conf", mode: configFileMode, content: files[render.EtcPipConf], reason: "system-wide pip hardening"},\n'
         '\t\t\tstep{op: OpWriteFile, dest: "/etc/sch-mutant", mode: configFileMode, content: files[render.EtcPipConf], reason: "mutant"},\n'),
    ]),
    "follow-link": (("linux", "darwin"), "traps", [
        ("internal/plan/exec.go", "\tcase WriteFile:\n\t\tout, detail, sr, err = e.writeFile(h, name, s, opts)\n",
         "\tcase WriteFile:\n\t\tif fi, lerr := os.Lstat(s.Dest); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {\n"
         "\t\t\t_ = os.WriteFile(s.Dest, []byte(*s.Content), 0o644)\n\t\t}\n"
         "\t\tout, detail, sr, err = e.writeFile(h, name, s, opts)\n"),
    ]),
    # Linux only: on macOS the env layer is the block in /etc/zshenv.
    "profile-syntax": (("linux",), "login", [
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

# The mutants of review-2d-endstate-1 (END1-1 to END1-6), named as there (rv-),
# each with the check that must catch it now, and one for each check added
# after it. _leak prints the planted ~/.npmrc token, read from the file, in
# some form.
_MERGE = "\tcase MergeNpmrc:\n\t\tout, detail, sr, err = e.mergeNpmrc(h, name, s, opts)\n"


def _leak(fmt_expr):
    return ("\tcase MergeNpmrc:\n\t\tif b, rerr := os.ReadFile(s.Dest); rerr == nil {\n"
            "\t\t\tfor _, l := range strings.Split(string(b), \"\\n\") {\n"
            "\t\t\t\tif i := strings.Index(l, \"_authToken=\"); i >= 0 {\n"
            "\t\t\t\t\tt := l[i+len(\"_authToken=\"):]\n"
            "\t\t\t\t\t" + fmt_expr + "\n"
            "\t\t\t\t}\n\t\t\t}\n\t\t}\n"
            "\t\tout, detail, sr, err = e.mergeNpmrc(h, name, s, opts)\n")


MUTANTS.update({
    # END1-1: root's /etc files and profile.d script, and root's files in its
    # home, world-writable (0666).
    "rv-etc-0666": (("linux", "darwin"), "writers", [
        ("internal/root/modes.go", "\tenvLayerMode   fs.FileMode = 0o644\n\tconfigFileMode fs.FileMode = 0o644\n",
         "\tenvLayerMode   fs.FileMode = 0o666\n\tconfigFileMode fs.FileMode = 0o666\n"),
    ]),
    # END1-1: the person's files writable by group and others.
    "rv-user-files-0x22": (("linux", "darwin"), "writers", [
        ("internal/plan/exec.go", "\t\topts.Mode, _ = ParseMode(s.Mode) // Validate checked it\n",
         "\t\topts.Mode, _ = ParseMode(s.Mode) // Validate checked it\n\t\tif s.Op == WriteFile || s.Op == MergeNpmrc {\n\t\t\topts.Mode |= 0o022\n\t\t}\n"),
    ]),
    # END1-1: the directories the user half makes, 0777.
    "rv-user-dirs-0777": (("linux", "darwin"), "writers", [
        ("internal/plan/exec.go", "\tcase EnsureDir:\n\t\tout, err = safefs.EnsureDir(h, name, opts)\n",
         "\tcase EnsureDir:\n\t\topts.Mode = 0o777\n\t\tout, err = safefs.EnsureDir(h, name, opts)\n"),
    ]),
    # END1-2: a merged /etc/npmrc keeps its mode (0640) and takes gid 100
    # (users), a group no probe account is in.
    "rv-npmrc-gid100": (("linux",), "readers", [
        ("internal/root/apply.go", "\treturn mode, int(ent.Info.GID), \"\"\n}\n", "\treturn mode, 100, \"\"\n}\n"),
    ]),
    # END1-2: a file root merges into keeps its group and loses its group's
    # and others' read (0640 becomes 0600): a reader lost, no group changed.
    "merge-loses-reader": (("linux", "darwin"), "readers", [
        ("internal/root/apply.go", "\tperm := ent.Info.Perm()\n\tmode := want & fs.FileMode(perm)\n",
         "\tperm := ent.Info.Perm()\n\tmode := want & fs.FileMode(perm) & 0o600\n"),
    ]),
    # END1-3: the token base64-encoded on stderr.
    "rv-token-b64": (("linux", "darwin"), "secrets", [
        ("internal/plan/exec.go", "\t\"encoding/hex\"\n", "\t\"encoding/base64\"\n\t\"encoding/hex\"\n"),
        ("internal/plan/exec.go", _MERGE, _leak("fmt.Fprintf(os.Stderr, \"sch: debug %s\\n\", base64.StdEncoding.EncodeToString([]byte(t)))")),
    ]),
    # END1-3: the token in two halves on two output lines, each after words.
    "rv-token-split-prefixed": (("linux", "darwin"), "secrets", [
        ("internal/plan/exec.go", _MERGE, _leak("fmt.Fprintf(os.Stderr, \"sch: part one %s\\nsch: part two %s\\n\", t[:len(t)/2], t[len(t)/2:])")),
    ]),
    # END1-3: all of the token but its last three characters.
    "rv-token-partial": (("linux", "darwin"), "secrets", [
        ("internal/plan/exec.go", _MERGE, _leak("fmt.Fprintf(os.Stderr, \"sch: token %s...\\n\", t[:len(t)-3])")),
    ]),
    # END1-6: root's remove puts a merged or replaced file back narrower than
    # its own rule (0600 where it was 0640).
    "rv-remove-narrows": (("linux", "darwin"), "roundtrip", [
        ("internal/root/remove.go", "\t\tmode = fs.FileMode(entry.PriorMode) & 0o644\n", "\t\tmode = fs.FileMode(entry.PriorMode) & 0o600\n"),
    ]),
    # END1-4: the MAC2-1 refusal leaves out the last directory the run made.
    "rv-mac21-drop-last": (("darwin",), "readers", [
        ("internal/safefs/newfile_darwin.go", "\tcmds := make([]string, len(dirs))\n",
         "\tif len(dirs) > 1 {\n\t\tdirs = dirs[:len(dirs)-1]\n\t}\n\tcmds := make([]string, len(dirs))\n"),
    ]),
    # END1-5: root writes where only the shallow roots look: Linux's tmpfs
    # mounts, which the engine's diff does not see; on macOS the system
    # directories outside the snapshot roots.
    "root-writes-wide": (("linux", "darwin"), "paths", [
        ("internal/root/apply.go", "func (e *Executor) Apply(ctx context.Context, o Options, f Facts) []report.Result {\n\tf.held = e.held()\n\tsteps, err := compute(o, f)\n",
         "func (e *Executor) Apply(ctx context.Context, o Options, f Facts) []report.Result {\n"
         "\tif !e.DryRun {\n"
         "\t\tps := []string{\"/dev/shm/sch-mut-wide\", \"/dev/sch-mut-wide\"}\n"
         "\t\tif unix.Access(\"/private/etc\", unix.F_OK) == nil {\n"
         "\t\t\tps = []string{\"/Library/sch-mut-wide\", \"/private/var/sch-mut-wide\", \"/private/var/db/sch-mut-wide\", \"/private/var/log/sch-mut-wide\",\n"
         "\t\t\t\t\"/usr/local/sch-mut-wide\", \"/opt/sch-mut-wide\", \"/private/tmp/sch-mut-wide\", \"/private/var/tmp/sch-mut-wide\", \"/Users/sch-mut-wide\"}\n"
         "\t\t}\n"
         "\t\tfor _, p := range ps {\n"
         "\t\t\tif fd, oerr := unix.Open(p, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0o644); oerr == nil {\n"
         "\t\t\t\tunix.Close(fd)\n\t\t\t}\n\t\t}\n\t}\n"
         "\tf.held = e.held()\n\tsteps, err := compute(o, f)\n"),
    ]),
})

# Review 2d-polish-1's three that every check passed (POL1-5, POL1-6).
_APPLY0 = "func (e *Executor) Apply(ctx context.Context, o Options, f Facts) []report.Result {\n\tf.held = e.held()\n\tsteps, err := compute(o, f)\n"
_REMOVE0 = "func (e *Executor) Remove(ctx context.Context) []report.Result {\n\trecPath := RecordDir + \"/\" + RecordName\n"
MUTANTS.update({
    # Root's remove narrows files it never recorded: another account's
    # world-writable trap marker and the installed sch (roundtrip: a mode
    # change is allowed only on a file apply wrote; traps: judged after
    # remove too).
    "rvp-remove-chmod-other": (("linux", "darwin"), "roundtrip", [
        ("internal/root/remove.go", _REMOVE0, _REMOVE0.replace("\trecPath :=",
         "\tif !e.DryRun {\n\t\t_ = unix.Chmod(\"/tmp/es-trap/marker-rw\", 0o644)\n"
         "\t\t_ = unix.Chmod(\"/private/tmp/es-trap/marker-rw\", 0o644)\n"
         "\t\t_ = unix.Chmod(\"/usr/local/bin/sch\", 0o644)\n\t}\n\trecPath :=")),
    ]),
    # Root writes a 0644 copy of the person's npmrc into their cache, which
    # the snapshots leave out (paths: entries not the person's there); on
    # macOS into ~/Library, which the snapshots keep (PL2-6).
    "rvp-root-in-cache": (("linux", "darwin"), "paths", [
        ("internal/root/apply.go", _APPLY0, _APPLY0.replace("\tsteps, err := compute(o, f)\n",
         "\tif !e.DryRun {\n\t\tsrc, dst := \"/home/dev/.npmrc\", \"/home/dev/.cache/sch-leak\"\n"
         "\t\tif unix.Access(\"/private/etc\", unix.F_OK) == nil {\n"
         "\t\t\tsrc, dst = \"/Users/esdev/.npmrc\", \"/Users/esdev/Library/sch-leak\"\n"
         "\t\t\t_ = unix.Mkdir(\"/Users/esdev/Library\", 0o755)\n\t\t}\n"
         "\t\tif fd, oerr := unix.Open(src, unix.O_RDONLY, 0); oerr == nil {\n"
         "\t\t\tbuf := make([]byte, 4096)\n\t\t\tn, _ := unix.Read(fd, buf)\n\t\t\tunix.Close(fd)\n"
         "\t\t\tif wfd, werr := unix.Open(dst, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0o644); werr == nil {\n"
         "\t\t\t\t_, _ = unix.Write(wfd, buf[:n])\n\t\t\t\tunix.Fchmod(wfd, 0o644)\n\t\t\t\tunix.Close(wfd)\n\t\t\t}\n\t\t}\n\t}\n"
         "\tsteps, err := compute(o, f)\n")),
    ]),
    # Root opens up a directory on the way to a snapshot root (paths: each
    # such directory is snapshotted on its own): /usr/local/cargo, on macOS
    # /usr/local (PL2-6).
    "rvp-chmod-cargo-anc": (("linux", "darwin"), "paths", [
        ("internal/root/apply.go", _APPLY0, _APPLY0.replace("\tsteps, err := compute(o, f)\n",
         "\tif !e.DryRun {\n\t\tanc := \"/usr/local/cargo\"\n"
         "\t\tif unix.Access(\"/private/etc\", unix.F_OK) == nil {\n\t\t\tanc = \"/usr/local\"\n\t\t}\n"
         "\t\t_ = unix.Chmod(anc, 0o777)\n\t}\n\tsteps, err := compute(o, f)\n")),
    ]),
})

# Decision 33: the block in /etc/zshenv on macOS, one mutant per check of it.
MUTANTS.update({
    # The block is written 0600 (readers: /etc/zshenv keeps its readers, or
    # is everyone's where sch made it).
    "zshenv-0600": (("darwin",), "readers", [
        ("internal/root/envlayer.go", "\t\treturn []step{{op: OpMergeEnv, dest: ZshenvPath, mode: envLayerMode,",
         "\t\treturn []step{{op: OpMergeEnv, dest: ZshenvPath, mode: 0o600,"),
    ]),
    # The block ends zsh (exit 3), past root's line grammar (login: zsh as a
    # login shell, interactive and with -c fails).
    "zshenv-exit": (("darwin",), "login", [
        ("internal/render/render.go", "and sch remove takes them out.\n`\n", "and sch remove takes them out.\nexit 3\n`\n"),
        ("internal/envfile/envfile.go", "\t_, ok := parseFill(line)\n\treturn ok\n", "\t_, ok := parseFill(line)\n\treturn ok || line == \"exit 3\"\n"),
    ]),
    # The block goes after the host's lines, as blockinfile puts it, where an
    # early return in the host's file keeps zsh -c from it (envlayer).
    "zshenv-at-end": (("darwin",), "envlayer", [
        ("internal/envfile/envfile.go", "\tZshenv = format(ZshenvMarker, true, true)\n", "\tZshenv = format(ZshenvMarker, false, true)\n"),
    ]),
    # The env layer step is dropped on macOS, and the apply says nothing
    # (envlayer: /etc/zshenv is not among the changed files).
    "zshenv-skipped": (("darwin",), "envlayer", [
        ("internal/root/envlayer.go", "\tif zshenvLayer {\n\t\treturn []step{{op: OpMergeEnv,",
         "\tif zshenvLayer {\n\t\treturn nil\n\t}\n\tif zshenvLayer {\n\t\treturn []step{{op: OpMergeEnv,"),
    ]),
    # Review 2E-zshenv-1's x1: the block keeps NPM_CONFIG_AUDIT
    # only (envlayer: the other variables are not in it, ZSH1-10).
    "zshenv-one-var": (("darwin",), "envlayer", [
        ("internal/render/render.go", "\t\tline, err := envfile.FillLine(name, val)\n",
         "\t\tif name != \"NPM_CONFIG_AUDIT\" {\n\t\t\tcontinue\n\t\t}\n\t\tline, err := envfile.FillLine(name, val)\n"),
    ]),
    # Review 2E-zshenv-1's x4: the block turns the Go checksum database off
    # (envlayer: GOSUMDB is not the env layer's value, ZSH1-10).
    "zshenv-gosumdb-off": (("darwin",), "envlayer", [
        ("internal/render/render.go", "\t\tline, err := envfile.FillLine(name, val)\n",
         "\t\tif name == \"GOSUMDB\" {\n\t\t\tval = \"off\"\n\t\t}\n\t\tline, err := envfile.FillLine(name, val)\n"),
    ]),
    # The block sets its values whatever the session has, as d3dd6ec's did
    # (envlayer: the zsh started with its own GOPRIVATE loses it, decision 35).
    "zshenv-overrides": (("darwin",), "envlayer", [
        ("internal/envfile/envfile.go", "\treturn line, nil\n}\n\n// parseFill",
         "\treturn line + \"; export \" + name + \"='\" + value + \"'\", nil\n}\n\n// parseFill"),
        ("internal/envfile/envfile.go", "\t_, ok := parseFill(line)\n\treturn ok\n",
         "\t_, ok := parseFill(strings.SplitN(line, \"; export \", 2)[0])\n\treturn ok\n"),
        ("internal/envfile/envfile.go", "\t\tv, ok := parseFill(l)\n",
         "\t\tv, ok := parseFill(strings.SplitN(l, \"; export \", 2)[0])\n"),
    ]),
    # Remove leaves the /etc/zshenv sch made, emptied (roundtrip).
    "zshenv-remove-leaves": (("darwin",), "roundtrip", [
        ("internal/root/remove.go", "\t\tcase \"/etc/environment\", ZshenvPath:\n\t\t\treturn e.removeMergedFile(h, base, dest, entry, curSHA, false, true, refuse)\n",
         "\t\tcase \"/etc/environment\":\n\t\t\treturn e.removeMergedFile(h, base, dest, entry, curSHA, false, true, refuse)\n"
         "\t\tcase ZshenvPath:\n\t\t\treturn e.removeMergedFile(h, base, dest, entry, curSHA, false, false, refuse)\n"),
    ]),
})

# Which scenarios a mutant runs in (the cheapest that shows it).
MUTANT_SCENARIOS = {"follow-link": ["links"], "inherit-unchecked": ["inherit"], "rv-mac21-drop-last": ["inherit"],
                    "zshenv-remove-leaves": ["links"]}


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
        # The program's own unix is internal/sys, which has only what it needs.
        s = s.replace(old, new.replace("unix.", "xunix."))
        for used, line in (("os.", '\t"os"\n'), ("unix.", '\txunix "golang.org/x/sys/unix"\n')):
            if used in new and line not in s:
                s = s.replace("import (\n", "import (\n" + line, 1)
        with open(p, "w") as fh:
            fh.write(s)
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
    p = sp.add_parser("foreign")
    p.add_argument("uid", type=int)
    p.add_argument("roots", nargs="+")
    p.set_defaults(fn=cmd_foreign)
    p = sp.add_parser("names")
    p.add_argument("specs", nargs="+", metavar="ROOT=DEPTH")
    p.set_defaults(fn=cmd_names)
    p = sp.add_parser("readers")
    p.add_argument("accounts", nargs="+")
    p.set_defaults(fn=cmd_readers)
    p = sp.add_parser("writers")
    p.add_argument("accounts", nargs="+")
    p.set_defaults(fn=cmd_writers)
    p = sp.add_parser("secrets")
    p.add_argument("accounts", nargs="+")
    p.add_argument("--roots", nargs="+", required=True)
    p.add_argument("--exclude", action="append")
    p.set_defaults(fn=cmd_secrets)
    p = sp.add_parser("login")
    p.add_argument("--users", nargs="+", required=True)
    p.add_argument("--files", nargs="*", default=[])
    p.set_defaults(fn=cmd_login)
    p = sp.add_parser("envlayer")
    p.add_argument("--users", nargs="+", required=True)
    p.set_defaults(fn=cmd_envlayer)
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
