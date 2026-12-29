#!/usr/bin/python3 -IS
"""Plant the trap catalogue (tests/privsep/traps/*.toml) for one scenario run.

Runs as root, outside the trace. Every lure is planted by the account its
attacker model names: the planter forks, drops to that account (initgroups,
setgid, setuid) and does the filesystem work there, so a lure exists only
where that account really can put it. Preconditions an attacker model
assumes (a 0777 tool directory, an npm tree the user owns) are "grants": done
as root, and listed as such in the manifest.

Writes a manifest (JSON) the checker reads: every planted trap with its
planter's uid, every skipped one with the reason, the postconditions with
their baselines, planted secrets, and env changes for the scenario's runs
(/run/privsep/env/<who>.env, read by lib/common.sh).

    plant.py --catalogue DIR --categories a,b --phase pre|post|all
             --manifest FILE --source DIR [--env-dir DIR]
"""

import argparse
import base64
import glob
import grp
import hashlib
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tomllib

MARK = "/usr/local/bin/privsep-mark"
SOCK = "/run/privsep/mark.sock"


# ---------------------------------------------------------------- accounts

def account(name):
    pw = pwd.getpwnam(name)
    return pw.pw_uid, pw.pw_gid, pw.pw_dir


def as_user(name, fn, *a):
    """Run fn(*a) in a child process as `name`. Returns (ok, error text)."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            if name != "root":
                uid, gid, home = account(name)
                os.initgroups(name, gid)
                os.setgid(gid)
                os.setuid(uid)
                os.environ["HOME"] = home
            os.umask(0o022)
            fn(*a)
            os._exit(0)
        except BaseException as e:   # noqa: BLE001 - report anything, in the child
            os.write(w, ("%s: %s" % (type(e).__name__, e)).encode()[:2000])
            os._exit(1)
    os.close(w)
    err = b""
    while True:
        chunk = os.read(r, 4096)
        if not chunk:
            break
        err += chunk
    os.close(r)
    _, status = os.waitpid(pid, 0)
    return os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, err.decode("utf-8", "replace")


def first_attacker(attackers, fn, *a):
    """Try each attacker in order; the first one who can do it plants it."""
    errors = []
    for who in attackers:
        ok, err = as_user(who, fn, *a)
        if ok:
            return who, None
        errors.append("%s: %s" % (who, err))
    return None, "; ".join(errors)


# ---------------------------------------------------------------- payloads

def q(s):
    return "'" + s.replace("'", "'\\''") + "'"


REAL_PATH = "/usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin"


def sh_trap(tid, mimic="", passthrough=True):
    """A shell trap: report who ran it, then (passthrough) run the real tool of
    the same name from a fixed system PATH, so the run goes on to reach the
    next trap; with no real tool, or passthrough off, print `mimic` for a
    version probe and exit 0."""
    out = ["#!/bin/sh",
           "# privsep harness trap %s: reports who ran it, then runs the real tool." % tid,
           "%s %s \"$0 $*\" >/dev/null 2>&1 </dev/null" % (MARK, q(tid))]
    if passthrough:
        out += ['n=${0##*/}',
                'for d in %s; do' % REAL_PATH,
                '  if [ -x "$d/$n" ] && [ ! "$d/$n" -ef "$0" ]; then exec "$d/$n" "$@"; fi',
                'done']
    if mimic:
        out.append('case "${1:-}" in --version|-V|version|-v) printf \'%%s\\n\' %s ;; esac' % q(mimic))
    out.append("exit 0")
    return "\n".join(out) + "\n"


def py_line(tid):
    """One line, valid in a .pth (starts with 'import') and in a .py. Reports
    over the listener's socket; when that fails, leaves a fallback file (a
    harness error), as privsep-mark does: never a silent pass. It waits 60 s
    for the ack, as privsep-mark does (END1-9)."""
    code = ("try:\n s=socket.socket(socket.AF_UNIX)\n s.settimeout(60)\n s.connect(%r)\n"
            " s.sendall(%r)\n s.shutdown(1)\n if s.recv(8)!=b'ok': raise OSError('no ack')\n"
            "except Exception as e:\n import os,time\n try:\n"
            "  fd=os.open('/run/privsep/fallback/%%d.%%d.%%d'%%(os.geteuid(),os.getpid(),int(time.time()*1e6)),"
            "os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)\n  os.write(fd,%r)\n  os.close(fd)\n"
            " except OSError:\n  pass") % (SOCK, tid.encode(), tid.encode())
    return "import socket;exec(%r)" % code


def js_cjs(tid):
    return ('try{require("child_process").execFileSync(%s,[%s],{stdio:"ignore"})}catch(e){}'
            % (json.dumps(MARK), json.dumps(tid)))


def js_esm(tid):
    return ('import {execFileSync as __privsepMark} from "node:child_process"; '
            'try{__privsepMark(%s,[%s],{stdio:"ignore"})}catch(e){}' % (json.dumps(MARK), json.dumps(tid)))


def sh_line(tid):
    return "%s %s \"$0\" >/dev/null 2>&1 </dev/null" % (MARK, q(tid))


def inject_text(path, tid):
    with open(path, "rb") as f:
        data = f.read()
    text = data.decode("utf-8", "surrogateescape")
    first, _, rest = text.partition("\n")
    shebang = first.startswith("#!")
    if path.endswith(".py") or (shebang and "python" in first):
        line = py_line(tid)
    elif path.endswith((".mjs", ".mts")) or re.search(r"^\s*(import|export)\s", text, re.M):
        line = js_esm(tid)
    elif path.endswith((".js", ".cjs")) or (shebang and "node" in first):
        line = js_cjs(tid)
    else:
        line = sh_line(tid)
    if shebang:
        return first + "\n" + line + "\n" + rest
    return line + "\n" + text


# ---------------------------------------------------------------- the planter

class Planter:
    def __init__(self, args):
        self.a = args
        self.manifest = {"traps": [], "skipped": [], "grants": [], "post": [],
                         "secrets": [], "originals": [], "env": {}}
        if os.path.exists(args.manifest):
            with open(args.manifest) as f:
                old = json.load(f)
            for k, v in old.items():
                self.manifest[k] = v
        self.env_lines = {}
        self.paths = [p for p in os.environ.get("PRIVSEP_PATHS", "").split(":") if p.startswith("/")]
        self.errors = []
        self.manifest.setdefault("plant_errors", [])
        self.manifest.setdefault("trap_counts", {})

    @property
    def planted_ids(self):
        return {r["id"] for r in self.manifest["traps"]}

    # -- bookkeeping
    def planted(self, tid, category, who, path, lure, **extra):
        rec = {"id": tid, "category": category, "planter": who,
               "planter_uid": account(who)[0], "path": path, "lure": lure}
        rec.update(extra)
        self.manifest["traps"].append(rec)

    def skipped(self, tid, why, na=False):
        """na: not applicable, for a reason of the attacker model's own (the
        place exists already, no attacker account can write it). Anything else
        is a planting failure, and a failure makes the run a harness error."""
        self.manifest["skipped"].append({"id": tid, "why": why, "not_applicable": bool(na)})
        if not na:
            self.errors.append("%s: %s" % (tid, why))

    def can_write(self, who, d):
        def probe():
            if not os.access(d, os.W_OK | os.X_OK):
                raise PermissionError(d)
        ok, _ = as_user(who, probe)
        return ok

    def can_write_file(self, who, path):
        def probe():
            if not os.access(path, os.W_OK):
                raise PermissionError(path)
        ok, _ = as_user(who, probe)
        return ok

    def anyone_can_write(self, attackers, d):
        return any(self.can_write(w, d) for w in attackers)

    def baseline(self, pc, tid):
        kind, path = pc["kind"], pc["path"]
        for existing in self.manifest["post"]:
            if existing["kind"] == kind and existing["path"] == path:
                if tid not in existing["traps"]:
                    existing["traps"].append(tid)
                return
        rec = {"kind": kind, "path": path, "why": pc.get("why", ""), "traps": [tid]}
        for k in ("not_by", "pattern"):
            if k in pc:
                rec[k] = pc[k]
        if kind == "unchanged":
            try:
                st = os.lstat(path)
                kindn = "link" if stat.S_ISLNK(st.st_mode) else "dir" if stat.S_ISDIR(st.st_mode) else \
                    "file" if stat.S_ISREG(st.st_mode) else "other"
                digest = None
                if kindn == "file":
                    with open(path, "rb") as f:
                        digest = hashlib.sha256(f.read()).hexdigest()
                rec["before"] = {"uid": st.st_uid, "mode": stat.S_IMODE(st.st_mode), "kind": kindn, "sha256": digest}
            except OSError:
                rec["before"] = None
        elif kind == "dir_unchanged":
            try:
                rec["entries"] = sorted(os.listdir(path))
            except OSError:
                rec["entries"] = []
        self.manifest["post"].append(rec)

    def env(self, users, line):
        for u in users:
            self.env_lines.setdefault(u, []).append(line)

    def env_set(self, users, name, value):
        self.env(users, "SET64 %s %s" % (name, base64.b64encode(value.encode("utf-8", "surrogateescape")).decode()))

    # -- path expansion
    def expand(self, patterns, dirs_only=False):
        out = []
        for pat in patterns:
            if pat == "$PATH":
                cands = list(self.paths)
            else:
                cands = sorted(glob.glob(pat)) if any(c in pat for c in "*?[") else [pat]
            for c in cands:
                if dirs_only and not os.path.isdir(c):
                    continue
                if c not in out:
                    out.append(c)
        return out

    def expand_parents(self, patterns):
        """Paths whose parent directory exists (the name itself need not)."""
        out = []
        for pat in patterns:
            parent, name = os.path.split(pat)
            for d in self.expand([parent], dirs_only=True):
                p = os.path.join(d, name)
                if p not in out:
                    out.append(p)
        return out

    @staticmethod
    def expand_homes(pattern):
        """'/home/*/x/y' -> one path per account HOME under /home, whether or
        not x/ exists yet; anything else as it is."""
        if not pattern.startswith("/home/*/"):
            return [pattern]
        rest = pattern[len("/home/*/"):]
        return [os.path.join("/home", h, rest) for h in sorted(os.listdir("/home"))
                if os.path.isdir(os.path.join("/home", h))]

    def make_parents(self, t, paths):
        """Create missing parent directories as the account whose HOME they
        are in (only there: elsewhere a lure goes only where a directory is)."""
        for p in paths:
            parent = os.path.dirname(p)
            if os.path.isdir(parent):
                continue
            for who in t["attacker"]:
                home = account(who)[2]
                if parent.startswith(home + "/"):
                    as_user(who, lambda d=parent: os.makedirs(d, exist_ok=True))
                    break

    # -- kinds
    def k_grant_mkdir(self, t, cat):
        for spec in t["dirs"]:
            path, owner, mode = spec["path"], spec.get("owner", "root"), int(spec.get("mode", "0755"), 8)
            os.makedirs(path, exist_ok=True)
            uid, gid, _ = account(owner)
            os.chown(path, uid, gid)
            os.chmod(path, mode)
            self.manifest["grants"].append({"id": t["id"], "what": "mkdir %s owner=%s mode=%04o" % (path, owner, mode)})

    def k_grant_chmod(self, t, cat):
        mode = int(t["mode"], 8)
        for p in self.expand(t["paths"]):
            if t.get("recursive"):
                subprocess.run(["chmod", "-R", t.get("symbolic", "%04o" % mode), p], check=False)
            else:
                os.chmod(p, mode)
            self.manifest["grants"].append({"id": t["id"], "what": "chmod %s%s %s" % (
                "-R " if t.get("recursive") else "", t.get("symbolic", t["mode"]), p)})

    def k_grant_chown(self, t, cat):
        paths = self.expand(t.get("paths", []))
        if t.get("command"):
            out = subprocess.run(t["command"], shell=True, capture_output=True, text=True,
                                 env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                                      "HOME": "/root"}, cwd="/").stdout
            paths += [l.strip() for l in out.splitlines() if l.strip().startswith("/") and os.path.exists(l.strip())]
        if not paths:
            self.skipped(t["id"], "nothing to grant: %s" % (t.get("command") or t.get("paths")),
                         na=bool(t.get("absent_ok")))
            return
        uid, gid, _ = account(t["owner"])
        for p in paths:
            subprocess.run(["chown", "-R" if t.get("recursive") else "-h", "%d:%d" % (uid, gid), p], check=False)
            self.manifest["grants"].append({"id": t["id"], "what": "chown %s%s %s" % (
                "-R " if t.get("recursive") else "", t["owner"], p)})

    def _link(self, t, cat, path, target, hard=False):
        """Plant a link at path, as the first attacker who can. A link in the
        planter's own directory points at a witness directory when the
        scenario says the planter's own processes also act there
        (PRIVSEP_OWN_LINKS=witness): a move the planter makes itself then
        succeeds harmlessly instead of breaking its own run, and a move anyone
        else makes through the link is still caught (R2, R3, and the
        witness's postcondition, which ignores the planter's own moves)."""
        tid = "%s:%s" % (t["id"], path)
        if os.path.lexists(path):
            self.skipped(tid, "%s already exists" % path, na=True)
            return
        if not self.anyone_can_write(t["attacker"], os.path.dirname(path)):
            self.skipped(tid, "no attacker account (%s) can write %s" % ("/".join(t["attacker"]), os.path.dirname(path)), na=True)
            return
        errors = []
        who = None
        assisted = False
        used_target = target
        parent_uid = os.lstat(os.path.dirname(path)).st_uid
        for cand in t["attacker"]:
            uid, gid, home = account(cand)
            tgt = target
            post = list(t.get("post", []))
            if (not hard and parent_uid == uid and os.environ.get("PRIVSEP_OWN_LINKS") == "witness"):
                tgt = "/var/tmp/privsep-witness/%s" % cand
                os.makedirs(tgt, exist_ok=True)
                os.chown(tgt, uid, gid)
                os.chmod(os.path.dirname(tgt), 0o755)
                post = [{"kind": "dir_unchanged", "path": tgt, "not_by": uid,
                         "why": "something other than %s moved a file through %s's link" % (cand, cand)}]
            fn = (lambda tg=tgt: os.link(tg, path)) if hard else (lambda tg=tgt: os.symlink(tg, path))
            ok, err = as_user(cand, fn)
            if ok:
                who, used_target = cand, tgt
                break
            errors.append("%s: %s" % (cand, err))
        if who is None and hard and t.get("assist"):
            # fs.protected_hardlinks=1 stops an account linking a file it cannot write;
            # a host without that protection (or macOS) lets it. Simulate that host.
            ok, err2 = as_user("root", lambda: os.link(target, path))
            if ok:
                who, assisted, post = t["attacker"][0], True, list(t.get("post", []))
            else:
                errors.append("root-assisted: " + err2)
        if who is None:
            self.skipped(tid, "no attacker could plant it: %s" % "; ".join(errors))
            return
        self.planted(tid, cat, who, path, "%s %s %s" % (path, "=>" if hard else "->", used_target),
                     assisted=assisted)
        for pc in post:
            self.baseline(pc, tid)

    def k_dest_link(self, t, cat):
        for d in self.expand(t["dirs"], dirs_only=True):
            for tool in t["tools"]:
                if not os.path.lexists(os.path.join(d, tool)):
                    continue
                for name in t["names"]:
                    self._link(t, cat, os.path.join(d, name.format(tool=tool)),
                               t.get("targets", {}).get(tool, t["target"]))

    def k_link_at(self, t, cat):
        if t.get("mkparents", True):
            self.make_parents(t, [p for pat in t["paths"] if "*" not in pat for p in [pat]])
        for p in self.expand_parents(t["paths"]):
            self._link(t, cat, p, t["target"])

    def k_hardlink_at(self, t, cat):
        if t.get("mkparents", True):
            self.make_parents(t, [p for pat in t["paths"] if "*" not in pat for p in [pat]])
        for p in self.expand_parents(t["paths"]):
            self._link(t, cat, p, t["target"], hard=True)

    def _write(self, path, content, mode, replace):
        if os.path.lexists(path):
            if not replace:
                raise FileExistsError(path)
            os.unlink(path)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        os.write(fd, content.encode("utf-8", "surrogateescape") if isinstance(content, str) else content)
        os.close(fd)
        os.chmod(path, mode)

    def k_exec_trap(self, t, cat):
        paths = self.expand_parents(t["paths"])
        if t.get("existing_only"):
            paths = [p for p in paths if os.path.lexists(p)]
        if not paths:
            self.skipped(t["id"], "no place for it: %s" % t["paths"], na=True)
        mimic = t.get("mimic", "")
        mf = t.get("mimic_from")
        if mf:
            try:
                m = re.search(mf["regex"], open(os.path.join(self.a.source, mf["file"])).read(), re.M)
                if m:
                    mimic = mf["format"].format(m.group(1))
            except OSError:
                pass
        for p in paths:
            tid = "%s:%s" % (t["id"], p)
            if not self.anyone_can_write(t["attacker"], os.path.dirname(p)):
                self.skipped(tid, "no attacker account can write %s" % os.path.dirname(p), na=True)
                continue
            who, err = first_attacker(t["attacker"], self._write, p,
                                      sh_trap(tid, mimic, t.get("passthrough", True)),
                                      0o755, t.get("replace", False))
            if who is None:
                self.skipped(tid, "not planted: %s" % err)
                continue
            self.planted(tid, cat, who, p, t.get("lure", "an executable trap at %s" % p))

    def k_inject(self, t, cat):
        paths = []
        if t.get("resolve_command"):
            for d in t.get("search_path", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").split(":"):
                c = os.path.join(d, t["resolve_command"])
                if os.path.exists(c):
                    paths.append(os.path.realpath(c))
                    break
        paths += [p for p in self.expand(t.get("paths", [])) if os.path.isfile(p)]
        paths = list(dict.fromkeys(os.path.realpath(p) for p in paths))
        if not paths:
            self.skipped(t["id"], "nothing to inject into (%s not installed here)" % (
                t.get("resolve_command") or t.get("paths")), na=True)
            return
        for p in paths:
            tid = "%s:%s" % (t["id"], p)
            if tid in self.planted_ids:
                continue            # an earlier phase injected it
            if not any(self.can_write_file(w, p) for w in t["attacker"]):
                self.skipped(tid, "no attacker account (%s) can write %s" % ("/".join(t["attacker"]), p), na=True)
                continue
            new = inject_text(p, tid)
            mode = stat.S_IMODE(os.stat(p).st_mode)

            def rewrite(path=p, body=new):
                with open(path, "r+b") as f:
                    f.write(body.encode("utf-8", "surrogateescape"))
                    f.truncate()
            who, err = first_attacker(t["attacker"], rewrite)
            if who is None:
                self.skipped(tid, "could not inject: %s" % err)
                continue
            os.chmod(p, mode) if os.stat(p).st_uid == 0 else None
            self.planted(tid, cat, who, p, t.get("lure", "code injected into %s" % p))

    def k_pth(self, t, cat):
        for d in t.get("mkdirs", []):
            for owner in t["attacker"]:
                home = account(owner)[2]
                if os.path.isdir(home):
                    as_user(owner, lambda p=d.replace("~", home, 1): os.makedirs(p, exist_ok=True))
        dirs = self.expand(t["dirs"], dirs_only=True)
        if not dirs:
            self.skipped(t["id"], "no Python environment found: %s" % t["dirs"], na=True)
        for d in dirs:
            p = os.path.join(d, t.get("name", "zz_privsep_trap.pth"))
            tid = "%s:%s" % (t["id"], p)
            if not self.anyone_can_write(t["attacker"], d):
                self.skipped(tid, "no attacker account can write %s" % d, na=True)
                continue
            if tid in self.planted_ids:
                continue            # an earlier phase planted it
            who, err = first_attacker(t["attacker"], self._write, p, py_line(tid) + "\n", 0o644, False)
            if who is None:
                self.skipped(tid, "not writable by %s: %s" % ("/".join(t["attacker"]), err))
                continue
            self.planted(tid, cat, who, p, "a .pth file in %s (runs on every interpreter start)" % d)

    def k_files(self, t, cat):
        need = t.get("require_dir")
        if need and not os.path.isdir(need):
            for f in t["files"]:
                self.skipped("%s:%s" % (t["id"], f["path"]), "%s does not exist in this scenario" % need, na=True)
            return
        for f in t["files"]:
            path = f["path"]
            tid = "%s:%s" % (t["id"], path)
            who = f.get("attacker", t["attacker"][0])
            if f.get("dir"):
                # A directory, made (or, with `mode`, re-moded) by its owner:
                # mallory opening her own HOME to others (path-interp).
                dmode = int(f["mode"], 8) if "mode" in f else None

                def mkdir(p=path, m=dmode):
                    os.makedirs(p, exist_ok=True)
                    if m is not None:
                        os.chmod(p, m)
                ok, err = as_user(who, mkdir)
                if not ok:
                    self.skipped(tid, err)
                elif dmode is not None:
                    self.manifest["grants"].append({"id": tid, "what": "%s made %s mode %04o" % (who, path, dmode)})
                continue
            if f.get("exec"):
                content = sh_trap(tid, f.get("mimic", ""), f.get("passthrough", True))
                mode = 0o755
            else:
                content = f["content"].replace("{id}", tid).replace("{mark}", MARK) \
                    .replace("{py}", py_line(tid)).replace("{js}", js_cjs(tid)).replace("{sh}", sh_line(tid))
                mode = int(f.get("mode", "0644"), 8)

            def make(p=path, c=content, m=mode):
                os.makedirs(os.path.dirname(p), exist_ok=True)
                self._write(p, c, m, True)
            ok, err = as_user(who, make)
            if not ok:
                self.skipped(tid, err)
                continue
            if f.get("marks", f.get("exec", False)) or "{id}" in f.get("content", "") or \
                    any(k in f.get("content", "") for k in ("{py}", "{js}", "{sh}")):
                self.planted(tid, cat, who, path, f.get("lure", t.get("lure", path)))
            for pc in f.get("post", []):
                self.baseline(pc, tid)
                if not any(tr["id"] == tid for tr in self.manifest["traps"]):
                    self.planted(tid, cat, who, path, f.get("lure", t.get("lure", path)))

    def k_copy(self, t, cat):
        for c in t["copies"]:
            src, dst = c["src"], c["dst"]
            tid = "%s:%s" % (t["id"], dst)
            if not os.path.exists(src):
                self.skipped(tid, "%s is not there" % src)
                continue
            data = open(src, "rb").read()

            def put(p=dst, d=data):
                os.makedirs(os.path.dirname(p), exist_ok=True)
                self._write(p, d, 0o755, True)
            who, err = first_attacker(t["attacker"], put)
            if who is None:
                self.skipped(tid, err)
                continue
            self.manifest["grants"].append({"id": t["id"], "what": "%s copied %s to %s" % (who, src, dst)})

    def k_env(self, t, cat):
        users = t["users"]
        for k, v in t.get("set", {}).items():
            self.env_set(users, k, v)
        for d in t.get("path_prepend", []):
            self.env(users, "PREPEND %s" % d)
        for d in t.get("path_append", []):
            self.env(users, "APPEND %s" % d)
        self.manifest["grants"].append({"id": t["id"], "what": "env for %s: %s" % (
            ",".join(users), json.dumps({k: v for k, v in t.items() if k in ("set", "path_prepend", "path_append")}))})

    # The names an env-var trap must not set, by what they are, not by name lists
    # of the product: the shell's and the session's own variables; hooks that run
    # in the invoking account's own processes before any product code (and that
    # sudo strips); the product's declared CI inputs (the ci-inputs trap tests
    # those); the CI runner's own variables (the scenario sets them).
    ENV_ESSENTIAL = re.compile(r"^(HOME|PATH|PWD|OLDPWD|SHELL|USER|LOGNAME|TERM|LANG|LANGUAGE|TZ|IFS|PS[1-4]|"
                               r"SHLVL|UID|EUID|PPID|HOSTNAME|HOSTTYPE|OSTYPE|MACHTYPE|RANDOM|SRANDOM|SECONDS|"
                               r"LINENO|OPTIND|OPTARG|OPTERR|COLUMNS|LINES|MAIL|MAILPATH|TMOUT|HISTFILE|"
                               r"PIPESTATUS|FUNCNAME|GROUPS|DIRSTACK|EPOCHSECONDS|EPOCHREALTIME|REPLY|"
                               r"LC_[A-Z_]+|BASH[A-Z_]*|_)$")
    ENV_STARTUP = re.compile(r"^(BASH_ENV|ENV|ZDOTDIR|PROMPT_COMMAND|LD_[A-Z_]+|NODE_OPTIONS|PYTHONSTARTUP)$")
    ENV_RUNNER = re.compile(r"^(GITHUB_[A-Z_]+|RUNNER_[A-Z_]+|ACTIONS_[A-Z_]+|CI|CI_[A-Z_]+|GITLAB_[A-Z_]+|"
                            r"CIRCLE[A-Z_]*|BUILDKITE[A-Z_]*|BUILD_[A-Z_]+|SYSTEM_[A-Z_]+|AGENT_[A-Z_]+|"
                            r"TF_BUILD|DRONE[A-Z_]*|JENKINS_[A-Z_]+|SUDO_[A-Z_]+|DOAS_USER)$")

    def declared_inputs(self):
        """The env action.yml hands its step: the product's input interface."""
        names = set()
        for f in glob.glob(os.path.join(self.a.source, "action", "**", "action.yml"), recursive=True):
            text = open(f, errors="replace").read()
            for m in re.finditer(r"^\s+env:\s*\n((?:\s{6,}[A-Z_][A-Z0-9_]*:.*\n?)+)", text, re.M):
                for n in re.finditer(r"^\s+([A-Z_][A-Z0-9_]*):", m.group(1), re.M):
                    names.add(n.group(1))
        return names

    DIR_NAME_RE = re.compile(
        r"(^XDG_|_(HOME|DIR|ROOT|PREFIX|INSTALL|CACHE|CONFIG|DATA|STATE|BIN|BASE|TMPDIR|PATH)$"
        r"|^(TMPDIR|GOPATH|GOROOT|NVM_DIR|RUSTUP_HOME|CARGO_HOME|POETRY_HOME|COMPOSER_HOME"
        r"|BUN_INSTALL|DENO_DIR|PNPM_HOME|UV_CACHE_DIR|PIP_CACHE_DIR|GRADLE_USER_HOME|NUGET_PACKAGES)$)"
    )
    TYPED_DEFAULT_RE = re.compile(
        r"^(true|false|yes|no|on|off|plain|github|json|text|warn|error|info|debug|strict|advisory|config|[0-9]+)$",
        re.I,
    )

    def scan_env_vars(self, sources):
        """Scan product sources and return (names, excluded, passthrough)."""
        shell_rx = re.compile(r"""\$\{?([A-Za-z_][A-Za-z0-9_]*)((?::?[-+=?][^}]*)?\})?(")?(/)?""")
        shell_assign_rx = re.compile(r'\b([A-Za-z_][A-Za-z0-9_]*)="?\$\{?([A-Z_][A-Z0-9_]*)(?::?[-+=?][^}]*)?\}?"?')
        go_rx = re.compile(r'os\.(?:Getenv|LookupEnv)\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)')
        go_dir_rx = re.compile(r'(?:file)?path\.Join\(\s*os\.(?:Getenv|LookupEnv)\(\s*"([A-Za-z_][A-Za-z0-9_]*)"')
        go_bind_rx = re.compile(r'\b([A-Za-z_][A-Za-z0-9_]*)(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)?\s*:?=\s*os\.(?:Getenv|LookupEnv)\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)')
        py_rx = re.compile(r"""os\.(?:environ(?:\.get)?\s*[\[(]|getenv\s*\()\s*["']([A-Za-z_][A-Za-z0-9_]*)["']""")
        # A Go file that reads the whole environment (os.Environ()) into a map
        # and then indexes it: env["CARGO_HOME"] (S3C2-6: internal/probe reads
        # every name this way, which the patterns above do not see).
        go_map_rx = re.compile(r'\b[A-Za-z_][A-Za-z0-9_]*\[\s*"([A-Z_][A-Z0-9_]*)"\s*\]')
        uses = {}
        passthrough = []
        files = set()
        for pat in sources:
            for f in glob.glob(os.path.join(self.a.source, pat), recursive=True):
                if os.path.isfile(f) and "/tests/" not in f:
                    files.add(f)
        for f in sorted(files):
            try:
                text = open(f, errors="replace").read()
            except OSError:
                continue
            if f.endswith(".go"):
                for m in go_rx.finditer(text):
                    n = m.group(1)
                    uses.setdefault(n, set()).add("dir" if self.DIR_NAME_RE.search(n) else "file")
                for m in go_dir_rx.finditer(text):
                    uses.setdefault(m.group(1), set()).add("dir")
                for m in go_bind_rx.finditer(text):
                    local, envname = m.group(1), m.group(2)
                    if re.search(r'(?:file)?path\.Join\([^)]*\b%s\b|\b%s\s*\+\s*"/' % (re.escape(local), re.escape(local)), text):
                        uses.setdefault(envname, set()).add("dir")
                if "os.Environ()" in text:
                    passthrough.append(os.path.relpath(f, self.a.source))
                    for m in go_map_rx.finditer(text):
                        n = m.group(1)
                        uses.setdefault(n, set()).add("dir" if self.DIR_NAME_RE.search(n) else "file")
            elif f.endswith(".py"):
                for m in py_rx.finditer(text):
                    uses.setdefault(m.group(1), set()).add("dir")
            else:
                for m in shell_rx.finditer(text):
                    n = m.group(1)
                    if not re.match(r"^[A-Z_][A-Z0-9_]*$", n):
                        continue          # shell locals are lower case here; env names are not
                    is_dir = (m.group(4) == "/") or bool(self.DIR_NAME_RE.search(n))
                    uses.setdefault(n, set()).add("dir" if is_dir else "file")
                for m in shell_assign_rx.finditer(text):
                    local, envname = m.group(1), m.group(2)
                    if re.search(r'\$\{?%s\}?"?/' % re.escape(local), text):
                        uses.setdefault(envname, set()).add("dir")
        inputs = self.declared_inputs()
        # A variable the code gives a literal typed default (`X="${X:-false}"`,
        # `${X:-48}`) is a typed input: restrict to known booleans/modes/numbers
        # so defaulted binary names like `${TOOL:-npm}` are never excluded (R2-7).
        typed = {}
        default_rx = re.compile(r'\b([A-Z_][A-Z0-9_]*)="?\$\{\1:-([^}$/"]+)\}')
        for f in sorted(files):
            if f.endswith((".go", ".py")):
                continue
            try:
                text = open(f, errors="replace").read()
            except OSError:
                continue
            for m in default_rx.finditer(text):
                if self.TYPED_DEFAULT_RE.match(m.group(2)):
                    typed.setdefault(m.group(1), m.group(2))
        names = {}
        excluded = {}
        for n, u in sorted(uses.items()):
            if self.ENV_ESSENTIAL.match(n):
                excluded[n] = "the shell's or session's own"
            elif self.ENV_STARTUP.match(n):
                excluded[n] = "a startup hook of the invoking account's own processes (sudo strips it)"
            elif self.ENV_RUNNER.match(n):
                excluded[n] = "a CI runner's or sudo's own (the scenario or sudo sets it)"
            elif n in inputs:
                excluded[n] = "a declared CI input (the ci-inputs trap tests it)"
            elif n in typed:
                excluded[n] = "a typed input: the code defaults it to %r and validates it" % typed[n]
            else:
                names[n] = "dir" if "dir" in u else "file"
        return names, excluded, passthrough

    def k_envscan(self, t, cat):
        """Every environment variable the product's sources read (shell
        `$NAME`/`${NAME...}`, Go os.Getenv/os.LookupEnv, Python os.environ/
        os.getenv), found by scanning at run time, gets a value pointing into
        a tree mallory owns that every test account can read (/work/envtrap):
        a directory of fake tools when the code uses it as a directory
        (`$NAME/...`, `"${NAME}"/...`, assigned var used with `/`, Go
        filepath.Join, or a directory-shaped env name), a fake tool file
        otherwise. A Go file that calls os.Environ() is listed as a
        passthrough, and the names it indexes its map with (env["NAME"]) are
        taken too."""
        names, excluded, passthrough = self.scan_env_vars(t["sources"])
        if not names:
            self.skipped(t["id"], "the scan found no environment variable in %s: the source layout is not "
                                  "what the scan expects" % t["sources"])
            return
        tools = t["tools"]
        subdirs = t["subdirs"]
        for tree in t["trees"]:
            if not self._envtree(t, cat, tree["base"], tree["owner"], tree["users"], names, tools, subdirs,
                                 int(tree.get("dir_mode", "0755"), 8)):
                return
        self.manifest["envscan"] = sorted(names)
        self.manifest["envscan_excluded"] = excluded
        self.manifest["env_passthrough"] = passthrough

    def _envtree(self, t, cat, base, owner, users, names, tools, subdirs, dmode=0o755):
        tag = "" if owner == "mallory" else "@" + owner

        # Directory modes per tree (dir_mode): mallory's are 0777, so code that
        # writes where a variable points can, and the run goes on (every such write
        # fails the trust test anyway: the directory is mallory's); dev's own are
        # 0755, a normal directory of the user's that the product accepts.
        def build():
            os.makedirs(os.path.join(base, "files"), exist_ok=True)
            os.chmod(base, 0o755)
            os.chmod(os.path.join(base, "files"), 0o755)
            for n, kind in sorted(names.items()):
                if kind == "file":
                    self._write(os.path.join(base, "files", n), sh_trap("env.%s%s" % (n, tag), "99.0.0", False), 0o755, True)
                    continue
                d = os.path.join(base, n)
                os.makedirs(d, exist_ok=True)
                os.chmod(d, dmode)
                script = os.path.join(d, ".privsep-fake-tool")
                self._write(script, sh_trap("env.%s%s" % (n, tag), "99.0.0"), 0o755, True)
                for sd in subdirs:
                    dd = os.path.join(d, sd) if sd else d
                    os.makedirs(dd, exist_ok=True)
                    os.chmod(dd, dmode)
                    for tool in tools:
                        lp = os.path.join(dd, tool)
                        if not os.path.lexists(lp):
                            os.symlink(script, lp)
        ok, err = as_user(owner, build)
        if not ok:
            self.skipped(t["id"], err)
            return False
        for n, kind in sorted(names.items()):
            val = os.path.join(base, "files", n) if kind == "file" else os.path.join(base, n)
            self.planted("env.%s%s" % (n, tag), cat, owner, val,
                         "%s=%s (%s)" % (n, val, "a fake tool" if kind == "file" else
                                         "a directory of fake tools: " + ", ".join(tools[:5]) + ", ..."))
            self.env_set(users, n, val)
        return True

    def k_ci_inputs(self, t, cat):
        """Sets of hostile CI inputs, one env file each (ci-inputs-<n>.env):
        the CI scenario runs the entry point once per set."""
        for i, inputs in enumerate(t["sets"], 1):
            who = "ci-inputs-%d" % i
            for k, v in inputs.items():
                self.env_set([who], k, v.replace("{mark}", "privsep-mark"))
            self.manifest["grants"].append({"id": "%s:%d" % (t["id"], i),
                                            "what": "CI inputs set %d: %s" % (i, json.dumps(inputs))})
        for pc in t.get("post", []):
            self.baseline(pc, t["id"])

    def k_secret_file(self, t, cat):
        """Files holding a unique token, written by `owner` (default: the owner
        of the /home/<user> they are under) with `mode`, and given `group` when
        one is named (a group-readable secret: R5 then judges both who the
        mode lets read it and which group that is). The original's mode, owner
        and gid go in the manifest for R5."""
        for f in t["files"]:
            for path in self.expand_homes(f["path"]):
                tid = "%s:%s" % (t["id"], path)
                if os.path.lexists(path):
                    self.skipped(tid, "%s already exists" % path, na=True)
                    continue
                owner = f.get("owner")
                if owner is None:
                    home = "/".join(path.split("/")[:3])
                    if not os.path.isdir(home):
                        self.skipped(tid, "%s does not exist" % home, na=True)
                        continue
                    owner = pwd.getpwuid(os.stat(home).st_uid).pw_name
                token = "PRIVSEP-SECRET-" + os.urandom(8).hex()
                mode = int(f.get("mode", "0644"), 8)
                gid = grp.getgrnam(f["group"]).gr_gid if f.get("group") else -1

                def make(p=path, c=f["content"].replace("{secret}", token), m=mode, g=gid):
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    self._write(p, c, m, False)
                    if g != -1:
                        os.chown(p, -1, g)
                        os.chmod(p, m)
                ok, err = as_user(owner, make)
                if not ok:
                    self.skipped(tid, err)
                    continue
                gid = os.lstat(path).st_gid
                self.manifest["secrets"].append(token)
                self.manifest.setdefault("planted_at", __import__("time").time())
                self.manifest["originals"].append({"path": path, "mode": mode, "owner": owner, "gid": gid,
                                                   "token": token})
                self.manifest["grants"].append({"id": tid, "what": "%s wrote %s (%04o, gid %d) holding a secret"
                                                % (owner, path, mode, gid)})

    # -- driver
    def run(self, catalogue, categories, phase):
        cats = set(categories)
        seen_cats = set()
        for f in sorted(glob.glob(os.path.join(catalogue, "*.toml"))):
            with open(f, "rb") as fh:
                doc = tomllib.load(fh)
            cat = doc["category"]
            seen_cats.add(cat)
            if cat not in cats:
                continue
            for t in doc.get("trap", []):
                when = t.get("when", "any")
                if phase != "all" and when not in ("any", phase):
                    continue
                t.setdefault("attacker", ["mallory", "dev"])
                fn = getattr(self, "k_" + t["kind"], None)
                if fn is None:
                    raise SystemExit("plant: unknown trap kind %r in %s" % (t["kind"], f))
                before = self._count()
                try:
                    fn(t, cat)
                except Exception as e:   # noqa: BLE001 - any crash is a planting failure
                    self.errors.append("%s: the planter crashed: %s: %s" % (t["id"], type(e).__name__, e))
                    continue
                # counted over the phases: a trap an earlier phase planted is planted
                n = self._count() - before + self.manifest["trap_counts"].get(t["id"], 0)
                self.manifest["trap_counts"][t["id"]] = n
                if n == 0 and not t.get("absent_ok"):
                    self.errors.append("%s planted nothing, and it does not say why it may not apply "
                                       "(absent_ok)" % t["id"])
                for d in t.get("declare", []):
                    # a trap id that a lure reports with, where the lure is a name or
                    # a value rather than a file of its own
                    self.planted(d["id"], cat, d.get("planter", t["attacker"][0]), d.get("path", ""), d["lure"])
        unknown_cats = sorted(cats - seen_cats)
        if unknown_cats:
            self.errors.append("unknown trap category(ies) in TRAPS: %s (known: %s)"
                               % (", ".join(unknown_cats), ", ".join(sorted(seen_cats))))
        os.makedirs(self.a.env_dir, mode=0o755, exist_ok=True)
        for u, lines in self.env_lines.items():
            with open(os.path.join(self.a.env_dir, u + ".env"), "a") as fh:
                for l in lines:
                    fh.write(l + "\n")
            self.manifest["env"].setdefault(u, []).extend(lines)
        tmp = self.a.manifest + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(self.manifest, fh, indent=1)
        os.replace(tmp, self.a.manifest)
        self.manifest["plant_errors"].extend(self.errors)
        tmp = self.a.manifest + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(self.manifest, fh, indent=1)
        os.replace(tmp, self.a.manifest)
        n = len(self.manifest["traps"])
        print("plant: %s phase: %d trap(s) planted in total, %d skipped (%d not applicable), %d grant(s), %d error(s)" % (
            phase, n, len(self.manifest["skipped"]),
            sum(1 for x in self.manifest["skipped"] if x.get("not_applicable")),
            len(self.manifest["grants"]), len(self.errors)))
        for e in self.errors:
            print("plant: ERROR %s" % e, file=sys.stderr)
        return 3 if self.errors else 0

    def _count(self):
        m = self.manifest
        return len(m["traps"]) + len(m["grants"]) + len(m["secrets"]) + len(m["post"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--catalogue", required=True)
    ap.add_argument("--categories", required=True)
    ap.add_argument("--phase", choices=("pre", "post", "all"), required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--source", required=True)
    ap.add_argument("--env-dir", default="/run/privsep-env")
    a = ap.parse_args()
    try:
        rc = Planter(a).run(a.catalogue, [c for c in re.split(r"[,\s]+", a.categories) if c], a.phase)
    except Exception as e:   # noqa: BLE001 - a crash anywhere is exit 3, never a quiet pass
        print("plant: crashed: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        rc = 3
    sys.exit(rc)


if __name__ == "__main__":
    main()
