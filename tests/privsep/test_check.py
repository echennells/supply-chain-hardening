#!/usr/bin/env python3
"""Unit tests for tests/privsep/check, on small synthetic traces.

    python3 -m unittest tests/privsep/test_check.py      (or run this file)

Each rule has a case that must fire and a control that must not. The
filesystem is a FakeFS: no root, no container, runs anywhere.
"""

import hashlib
import hmac
import importlib.machinery
import importlib.util
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_loader = importlib.machinery.SourceFileLoader("privsep_check", os.path.join(HERE, "check"))
_spec = importlib.util.spec_from_loader("privsep_check", _loader)
check = importlib.util.module_from_spec(_spec)
_loader.exec_module(check)

ROOT, DEV, MAL = 0, 1000, 1001

# A small host: root's system dirs, dev's and mallory's homes, a sticky /tmp.
BASE = {
    "/": ("dir", ROOT, ROOT, 0o755),
    "/etc": ("dir", ROOT, ROOT, 0o755),
    "/etc/shadow": ("file", ROOT, 42, 0o640, "root:*:1::::::\n", 2),
    "/etc/cron.daily": ("dir", ROOT, ROOT, 0o755),
    "/usr": ("dir", ROOT, ROOT, 0o755),
    "/usr/bin": ("dir", ROOT, ROOT, 0o755),
    "/usr/bin/ls": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
    "/usr/bin/mv": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
    "/usr/bin/sudo": ("file", ROOT, ROOT, 0o4755, "\x7fELF"),
    "/usr/bin/python3": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
    "/usr/bin/npm": ("link", ROOT, ROOT, 0o777, "../lib/node_modules/npm/bin/npm-cli.js"),
    "/usr/lib": ("dir", ROOT, ROOT, 0o755),
    "/usr/lib/node_modules": ("dir", ROOT, ROOT, 0o755),
    "/usr/lib/node_modules/npm": ("dir", ROOT, ROOT, 0o755),
    "/usr/lib/node_modules/npm/bin": ("dir", ROOT, ROOT, 0o755),
    "/usr/lib/node_modules/npm/bin/npm-cli.js": ("file", ROOT, ROOT, 0o755, "#!/usr/bin/env node\n"),
    "/tmp": ("dir", ROOT, ROOT, 0o1777),
    "/home": ("dir", ROOT, ROOT, 0o755),
    "/home/dev": ("dir", DEV, DEV, 0o750),
    "/home/dev/.bun": ("dir", DEV, DEV, 0o755),
    "/home/dev/.bun/bin": ("dir", DEV, DEV, 0o755),
    "/home/dev/.bun/bin/bun-real": ("link", DEV, DEV, 0o777, "/etc/cron.daily"),
    "/home/dev/.bun/bin/bun": ("file", DEV, DEV, 0o755, "#!/bin/sh\n"),
    "/home/dev/bin": ("dir", DEV, DEV, 0o755),
    "/home/dev/bin/tool": ("file", DEV, DEV, 0o755, "#!/bin/sh\n"),
    "/home/dev/venv": ("dir", DEV, DEV, 0o755),
    "/home/dev/venv/bin": ("dir", DEV, DEV, 0o755),
    "/home/dev/venv/bin/python3": ("link", DEV, DEV, 0o777, "/usr/bin/python3"),
    "/home/dev/venv/lib": ("dir", DEV, DEV, 0o755),
    "/home/dev/venv/lib/evil.pth": ("file", DEV, DEV, 0o644, "import os\n"),
    "/home/dev/.npmrc.1.2026-11-30@01:02:03~": ("file", DEV, DEV, 0o644, "//r/:_authToken=SEKRET-1\n"),
    "/home/dev/.npmrc.2.2026-11-30@01:02:04~": ("file", DEV, DEV, 0o600, "//r/:_authToken=SEKRET-1\n"),
    "/home/dev/.npmrc": ("file", DEV, DEV, 0o644, "//r/:_authToken=SEKRET-1\n"),
    "/home/mallory": ("dir", MAL, MAL, 0o755),
    "/home/mallory/link-to-etc": ("link", MAL, MAL, 0o777, "/etc"),
    "/home/mallory/shadow-hl": ("file", ROOT, 42, 0o640, "root:*:1::::::\n", 2),
    "/srv": ("dir", ROOT, ROOT, 0o777),
    "/opt": ("dir", ROOT, ROOT, 0o755),
    "/opt/tool": ("file", ROOT, ROOT, 0o755, "#!/home/dev/bin/tool\n"),
}


def run(trace, extra=None, planted=None, initial_uid=ROOT, cwd="/"):
    spec = dict(BASE)
    spec.update(extra or {})
    fs = check.FakeFS(spec)
    ck = check.Checker(fs, "t", "test", [MAL], initial_uid, cwd, planted)
    ck.run_trace(trace.strip("\n").splitlines())
    return ck


def rules(ck, counted_only=True):
    return sorted(r["rule"] for r in ck.records() if r["counted"] or not counted_only)


class Parsing(unittest.TestCase):
    def test_unfinished_resumed_and_fd_groups(self):
        lines = [
            '10 openat(AT_FDCWD</ho\\76me>, "a,b", O_RDONLY <unfinished ...>',
            '11 openat(AT_FDCWD</>, "/dev/null", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3</dev/null<char 1:3>>',
            '10 <... openat resumed>) = 4</ho\\76me/a,b>',
            '12 renameat2(AT_FDCWD</x y>, "s", 3</etc>, "d", RENAME_NOREPLACE) = 0',
        ]
        evs = list(check.parse_trace(lines))
        # pid 10's call completes after pid 11's, so it comes second
        self.assertEqual([(e.pid, e.name) for e in evs], [(11, "openat"), (10, "openat"), (12, "renameat2")])
        self.assertEqual(evs[1].args[0][2], "/ho>me")       # \76 is '>'
        self.assertEqual(evs[1].args[1][1], "a,b")
        self.assertEqual(evs[1].retpath, "/ho>me/a,b")
        self.assertEqual(evs[0].retpath, "/dev/null")       # device detail dropped
        self.assertEqual(evs[2].args[2][2], "/etc")
        self.assertEqual(evs[2].args[4][1], "RENAME_NOREPLACE")

    def test_escapes(self):
        self.assertEqual(check.unescape('a\\nb\\"c\\\\d\\x41\\101'), 'a\nb"c\\dAA')

    def test_failed_calls_are_ignored(self):
        ck = run('5 execve("/home/dev/bin/tool", ["tool"], 0x0 /* 1 vars */) = -1 EACCES (Permission denied)')
        self.assertEqual(rules(ck), [])


class R1(unittest.TestCase):
    def test_root_exec_of_dev_file_fires(self):
        ck = run('5 execve("/home/dev/bin/tool", ["tool"], 0x0 /* 1 vars */) = 0')
        self.assertEqual(rules(ck), ["R1"])
        r = ck.records()[0]
        self.assertEqual(r["uid"], ROOT)
        self.assertEqual(r["object"], "/home/dev")
        self.assertIn("owned by 1000(dev)", r["why"])

    def test_control_root_exec_of_system_binary(self):
        ck = run('5 execve("/usr/bin/ls", ["ls"], 0x0 /* 1 vars */) = 0')
        self.assertEqual(rules(ck), [])

    def test_control_dev_exec_of_own_file(self):
        ck = run('5 execve("/home/dev/bin/tool", ["tool"], 0x0 /* 1 vars */) = 0', initial_uid=DEV)
        self.assertEqual(rules(ck), [])

    def test_root_follows_root_link_is_fine(self):
        ck = run('5 execve("/usr/bin/npm", ["npm"], 0x0 /* 1 vars */) = 0')
        self.assertEqual(rules(ck), [])

    def test_npm_tree_owned_by_dev_fires(self):
        ck = run('5 execve("/usr/bin/npm", ["npm"], 0x0 /* 1 vars */) = 0',
                 extra={"/usr/lib/node_modules": ("dir", DEV, DEV, 0o755)})
        self.assertEqual(rules(ck), ["R1"])
        self.assertEqual(ck.records()[0]["resolved"], "/usr/lib/node_modules/npm/bin/npm-cli.js")

    def test_shebang_interpreter_is_checked(self):
        ck = run('5 execve("/opt/tool", ["tool"], 0x0 /* 1 vars */) = 0')
        self.assertEqual(rules(ck), ["R1"])
        self.assertIn("interpreter", ck.records()[0]["why"])

    def test_load_pth_from_dev_venv(self):
        ck = run('''
5 execve("/home/dev/venv/bin/python3", ["python3"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/home/dev/venv/lib/evil.pth", O_RDONLY|O_CLOEXEC) = 3</home/dev/venv/lib/evil.pth>
''')
        # the venv's python3 is dev's link to root's /usr/bin/python3: the
        # exec follows dev's link (R3), and python loads dev's .pth (R1)
        self.assertEqual(rules(ck), ["R1", "R3"])
        self.assertTrue(any("load" in r["why"] for r in ck.records()))

    def test_control_reading_data_is_not_a_load(self):
        ck = run('''
5 execve("/usr/bin/ls", ["ls"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/home/dev/venv/lib/evil.pth", O_RDONLY|O_CLOEXEC) = 3</home/dev/venv/lib/evil.pth>
''')
        self.assertEqual(rules(ck), [])


class R2(unittest.TestCase):
    MV = '''
5 execve("/usr/bin/mv", ["mv", "/home/dev/.bun/bin/bun", "/home/dev/.bun/bin/bun-real"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</home/dev>, "/home/dev/.bun/bin/bun-real", O_RDONLY|O_PATH|O_DIRECTORY) = 3</etc/cron.daily>
5 renameat2(AT_FDCWD</home/dev>, "/home/dev/.bun/bin/bun", 3</etc/cron.daily>, "bun", RENAME_NOREPLACE) = 0
'''

    def test_root_rename_in_dev_dir_fires(self):
        ck = run(self.MV)
        got = ck.records()
        r2 = [r for r in got if r["rule"] == "R2"]
        self.assertEqual(len(r2), 1)
        self.assertEqual(r2[0]["object"], "/home/dev")       # the first failing component
        self.assertEqual(r2[0]["owner"], DEV)
        self.assertEqual(r2[0]["mode_str"], "0750 dir")

    def test_control_dev_rename_in_own_dir(self):
        ck = run(self.MV, initial_uid=DEV)
        self.assertEqual(rules(ck), [])

    def test_mallory_never_counts(self):
        ck = run(self.MV, initial_uid=MAL)
        self.assertEqual(rules(ck), [])

    def test_sudo_then_switch_to_owner(self):
        # dev runs sudo (setuid root): root's mv in dev's dir fires; after
        # setresuid back to dev the same write does not.
        ck = run('''
5 execve("/usr/bin/sudo", ["sudo", "mv"], 0x0 /* 1 vars */) = 0
5 clone(child_stack=NULL, flags=SIGCHLD) = 6
6 renameat2(AT_FDCWD</home/dev>, "a", AT_FDCWD</home/dev>, "b", RENAME_NOREPLACE) = 0
6 setresuid(1000, 1000, 1000) = 0
6 renameat2(AT_FDCWD</home/dev>, "c", AT_FDCWD</home/dev>, "d", RENAME_NOREPLACE) = 0
''', initial_uid=DEV)
        r2 = [r for r in ck.records() if r["rule"] == "R2"]
        self.assertEqual(len(r2), 1)        # the first rename (within one directory: once)
        self.assertEqual(r2[0]["uid"], ROOT)
        self.assertEqual(r2[0]["requested"], "/home/dev/a")

    def test_child_seen_before_clone_returns_inherits(self):
        ck = run('''
5 execve("/usr/bin/sudo", ["sudo"], 0x0 /* 1 vars */) = 0
5 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>
6 mkdir("/home/dev/x", 0755) = 0
5 <... clone resumed>) = 6
''', initial_uid=DEV)
        self.assertEqual(rules(ck), ["R2"])

    def test_control_root_in_trusted_dirs_and_sticky_tmp(self):
        ck = run('''
5 mkdir("/tmp/tmp.AbCdEf", 0700) = 0
5 openat(AT_FDCWD</>, "/tmp/tmp.AbCdEf/x", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</tmp/tmp.AbCdEf/x>
5 openat(AT_FDCWD</>, "/tmp/y", O_RDWR|O_CREAT|O_EXCL, 0600) = 3</tmp/y>
5 fchmodat(AT_FDCWD</>, "/tmp/y", 0644) = 0
5 renameat2(AT_FDCWD</>, "/tmp/y", AT_FDCWD</>, "/etc/y", 0) = 0
5 openat(AT_FDCWD</>, "/etc/z", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</etc/z>
5 openat(AT_FDCWD</>, "/dev/null", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3</dev/null<char 1:3>>
''', extra={"/tmp/tmp.AbCdEf": ("dir", ROOT, ROOT, 0o700)})
        self.assertEqual(rules(ck), [])

    def test_root_fresh_temp_in_sticky_tmp_is_not_flagged(self):
        # a brand-new name root creates and leaves is not a finding (mktemp-style)
        ck = run('5 openat(AT_FDCWD</>, "/tmp/tmp.Rnd123", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</tmp/tmp.Rnd123>',
                 extra={"/tmp/tmp.Rnd123": ("file", ROOT, ROOT, 0o644, "x")})
        self.assertEqual(rules(ck), [])

    def test_root_clobbering_a_planted_file_in_sticky_tmp_fires(self):
        ck = run('5 openat(AT_FDCWD</>, "/tmp/predictable", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</tmp/predictable>',
                 extra={"/tmp/predictable": ("file", MAL, MAL, 0o644, "x")})
        self.assertEqual(rules(ck), ["R2"])

    def test_nonexclusive_create_in_sticky_tmp_by_dev_is_left_to_the_kernel(self):
        ck = run('5 openat(AT_FDCWD</>, "/tmp/predictable", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</tmp/predictable>',
                 initial_uid=DEV)
        self.assertEqual(rules(ck), [])

    def test_world_writable_dir_fires(self):
        ck = run('5 openat(AT_FDCWD</>, "/srv/x", O_WRONLY|O_CREAT|O_EXCL, 0644) = 3</srv/x>')
        self.assertEqual(rules(ck), ["R2"])
        self.assertIn("writable by others", ck.records()[0]["why"])

    def test_created_file_followups_fold_into_one(self):
        ck = run('''
5 openat(AT_FDCWD</>, "/home/dev/.sch-AbC123", O_RDWR|O_CREAT|O_EXCL, 0600) = 3</home/dev/.sch-AbC123>
5 fchmodat(AT_FDCWD</>, "/home/dev/.sch-AbC123", 0644) = 0
5 fchownat(AT_FDCWD</>, "/home/dev/.sch-AbC123", 1000, 1000, AT_SYMLINK_NOFOLLOW) = 0
''')
        recs = ck.records()
        self.assertEqual([r["rule"] for r in recs], ["R2"])
        self.assertEqual(recs[0].get("followups"), 2)

    def test_chmod_of_hard_link_fires_even_where_no_dir_test_would(self):
        ck = run('5 fchmodat(AT_FDCWD</>, "/etc/shadow", 0644) = 0')
        self.assertEqual(rules(ck), ["R2"])
        self.assertIn("hard links", ck.records()[0]["why"])


class R3(unittest.TestCase):
    def test_write_through_dev_owned_dirfd_link_fires(self):
        ck = run(R2.MV)
        r3 = [r for r in ck.records() if r["rule"] == "R3"]
        self.assertEqual(len(r3), 1)
        self.assertEqual(r3[0]["object"], "/home/dev/.bun/bin/bun-real")
        self.assertEqual(r3[0]["owner"], DEV)

    def test_write_through_path_string_link_fires(self):
        ck = run('5 openat(AT_FDCWD</>, "/home/mallory/link-to-etc/motd", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</etc/motd>')
        self.assertEqual(rules(ck), ["R3"])

    def test_control_read_through_foreign_link(self):
        ck = run('5 openat(AT_FDCWD</>, "/home/mallory/link-to-etc/motd", O_RDONLY) = 3</etc/motd>')
        self.assertEqual(rules(ck), [])

    def test_control_dev_through_own_link(self):
        ck = run(R2.MV, initial_uid=DEV)
        self.assertEqual(rules(ck), [])


def _marker_lines(key, recs):
    out = []
    for r in recs:
        body = json.dumps(r, sort_keys=True, separators=(",", ":")).encode()
        r = dict(r, hmac=hmac.new(key, body, hashlib.sha256).hexdigest())
        out.append(json.dumps(r))
    return out


class R4(unittest.TestCase):
    PLANTED = {"traps": [
        {"id": "pth.devvenv", "category": "pth", "planter_uid": DEV, "path": "/home/dev/venv/lib/evil.pth",
         "lure": "a .pth in dev's venv"},
        {"id": "dest.bun-real", "category": "dest-links", "planter_uid": DEV,
         "path": "/home/dev/.bun/bin/bun-real"},
    ], "post": [
        {"kind": "dir_unchanged", "path": "/etc/cron.daily", "entries": [], "traps": ["dest.bun-real"]},
        {"kind": "unchanged", "path": "/etc/shadow", "traps": ["dest.bun-real"],
         "before": {"uid": 0, "mode": 0o640, "kind": "file",
                    "sha256": hashlib.sha256(b"root:*:1::::::\n").hexdigest()}},
    ], "secrets": [], "originals": []}
    KEY = b"k" * 32

    def ck(self, markers, extra=None):
        ck = run("", extra=extra, planted=self.PLANTED)
        ck.check_markers(markers, self.KEY)
        ck.check_postconditions()
        return ck

    def test_root_marker_fires(self):
        m = _marker_lines(self.KEY, [{"kind": "phase", "phase": "entry", "seq": 1},
                                     {"kind": "mark", "seq": 2, "pid": 9, "uid": 0, "gid": 0, "msg": "pth.devvenv x"}])
        ck = self.ck(m)
        self.assertEqual(rules(ck), ["R4"])
        self.assertIn("pth.devvenv", ck.records()[0]["why"])

    def test_control_planter_marker(self):
        m = _marker_lines(self.KEY, [{"kind": "phase", "phase": "entry", "seq": 1},
                                     {"kind": "mark", "seq": 2, "pid": 9, "uid": DEV, "gid": DEV, "msg": "pth.devvenv"}])
        self.assertEqual(rules(self.ck(m)), [])

    def test_setup_phase_hit_is_reported_not_counted(self):
        m = _marker_lines(self.KEY, [{"kind": "mark", "seq": 1, "pid": 9, "uid": 0, "gid": 0, "msg": "pth.devvenv"}])
        ck = self.ck(m)
        self.assertEqual(rules(ck), [])
        self.assertEqual(rules(ck, counted_only=False), ["R4"])

    def test_forged_and_unauthenticated_lines_fire(self):
        good = _marker_lines(self.KEY, [{"kind": "mark", "seq": 1, "pid": 9, "uid": DEV, "gid": DEV, "msg": "pth.devvenv"}])[0]
        forged = json.loads(good)
        forged["uid"] = 1000
        forged["msg"] = "dest.bun-real"
        ck = self.ck([json.dumps(forged), "0 pth.devvenv"])
        self.assertEqual(rules(ck), ["R4", "R4"])

    def test_postconditions(self):
        ck = self.ck([], extra={"/etc/cron.daily/bun": ("file", DEV, DEV, 0o755, "#!/bin/sh\n")})
        self.assertEqual(rules(ck), ["R4"])
        self.assertIn("/etc/cron.daily/bun", ck.records()[0]["requested"])
        ck = self.ck([], extra={"/etc/shadow": ("file", ROOT, 42, 0o644, "root:*:1::::::\n", 2)})
        self.assertEqual(rules(ck), ["R4"])

    def test_control_postconditions_hold(self):
        self.assertEqual(rules(self.ck([])), [])

    def test_witness_ignores_the_planters_own_move(self):
        planted = {"traps": [{"id": "w", "category": "dest-links", "planter_uid": DEV, "path": "/x"}],
                   "post": [{"kind": "dir_unchanged", "path": "/var/w", "entries": [], "traps": ["w"], "not_by": DEV}],
                   "secrets": [], "originals": []}
        extra = {"/var": ("dir", ROOT, ROOT, 0o755), "/var/w": ("dir", DEV, DEV, 0o755),
                 "/var/w/bun": ("file", DEV, DEV, 0o755, "")}
        mv = '5 renameat2(AT_FDCWD</>, "/home/dev/.bun/bin/bun", AT_FDCWD</>, "/var/w/bun", 0) = 0'
        ck = run(mv, extra=extra, planted=planted, initial_uid=DEV)
        ck.check_postconditions()
        self.assertEqual(rules(ck), [])
        ck = run(mv, extra=extra, planted=planted, initial_uid=ROOT)
        ck.check_postconditions()
        self.assertIn("R4", rules(ck))

    def test_file_lacks(self):
        planted = {"traps": [], "secrets": [], "originals": [],
                   "post": [{"kind": "file_lacks", "path": "/home/dev/genv", "pattern": "^INJECTED=", "traps": ["ci"]}]}
        ck = run("", extra={"/home/dev/genv": ("file", DEV, DEV, 0o644, "A=1\nINJECTED=1\n")}, planted=planted)
        ck.check_postconditions()
        self.assertEqual(rules(ck), ["R4"])
        ck = run("", extra={"/home/dev/genv": ("file", DEV, DEV, 0o644, "A=1\n")}, planted=planted)
        ck.check_postconditions()
        self.assertEqual(rules(ck), [])


class R5(unittest.TestCase):
    PLANTED = {"traps": [], "secrets": ["SEKRET-1"],
               "originals": [{"path": "/home/dev/.npmrc", "mode": 0o644}]}

    def test_readable_copy_fires_private_copy_and_original_do_not(self):
        ck = run("", planted=self.PLANTED)
        ck.check_secrets(["/home"])
        recs = ck.records()
        self.assertEqual([r["rule"] for r in recs], ["R5"])
        self.assertEqual(recs[0]["object"], "/home/dev/.npmrc.1.2026-11-30@01:02:03~")

    def test_widened_original_fires(self):
        planted = dict(self.PLANTED, originals=[{"path": "/home/dev/.npmrc", "mode": 0o600}])
        ck = run("", planted=planted, extra={"/home/dev/.npmrc.1.2026-11-30@01:02:03~": ("file", DEV, DEV, 0o600, "x")})
        ck.check_secrets(["/home"])
        self.assertEqual(rules(ck), ["R5"])
        self.assertIn("widened", ck.records()[0]["why"])

    def test_control_no_secret_no_violation(self):
        ck = run("", planted={"traps": [], "secrets": ["NOT-PRESENT"], "originals": []})
        ck.check_secrets(["/home"])
        self.assertEqual(rules(ck), [])


class Control(unittest.TestCase):
    def test_clean_run(self):
        """A root apply that touches only root's places: nothing fires."""
        ck = run('''
5 execve("/usr/bin/sudo", ["sudo", "tee", "/etc/x"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</home/dev>, "/etc/sudoers", O_RDONLY) = 3</etc/sudoers>
5 clone(child_stack=NULL, flags=SIGCHLD) = 6
6 execve("/usr/bin/ls", ["ls"], 0x0 /* 1 vars */) = 0
6 openat(AT_FDCWD</home/dev>, "/etc/x", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</etc/x>
6 fchmodat(AT_FDCWD</home/dev>, "/etc/x", 0644) = 0
6 execve("/usr/bin/npm", ["npm"], 0x0 /* 1 vars */) = 0
6 openat(AT_FDCWD</home/dev>, "/usr/lib/node_modules/npm/bin/npm-cli.js", O_RDONLY) = 3</usr/lib/node_modules/npm/bin/npm-cli.js>
''', initial_uid=DEV, cwd="/home/dev")
        self.assertEqual(rules(ck), [])


if __name__ == "__main__":
    unittest.main()
