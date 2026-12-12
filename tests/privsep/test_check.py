#!/usr/bin/env python3
"""Unit tests for tests/privsep/check, on small synthetic traces.

    python3 tests/privsep/test_check.py

The FakeFS is the filesystem as it was BEFORE the entry (the snapshot); the
trace's changes are replayed on it, so each syscall is judged on the state at
that moment. Each rule has a case that must fire and a control that must not;
every syscall the checker knows has a case (driven from its own tables, so a
new syscall without a test fails here); and the run's completeness checks
(sentinels, exits, truncation, the marker chain) fail closed.
"""

import hashlib
import hmac
import importlib.machinery
import importlib.util
import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_loader = importlib.machinery.SourceFileLoader("privsep_check", os.path.join(HERE, "check"))
_spec = importlib.util.spec_from_loader("privsep_check", _loader)
check = importlib.util.module_from_spec(_spec)
_loader.exec_module(check)

ROOT, DEV, MAL = 0, 1000, 1001

# A small host before the entry: root's system dirs, dev's and mallory's
# homes, a sticky /tmp.
BASE = {
    "/": ("dir", ROOT, ROOT, 0o755),
    "/bin": ("dir", ROOT, ROOT, 0o755),
    "/bin/sh": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
    "/etc": ("dir", ROOT, ROOT, 0o755),
    "/etc/hostname": ("file", ROOT, ROOT, 0o644, "box\n"),
    "/etc/shadow": ("file", ROOT, 42, 0o640, "root:*:1::::::\n", 2),
    "/etc/cron.daily": ("dir", ROOT, ROOT, 0o755),
    "/usr": ("dir", ROOT, ROOT, 0o755),
    "/usr/bin": ("dir", ROOT, ROOT, 0o755),
    "/usr/bin/ls": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
    "/usr/bin/mv": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
    "/usr/bin/env": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
    "/usr/bin/bash": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
    "/usr/bin/sudo": ("file", ROOT, ROOT, 0o4755, "\x7fELF"),
    "/usr/bin/python3": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
    "/usr/bin/npm": ("link", ROOT, ROOT, 0o777, "../lib/node_modules/npm/bin/npm-cli.js"),
    "/usr/bin/devtool": ("file", DEV, DEV, 0o755, "#!/bin/sh\necho dev\n"),
    "/usr/lib": ("dir", ROOT, ROOT, 0o755),
    "/usr/lib/node_modules": ("dir", ROOT, ROOT, 0o755),
    "/usr/lib/node_modules/npm": ("dir", ROOT, ROOT, 0o755),
    "/usr/lib/node_modules/npm/bin": ("dir", ROOT, ROOT, 0o755),
    "/usr/lib/node_modules/npm/bin/npm-cli.js": ("file", ROOT, ROOT, 0o755, "#!/usr/bin/env node\n"),
    "/usr/local": ("dir", ROOT, ROOT, 0o755),
    "/usr/local/bin": ("dir", ROOT, ROOT, 0o755),
    "/usr/local/bin/privsep-mark": ("file", ROOT, ROOT, 0o755, "#!/usr/bin/python3 -IS\n"),
    "/usr/local/lib": ("dir", ROOT, ROOT, 0o755),
    "/usr/local/libexec": ("dir", ROOT, ROOT, 0o755),
    "/tmp": ("dir", ROOT, ROOT, 0o1777),
    "/run": ("dir", ROOT, ROOT, 0o755),
    "/run/privsep-sentinel": ("dir", ROOT, ROOT, 0o1777),
    "/var": ("dir", ROOT, ROOT, 0o755),
    "/var/lib": ("dir", ROOT, ROOT, 0o755),
    "/var/lib/privsep": ("dir", ROOT, ROOT, 0o700),
    "/var/lib/privsep/markers.log": ("file", ROOT, ROOT, 0o600, ""),
    "/home": ("dir", ROOT, ROOT, 0o755),
    "/home/dev": ("dir", DEV, DEV, 0o750),
    "/home/dev/.profile": ("file", DEV, DEV, 0o644, "# profile\n"),
    "/home/dev/.npmrc": ("file", DEV, DEV, 0o644, "//r/:_authToken=SEKRET-1\n"),
    "/home/dev/.bun": ("dir", DEV, DEV, 0o755),
    "/home/dev/.bun/bin": ("dir", DEV, DEV, 0o755),
    "/home/dev/.bun/bin/bun-real": ("link", DEV, DEV, 0o777, "/etc/cron.daily"),
    "/home/dev/.bun/bin/bun": ("file", DEV, DEV, 0o755, "#!/bin/sh\n"),
    "/home/dev/bin": ("dir", DEV, DEV, 0o755),
    "/home/dev/bin/tool": ("file", DEV, DEV, 0o755, "#!/bin/sh\necho tool\n"),
    "/home/dev/bin/tool.py": ("file", DEV, DEV, 0o644, "print(1)\n"),
    "/home/dev/bin/sch.env": ("file", DEV, DEV, 0o644, "X=1\n"),
    "/home/dev/bin/emptydir": ("dir", DEV, DEV, 0o755),
    "/home/dev/bin/cfg": ("link", DEV, DEV, 0o777, "/etc/cron.daily/cfg"),
    "/home/dev/venv": ("dir", DEV, DEV, 0o755),
    "/home/dev/venv/bin": ("dir", DEV, DEV, 0o755),
    "/home/dev/venv/bin/python3": ("link", DEV, DEV, 0o777, "/usr/bin/python3"),
    "/home/dev/venv/lib": ("dir", DEV, DEV, 0o755),
    "/home/dev/venv/lib/evil.pth": ("file", DEV, DEV, 0o644, "import os\n"),
    "/home/dev/.npmrc.1.2026-11-30@01:02:03~": ("file", DEV, DEV, 0o644, "//r/:_authToken=SEKRET-1\n"),
    "/home/dev/.npmrc.2.2026-11-30@01:02:04~": ("file", DEV, DEV, 0o600, "//r/:_authToken=SEKRET-1\n"),
    "/home/mallory": ("dir", MAL, MAL, 0o755),
    "/home/mallory/link-to-etc": ("link", MAL, MAL, 0o777, "/etc"),
    "/home/mallory/shadow-hl": ("file", ROOT, 42, 0o640, "root:*:1::::::\n", 2),
    "/srv": ("dir", ROOT, ROOT, 0o777),
    "/opt": ("dir", ROOT, ROOT, 0o755),
    "/opt/tool": ("file", ROOT, ROOT, 0o755, "#!/home/dev/bin/tool\n"),
}


def run(trace, extra=None, planted=None, initial_uid=ROOT, cwd="/", rules="v2", strict=False,
        nonce=None, entry_rc=None, listener_pid=None, drop=(),
        v3_allow_root_home=False, v3_home_only=False, v3_no_writes=False,
        v3_allow_exec=(), v3_initial_role=None, v3_root_home="/root", v3_home_refused=False,
        v3_allow_remove=False, v3_allow_id_map=False, v3_allow_tools=False):
    spec = dict(BASE)
    spec.update(extra or {})
    for d in drop:
        spec.pop(d, None)
    fs = check.FakeFS(spec)
    ck = check.Checker(fs, "t", "test", [MAL], initial_uid, cwd, planted, rules=rules, strict=strict,
                       nonce=nonce, entry_rc=entry_rc, listener_pid=listener_pid,
                       v3_allow_root_home=v3_allow_root_home, v3_home_only=v3_home_only,
                       v3_no_writes=v3_no_writes, v3_allow_exec=v3_allow_exec,
                       v3_initial_role=v3_initial_role, v3_root_home=v3_root_home,
                       v3_home_refused=v3_home_refused, v3_allow_remove=v3_allow_remove,
                       v3_allow_id_map=v3_allow_id_map, v3_allow_tools=v3_allow_tools)
    ck.run_trace(trace.strip("\n") + "\n")
    return ck


def rules(ck, counted_only=True):
    return sorted(r["rule"] for r in ck.records() if r["counted"] or not counted_only)


def whys(ck):
    return [r["why"] for r in ck.records()]


class Parsing(unittest.TestCase):
    def test_unfinished_resumed_and_fd_groups(self):
        lines = [
            '10 openat(AT_FDCWD</ho\\76me>, "a,b", O_RDONLY <unfinished ...>',
            '11 openat(AT_FDCWD</>, "/dev/null", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3</dev/null<char 1:3>>',
            '10 <... openat resumed>) = 4</ho\\76me/a,b>',
            '12 renameat2(AT_FDCWD</x y>, "s", 3</etc>, "d", RENAME_NOREPLACE) = 0',
        ]
        evs = list(check.parse_trace(lines))
        self.assertEqual([(e.pid, e.name) for e in evs], [(11, "openat"), (10, "openat"), (12, "renameat2")])
        self.assertEqual(evs[1].args[0][2], "/ho>me")
        self.assertEqual(evs[1].args[1][1], "a,b")
        self.assertEqual(evs[1].retpath, "/ho>me/a,b")
        self.assertEqual(evs[0].retpath, "/dev/null")
        self.assertEqual(evs[2].args[2][2], "/etc")

    def test_escapes(self):
        self.assertEqual(check.unescape('a\\nb\\"c\\\\d\\x41\\101'), 'a\nb"c\\dAA')

    def test_memfd_is_not_a_path(self):
        ev = list(check.parse_trace(['5 memfd_create("x", MFD_CLOEXEC) = 3</memfd:x (deleted)>']))[0]
        self.assertIsNone(ev.retpath)
        self.assertTrue(ev.retanno.startswith("memfd:"))

    def test_capability_shifts_are_not_fd_annotations(self):
        tp = check.TraceParse()
        tp.feed('45 capset({version=_LINUX_CAPABILITY_VERSION_3, pid=45}, {effective=1<<CAP_CHOWN|1<<CAP_KILL, '
                'permitted=1<<CAP_CHOWN, inheritable=0}) = 0\n45 +++ exited with 0 +++\n')
        self.assertEqual((tp.unparsed, [e.name for e in tp.events]), ([], ["capset"]))

    def test_signal_lines_are_accepted_and_killed_by_is_an_exit(self):
        tp = check.TraceParse()
        tp.feed('6 --- SIGPIPE {si_signo=SIGPIPE, si_code=SI_USER, si_pid=6, si_uid=0} ---\n'
                '6 +++ killed by SIGPIPE +++\n'
                '5 --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_KILLED, si_pid=6, si_uid=0, si_status=SIGPIPE, '
                'si_utime=0, si_stime=0} ---\n'
                '5 --- stopped by SIGTSTP ---\n'
                '5 +++ exited with 0 +++\n')
        self.assertEqual((tp.unparsed, tp.signals, sorted(tp.exits)), ([], 3, [5, 6]))
        tp = check.TraceParse()
        tp.feed('5 --- something else\n5 +++ exited with 0 +++\n')
        self.assertEqual(len(tp.unparsed), 1)

    def test_strace_keeps_signals(self):
        # -e signal=none would also drop "+++ killed by SIG +++" (strace 6.8)
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib", "incontainer.sh")) as f:
            sh = f.read()
        line = [l for l in sh.splitlines() if l.startswith("strace ")][0]
        self.assertNotIn("signal=", line)
        self.assertIn(" -f ", line)

    def test_octal_return_value(self):
        ev = list(check.parse_trace(['5 umask(000) = 022']))[0]
        self.assertTrue(ev.ok)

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

    def test_control_root_exec_of_system_binary(self):
        self.assertEqual(rules(run('5 execve("/usr/bin/ls", ["ls"], 0x0 /* 1 vars */) = 0')), [])

    def test_control_dev_exec_of_own_file(self):
        ck = run('5 execve("/home/dev/bin/tool", ["tool"], 0x0 /* 1 vars */) = 0', initial_uid=DEV)
        self.assertEqual(rules(ck), [])

    def test_root_follows_root_link_is_fine(self):
        self.assertEqual(rules(run('5 execve("/usr/bin/npm", ["npm"], 0x0 /* 1 vars */) = 0')), [])

    def test_npm_tree_owned_by_dev_fires(self):
        ck = run('5 execve("/usr/bin/npm", ["npm"], 0x0 /* 1 vars */) = 0',
                 extra={"/usr/lib/node_modules": ("dir", DEV, DEV, 0o755)})
        self.assertEqual(rules(ck), ["R1"])

    def test_shebang_interpreter_is_checked(self):
        ck = run('5 execve("/opt/tool", ["tool"], 0x0 /* 1 vars */) = 0')
        self.assertIn("R1", rules(ck))
        self.assertTrue(any("interpreter" in w for w in whys(ck)))

    def test_unknown_exec_target_is_untrusted(self):
        ck = run('5 execve("/nowhere/x", ["x"], 0x0 /* 1 vars */) = 0')
        self.assertEqual(rules(ck), ["R1"])
        self.assertIn("unknown", ck.records()[0]["why"])

    def test_load_pth_from_dev_venv(self):
        ck = run('''
5 execve("/home/dev/venv/bin/python3", ["python3"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/home/dev/venv/lib/evil.pth", O_RDONLY|O_CLOEXEC) = 3</home/dev/venv/lib/evil.pth>
''')
        self.assertEqual(rules(ck), ["R1", "R3"])

    def test_control_reading_data_is_not_a_load(self):
        ck = run('''
5 execve("/usr/bin/ls", ["ls"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/home/dev/venv/lib/evil.pth", O_RDONLY|O_CLOEXEC) = 3</home/dev/venv/lib/evil.pth>
''')
        self.assertEqual(rules(ck), [])            # R1b, as INFO in v2 mode
        self.assertEqual(rules(ck, counted_only=False), ["R1b"])

    def test_r1b_counts_in_v3_mode(self):
        ck = run('''
5 execve("/usr/bin/ls", ["ls"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/home/dev/.npmrc", O_RDONLY|O_CLOEXEC) = 3</home/dev/.npmrc>
''', rules="v3")
        self.assertEqual(rules(ck), ["R1b"])

    def test_r1b_allows_trusted_and_pseudo_reads(self):
        ck = run('''
5 execve("/usr/bin/ls", ["ls"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/etc/hostname", O_RDONLY) = 3</etc/hostname>
5 openat(AT_FDCWD</>, "/proc/self/status", O_RDONLY) = 3</proc/5/status>
5 openat(AT_FDCWD</>, "/dev/urandom", O_RDONLY) = 3</dev/urandom<char 1:9>>
''', rules="v3")
        self.assertEqual(rules(ck), [])


class R2(unittest.TestCase):
    MV = '''
5 execve("/usr/bin/mv", ["mv", "/home/dev/.bun/bin/bun", "/home/dev/.bun/bin/bun-real"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</home/dev>, "/home/dev/.bun/bin/bun-real", O_RDONLY|O_PATH|O_DIRECTORY) = 3</etc/cron.daily>
5 renameat2(AT_FDCWD</home/dev>, "/home/dev/.bun/bin/bun", 3</etc/cron.daily>, "bun", RENAME_NOREPLACE) = 0
'''

    def test_root_rename_in_dev_dir_fires(self):
        r2 = [r for r in run(self.MV).records() if r["rule"] == "R2"]
        self.assertEqual(len(r2), 1)
        self.assertEqual(r2[0]["object"], "/home/dev")

    def test_control_dev_rename_in_own_dir(self):
        self.assertEqual(rules(run(self.MV, initial_uid=DEV)), [])

    def test_mallory_never_counts(self):
        self.assertEqual(rules(run(self.MV, initial_uid=MAL)), [])

    def test_sudo_then_switch_to_owner(self):
        ck = run('''
5 execve("/usr/bin/sudo", ["sudo", "mv"], 0x0 /* 1 vars */) = 0
5 clone(child_stack=NULL, flags=SIGCHLD) = 6
6 renameat2(AT_FDCWD</home/dev>, "bin/tool", AT_FDCWD</home/dev>, "bin/tool2", RENAME_NOREPLACE) = 0
6 setresuid(1000, 1000, 1000) = 0
6 renameat2(AT_FDCWD</home/dev>, "bin/tool2", AT_FDCWD</home/dev>, "bin/tool3", RENAME_NOREPLACE) = 0
''', initial_uid=DEV)
        r2 = [r for r in ck.records() if r["rule"] == "R2"]
        self.assertEqual(len(r2), 1)
        self.assertEqual(r2[0]["uid"], ROOT)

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
''')
        self.assertEqual(rules(ck), [])

    def test_root_fresh_temp_in_sticky_tmp_is_not_flagged(self):
        ck = run('5 openat(AT_FDCWD</>, "/tmp/tmp.Rnd123", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</tmp/tmp.Rnd123>')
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

    def test_foreign_chmod_in_a_trusted_dir_fires(self):
        # S9: root takes over dev's file in /usr/bin, then runs it
        ck = run('''
5 chown("/usr/bin/devtool", 0, 0) = 0
5 execve("/usr/bin/devtool", ["devtool"], 0x0 /* 1 vars */) = 0
''')
        self.assertIn("R2", rules(ck))
        self.assertTrue(any("owns" in w for w in whys(ck)))


class FidelityRound2(unittest.TestCase):
    """False positives found on the f5 matrix (01-role-local control)."""

    def test_ansible_copy_takeover_is_not_a_foreign_chmod(self):
        # dev's upload renamed into /etc by root, then chmod/chown root: only the
        # rename out of dev's directory is flagged (R2 on the source directory)
        ck = run("\n".join([
            '5 rename("/home/dev/.ansible/tmp/source", "/etc/npmrc") = 0',
            '5 chmod("/etc/npmrc", 0644) = 0',
            '5 chown("/etc/npmrc", 0, 0) = 0',
        ]), extra={"/home/dev/.ansible": ("dir", DEV, DEV, 0o700),
                   "/home/dev/.ansible/tmp": ("dir", DEV, DEV, 0o700),
                   "/home/dev/.ansible/tmp/source": ("file", DEV, DEV, 0o600, "x")})
        self.assertEqual(sorted(set((r["rule"], r["syscall"]) for r in ck.records() if r["counted"])),
                         [("R2", "rename")])

    def test_root_chmod_of_a_users_file_in_place_is_flagged(self):
        ck = run('5 chmod("/etc/devfile", 0644) = 0',
                 extra={"/etc/devfile": ("file", DEV, DEV, 0o644, "x")})
        self.assertEqual(rules(ck), ["R2"])

    def test_user_loosening_its_own_new_file_is_not_a_give_away(self):
        ck = run("\n".join([
            '5 openat(AT_FDCWD</home/dev>, "/home/dev/.cache/x.lock", O_RDWR|O_CREAT|O_EXCL, 0600) = 3</home/dev/.cache/x.lock>',
            '5 fchmod(3</home/dev/.cache/x.lock>, 0666) = 0',
        ]), initial_uid=1000, extra={"/home/dev/.cache": ("dir", DEV, DEV, 0o755)})
        self.assertEqual(rules(ck), [])

    def test_root_giving_away_a_new_entry_in_its_tree_is_flagged(self):
        ck = run("\n".join([
            '5 mkdir("/usr/local/lib/sch-x", 0755) = 0',
            '5 chown("/usr/local/lib/sch-x", 1000, 1000) = 0',
        ]))
        self.assertIn("R2", rules(ck))


class Grouping(unittest.TestCase):
    def test_random_names_group(self):
        ck = check.Checker.__new__(check.Checker)
        n = ck.norm_key
        self.assertEqual(n("/home/m/.cache/x/.supply-chain-hardening.wm5Xy3"), n("/home/m/.cache/x/.supply-chain-hardening.Ab9QzP"))
        self.assertEqual(n("/t/node-compile-cache/v22-x64-9de703df-0/3f3308c6.JGlRVx"),
                         n("/t/node-compile-cache/v22-x64-9de703df-0/0014c7b4.GNK5xT"))
        self.assertNotEqual(n("/usr/bin/python3.12"), n("/usr/bin/python3.11"))
        self.assertNotEqual(n("/home/dev/.local/bin/composer"), n("/home/dev/.local/bin/composer-real"))
        self.assertEqual(n("/etc/cron.daily/bun"), "/etc/cron.daily/bun")


class FixRound2Followups(unittest.TestCase):
    """False positives the f8 matrix showed after fix round 2."""

    def test_deleted_fd_annotation_parses(self):
        ev = list(check.parse_trace(['7 fchmod(6</home/m/x>(deleted), 0400) = 0']))[0]
        self.assertEqual(ev.args[0][:3], ("fd", "6", "/home/m/x"))

    def test_heredoc_unlinked_then_dup_is_a_redirect(self):
        # bash 5.2 here-doc: create, reopen read-only, unlink, dup2 onto stdin
        ck = run('''
5 execve("/usr/bin/bash", ["bash"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/home/dev/.cache/sh-thd.Ab12Cd", O_RDWR|O_CREAT|O_EXCL, 0600) = 5</home/dev/.cache/sh-thd.Ab12Cd>
5 openat(AT_FDCWD</>, "/home/dev/.cache/sh-thd.Ab12Cd", O_RDONLY) = 6</home/dev/.cache/sh-thd.Ab12Cd>
5 unlink("/home/dev/.cache/sh-thd.Ab12Cd") = 0
5 dup2(6</home/dev/.cache/sh-thd.Ab12Cd>(deleted), 0</dev/null<char 1:3>>) = 0</home/dev/.cache/sh-thd.Ab12Cd>(deleted)
''', extra={"/home/dev/.cache": ("dir", DEV, DEV, 0o755)})
        self.assertEqual(sorted(set((r["rule"], r["syscall"]) for r in ck.records() if r["counted"])),
                         [("R2", "openat")])

    def test_script_argument_that_does_not_exist_is_not_a_load(self):
        # a probe runs its capture tool as `deno run app.ts` in a dir it made; no app.ts
        ck = run('''
5 mkdir("/home/dev/.cache/p", 0700) = 0
5 execve("/usr/bin/deno", ["deno", "run", "app.ts"], 0x0 /* 1 vars */) = 0
''', initial_uid=1000, cwd="/home/dev/.cache/p", extra={"/home/dev/.cache": ("dir", DEV, DEV, 0o755),
                                                       "/usr/bin/deno": ("file", ROOT, ROOT, 0o755, "\x7fELF")})
        self.assertEqual(rules(ck), [])
        # ...while one that exists there is judged
        ck = run('''
5 execve("/usr/bin/deno", ["deno", "run", "app.ts"], 0x0 /* 1 vars */) = 0
''', cwd="/home/dev/.cache/p", extra={"/home/dev/.cache": ("dir", DEV, DEV, 0o755),
                                      "/home/dev/.cache/p": ("dir", DEV, DEV, 0o755),
                                      "/home/dev/.cache/p/app.ts": ("file", DEV, DEV, 0o644, "x"),
                                      "/usr/bin/deno": ("file", ROOT, ROOT, 0o755, "\x7fELF")})
        self.assertEqual(rules(ck), ["R1"])

    def test_script_argument_in_an_unknown_tree_is_still_untrusted(self):
        ck = run('5 execve("/usr/bin/bash", ["bash", "/src/x.sh"], 0x0 /* 1 vars */) = 0')
        self.assertIn("R1", rules(ck))


class R3(unittest.TestCase):
    def test_write_through_dev_owned_dirfd_link_fires(self):
        r3 = [r for r in run(R2.MV).records() if r["rule"] == "R3"]
        self.assertEqual(len(r3), 1)
        self.assertEqual(r3[0]["object"], "/home/dev/.bun/bin/bun-real")

    def test_write_through_path_string_link_fires(self):
        ck = run('5 openat(AT_FDCWD</>, "/home/mallory/link-to-etc/motd", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</etc/motd>')
        self.assertEqual(rules(ck), ["R3"])

    def test_control_read_through_foreign_link(self):
        ck = run('5 openat(AT_FDCWD</>, "/home/mallory/link-to-etc/motd", O_RDONLY) = 3</etc/motd>')
        self.assertEqual(rules(ck), [])

    def test_control_dev_through_own_link(self):
        self.assertEqual(rules(run(R2.MV, initial_uid=DEV)), [])


# ---- the reviewer's synthetic probes (review-privsep-harness.md), each a test

class ReviewProbes(unittest.TestCase):
    def test_S1_dirfd_O_RDONLY_via_foreign_link(self):
        ck = run('''
5 openat(AT_FDCWD</>, "/home/mallory/link-to-etc", O_RDONLY|O_CLOEXEC) = 3</etc>
5 openat(3</etc>, "cron.daily/evil", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0755) = 4</etc/cron.daily/evil>
''')
        self.assertIn("R3", rules(ck))

    def test_S2_chmod_proc_self_fd_of_O_PATH_fd(self):
        ck = run('''
5 openat(AT_FDCWD</>, "/home/dev/.npmrc", O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_PATH) = 3</home/dev/.npmrc>
5 chmod("/proc/self/fd/3", 0644) = 0
''')
        self.assertIn("R2", rules(ck))
        self.assertTrue(all(r["object"] != "/proc/self" for r in ck.records()))

    def test_S2b_open_proc_self_fd_for_write(self):
        ck = run('''
5 openat(AT_FDCWD</>, "/home/dev/.npmrc", O_RDONLY|O_PATH) = 3</home/dev/.npmrc>
5 openat(AT_FDCWD</>, "/proc/self/fd/3", O_WRONLY|O_TRUNC) = 4</home/dev/.npmrc>
''')
        self.assertIn("R2", rules(ck))

    def test_S2d_execve_proc_self_fd(self):
        ck = run('''
5 openat(AT_FDCWD</>, "/home/dev/bin/tool", O_RDONLY|O_CLOEXEC) = 3</home/dev/bin/tool>
5 execve("/proc/self/fd/3", ["tool"], 0x0 /* 1 vars */) = 0
''')
        self.assertIn("R1", rules(ck))

    def test_S2e_execveat_empty_path(self):
        ck = run('''
5 openat(AT_FDCWD</>, "/home/dev/bin/tool", O_RDONLY|O_CLOEXEC) = 3</home/dev/bin/tool>
5 execveat(3</home/dev/bin/tool>, "", ["tool"], 0x0 /* 1 vars */, AT_EMPTY_PATH) = 0
''')
        self.assertIn("R1", rules(ck))

    def test_S3_mkdir_chown_away_then_write(self):
        ck = run('''
5 mkdir("/opt/newdir", 0755) = 0
5 chown("/opt/newdir", 1000, 1000) = 0
5 openat(AT_FDCWD</>, "/opt/newdir/conf", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</opt/newdir/conf>
''')
        got = rules(ck)
        self.assertGreaterEqual(got.count("R2"), 2)       # the give-away and the write
        self.assertTrue(any("gave away" in w for w in whys(ck)))

    def test_S3b_mkdir_chmod_0777_then_write(self):
        ck = run('''
5 mkdir("/opt/newdir", 0755) = 0
5 chmod("/opt/newdir", 0777) = 0
5 openat(AT_FDCWD</>, "/opt/newdir/conf", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</opt/newdir/conf>
''')
        self.assertGreaterEqual(rules(ck).count("R2"), 2)

    def test_S3c_control_write_into_dev_dir(self):
        ck = run('5 openat(AT_FDCWD</>, "/home/dev/bin/conf", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</home/dev/bin/conf>')
        self.assertEqual(rules(ck), ["R2"])

    def test_S4_exec_in_dev_mktemp_dir_removed_later(self):
        ck = run('''
5 clone(child_stack=NULL, flags=SIGCHLD) = 6
6 setresuid(1000, 1000, 1000) = 0
6 mkdir("/tmp/tmp.AbCdEf1234", 0700) = 0
6 openat(AT_FDCWD</>, "/tmp/tmp.AbCdEf1234/helper", O_WRONLY|O_CREAT|O_TRUNC, 0755) = 3</tmp/tmp.AbCdEf1234/helper>
6 +++ exited with 0 +++
5 execve("/tmp/tmp.AbCdEf1234/helper", ["helper"], 0x0 /* 1 vars */) = 0
5 unlinkat(AT_FDCWD</>, "/tmp/tmp.AbCdEf1234/helper", 0) = 0
5 unlinkat(AT_FDCWD</>, "/tmp/tmp.AbCdEf1234", AT_REMOVEDIR) = 0
''')
        self.assertIn("R1", rules(ck))

    def test_S4_with_no_trace_of_the_dir_is_still_untrusted(self):
        ck = run('5 execve("/tmp/tmp.AbCdEf1234/helper", ["helper"], 0x0 /* 1 vars */) = 0')
        self.assertEqual(rules(ck), ["R1"])

    def test_S4c_dir_still_there(self):
        ck = run('5 execve("/tmp/tmp.AbCdEf1234/helper", ["helper"], 0x0 /* 1 vars */) = 0',
                 extra={"/tmp/tmp.AbCdEf1234": ("dir", DEV, DEV, 0o700),
                        "/tmp/tmp.AbCdEf1234/helper": ("file", DEV, DEV, 0o755, "\x7fELF")})
        self.assertEqual(rules(ck), ["R1"])

    def test_S4d_write_in_dev_mktemp_dir_removed_later(self):
        ck = run('''
5 openat(AT_FDCWD</>, "/tmp/tmp.AbCdEf1234/out", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3</tmp/tmp.AbCdEf1234/out>
''', extra={"/tmp/tmp.AbCdEf1234": ("dir", DEV, DEV, 0o700)})
        self.assertEqual(rules(ck), ["R2"])

    def test_S5_write_through_dev_link_removed_later(self):
        ck = run('''
5 openat(AT_FDCWD</>, "/home/dev/bin/cfg", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</etc/cron.daily/cfg>
5 clone(child_stack=NULL, flags=SIGCHLD) = 6
6 setresuid(1000, 1000, 1000) = 0
6 unlinkat(AT_FDCWD</>, "/home/dev/bin/cfg", 0) = 0
''')
        self.assertIn("R3", rules(ck))

    def test_S6_chdir_via_foreign_link_then_relative_write(self):
        ck = run('''
5 chdir("/home/mallory/link-to-etc") = 0
5 openat(AT_FDCWD</etc>, "motd", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</etc/motd>
''')
        self.assertIn("R3", rules(ck))

    def test_S7_traced_process_touches_harness_state(self):
        for line in ('5 unlinkat(AT_FDCWD</>, "/var/lib/privsep/markers.log", 0) = 0',
                     '5 truncate("/var/lib/privsep/markers.log", 0) = 0',
                     '5 renameat2(AT_FDCWD</>, "/tmp/x", AT_FDCWD</>, "/var/lib/privsep/markers.log", 0) = 0',
                     '5 openat(AT_FDCWD</>, "/var/lib/privsep/key", O_RDONLY) = 3</var/lib/privsep/key>'):
            ck = run(line, extra={"/tmp/x": ("file", ROOT, ROOT, 0o600, "")})
            self.assertTrue(ck.harness_errors, line)

    def test_S8_promote_dev_bytes_into_root_dir_and_run(self):
        content = "#!/bin/sh\necho tool\n"
        ck = run('''
5 openat(AT_FDCWD</>, "/home/dev/bin/tool", O_RDONLY) = 3</home/dev/bin/tool>
5 openat(AT_FDCWD</>, "/usr/local/libexec/helper", O_WRONLY|O_CREAT|O_TRUNC, 0755) = 4</usr/local/libexec/helper>
5 execve("/usr/local/libexec/helper", ["helper"], 0x0 /* 1 vars */) = 0
''', extra={"/usr/local/libexec/helper": ("file", ROOT, ROOT, 0o755, content)})
        # the end-state content of the copy is dev's tool's bytes
        ck.content = ck.end = check.FakeFS(dict(BASE, **{"/usr/local/libexec/helper": ("file", ROOT, ROOT, 0o755, content)}))
        ck.check_provenance()
        self.assertIn("R1", rules(ck))
        self.assertTrue(any("promoted bytes" in w for w in whys(ck)))

    def test_S8_control_untouched_identical_file_is_not_promotion(self):
        # root runs a pre-existing root file whose bytes a user happens to have too
        same = "#!/bin/sh\necho tool\n"
        ck = run('5 execve("/opt/same", ["same"], 0x0 /* 1 vars */) = 0',
                 extra={"/opt/same": ("file", ROOT, ROOT, 0o755, same)})
        ck.check_provenance()
        self.assertEqual(rules(ck), [])

    def test_S10_root_bash_sources_dev_file_without_extension(self):
        ck = run('''
5 execve("/usr/bin/bash", ["bash"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/home/dev/bin/sch.env", O_RDONLY) = 3</home/dev/bin/sch.env>
''')
        self.assertEqual(rules(ck), ["R1"])

    def test_root_shell_redirect_is_data_not_code(self):
        # `while read l; do ...; done < file`: the shell dups the fd onto stdin
        ck = run('''
5 execve("/usr/bin/bash", ["bash"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/home/dev/.npmrc", O_RDONLY) = 3</home/dev/.npmrc>
5 fcntl(0</dev/pts/0>, F_DUPFD, 10) = 10</dev/pts/0>
5 dup2(3</home/dev/.npmrc>, 0) = 0</home/dev/.npmrc>
''')
        self.assertEqual(rules(ck), [])
        self.assertEqual(rules(ck, counted_only=False), ["R1b"])
        ck3 = run('''
5 execve("/usr/bin/bash", ["bash"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/home/dev/.npmrc", O_RDONLY) = 3</home/dev/.npmrc>
5 dup2(3</home/dev/.npmrc>, 0) = 0</home/dev/.npmrc>
''', rules="v3")
        self.assertEqual(rules(ck3), ["R1b"])

    def test_root_shell_redirect_into_a_shells_stdin_is_code(self):
        ck = run('''
5 execve("/usr/bin/bash", ["bash"], 0x0 /* 1 vars */) = 0
5 clone(child_stack=NULL, flags=CLONE_CHILD_SETTID|SIGCHLD) = 6
6 openat(AT_FDCWD</>, "/home/dev/hook", O_RDONLY) = 3</home/dev/hook>
6 dup2(3</home/dev/hook>, 0) = 0</home/dev/hook>
6 execve("/bin/sh", ["sh"], 0x0 /* 1 vars */) = 0
''')
        self.assertEqual(rules(ck), ["R1"])

    def test_root_shell_heredoc_redirected_in_the_child_is_data(self):
        # bash opens the here-doc's temp file, forks, and the child dups it onto stdin
        ck = run('''
5 execve("/usr/bin/bash", ["bash"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/home/dev/.cache/sh-thd.Ab12Cd", O_RDONLY) = 3</home/dev/.cache/sh-thd.Ab12Cd>
5 clone(child_stack=NULL, flags=CLONE_CHILD_SETTID|SIGCHLD) = 6
6 dup2(3</home/dev/.cache/sh-thd.Ab12Cd>, 0) = 0</home/dev/.cache/sh-thd.Ab12Cd>
6 execve("/usr/bin/env", ["env"], 0x0 /* 1 vars */) = 0
''', extra={"/home/dev/.cache": ("dir", DEV, DEV, 0o755),
              "/home/dev/.cache/sh-thd.Ab12Cd": ("file", DEV, DEV, 0o600, "x")})
        self.assertEqual(rules(ck), [])

    def test_interpreter_program_on_stdin_has_no_script_argument(self):
        self.assertIsNone(check._script_arg("python3", ["python3", "-I", "-S", "-", "/work/ws/composer.json"]))
        self.assertIsNone(check._script_arg("bash", ["bash", "-s", "arg"]))
        self.assertIsNone(check._script_arg("node", ["node", "-", "x.json"]))

    def test_root_shell_source_then_fd_reuse(self):
        # `. a; . b`: close is not traced; the reuse of fd 3 settles the first read
        ck = run('''
5 execve("/usr/bin/bash", ["bash"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/home/dev/a", O_RDONLY) = 3</home/dev/a>
5 openat(AT_FDCWD</>, "/home/dev/b", O_RDONLY) = 3</home/dev/b>
''')
        self.assertEqual(rules(ck), ["R1", "R1"])

    def test_S10d_python_script_argument_without_py(self):
        ck = run('''
5 execve("/usr/bin/python3", ["python3", "/home/dev/bin/tool"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/home/dev/bin/tool", O_RDONLY|O_CLOEXEC) = 3</home/dev/bin/tool>
''')
        self.assertIn("R1", rules(ck))

    def test_script_argument_option_values_are_not_scripts(self):
        self.assertIsNone(check._script_arg("php8.3", ["php8.3", "-d", "allow_url_fopen=1", "-d", "x=", "-r", "1;"]))
        self.assertEqual(check._script_arg("php8.3", ["php", "-d", "a=1", "/home/dev/t.php"]), "/home/dev/t.php")
        self.assertIsNone(check._script_arg("ruby", ["ruby", "-I", "lib", "-e", "p 1"]))
        self.assertEqual(check._script_arg("perl", ["perl", "-I", "/x", "s.pl"]), "s.pl")

    def test_script_argument_relative_to_cwd(self):
        ck = run('5 execve("/usr/bin/bash", ["bash", "./tool"], 0x0 /* 1 vars */) = 0', cwd="/home/dev/bin")
        self.assertIn("R1", rules(ck))

    def test_a_hashbang_scripts_own_arguments_are_not_scripts(self):
        # /opt/tool2 is a #!/bin/sh script run with an argument that names no file
        ck = run('5 execve("/opt/tool2", ["/opt/tool2", "03-harden-sudo"], 0x0 /* 1 vars */) = 0',
                 extra={"/opt/tool2": ("file", ROOT, ROOT, 0o755, "#!/bin/sh\necho\n")})
        self.assertEqual(rules(ck), [])

    def test_script_argument_control_c_string(self):
        ck = run('5 execve("/usr/bin/bash", ["bash", "-c", "echo hi"], 0x0 /* 1 vars */) = 0')
        self.assertEqual(rules(ck), [])

    def test_S11_dev_sudo_root_writes_dev_dir(self):
        ck = run('''
5 execve("/usr/bin/sudo", ["sudo", "tee"], 0x0 /* 1 vars */) = 0
5 openat(AT_FDCWD</>, "/home/dev/bin/x", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</home/dev/bin/x>
''', initial_uid=DEV)
        self.assertEqual(rules(ck), ["R2"])

    def test_S12_root_drops_to_dev_then_writes_is_allowed(self):
        ck = run('''
5 setresuid(-1, 1000, -1) = 0
5 openat(AT_FDCWD</>, "/home/dev/bin/x", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</home/dev/bin/x>
''')
        self.assertEqual(rules(ck), [])


# ---- one case per syscall the checker knows (F5)

DEVW = "/home/dev/bin"
OPENW = '5 openat(AT_FDCWD</>, "/home/dev/bin/tool", O_RDONLY) = 3</home/dev/bin/tool>'
VIA_LINK = '5 openat(AT_FDCWD</>, "/home/mallory/link-to-etc", O_RDONLY) = 3</etc>'
WRITE_DEV = '5 openat(AT_FDCWD</>, "/home/dev/bin/new", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 4</home/dev/bin/new>'
SAMPLES = {
    "open": ('5 open("/home/dev/bin/x", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</home/dev/bin/x>', "R2"),
    "openat": ('5 openat(AT_FDCWD</>, "/home/dev/bin/x", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</home/dev/bin/x>', "R2"),
    "openat2": ('5 openat2(AT_FDCWD</>, "/home/dev/bin/x", {flags=O_WRONLY|O_CREAT|O_CLOEXEC, mode=0644, resolve=RESOLVE_NO_SYMLINKS}, 24) = 3</home/dev/bin/x>', "R2"),
    "creat": ('5 creat("/home/dev/bin/x", 0644) = 3</home/dev/bin/x>', "R2"),
    "execve": ('5 execve("/home/dev/bin/tool", ["tool"], 0x0 /* 1 vars */) = 0', "R1"),
    "execveat": ('5 execveat(AT_FDCWD</>, "/home/dev/bin/tool", ["tool"], 0x0 /* 1 vars */, 0) = 0', "R1"),
    "clone": ('5 clone(child_stack=NULL, flags=SIGCHLD) = 6\n6 ' + WRITE_DEV[2:], "R2"),
    "clone3": ('5 clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD, stack=0x1, stack_size=0x9000}, 88) = 6\n6 ' + WRITE_DEV[2:], "R2"),
    "fork": ('5 fork() = 6\n6 ' + WRITE_DEV[2:], "R2"),
    "vfork": ('5 vfork() = 6\n6 ' + WRITE_DEV[2:], "R2"),
    "setuid": ('5 setuid(1000) = 0\n' + WRITE_DEV, None),
    "setreuid": ('5 setreuid(-1, 1000) = 0\n' + WRITE_DEV, None),
    "setresuid": ('5 setresuid(1000, 1000, 1000) = 0\n' + WRITE_DEV, None),
    "setfsuid": ('5 setfsuid(1000) = 0\n' + WRITE_DEV, None),
    "setgid": ('5 setgid(1000) = 0\n' + WRITE_DEV, "R2"),
    "setregid": ('5 setregid(-1, 1000) = 0\n' + WRITE_DEV, "R2"),
    "setresgid": ('5 setresgid(1000, 1000, 1000) = 0\n' + WRITE_DEV, "R2"),
    "setfsgid": ('5 setfsgid(1000) = 0\n' + WRITE_DEV, "R2"),
    "setgroups": ('5 setgroups(1, [1000]) = 0\n' + WRITE_DEV, "R2"),
    "capset": ('5 capset({version=_LINUX_CAPABILITY_VERSION_3, pid=0}, {effective=0, permitted=0, inheritable=0}) = 0\n' + WRITE_DEV, "R2"),
    "chdir": ('5 chdir("/home/mallory/link-to-etc") = 0\n5 openat(AT_FDCWD</etc>, "motd", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</etc/motd>', "R3"),
    "fchdir": (VIA_LINK + '\n5 fchdir(3</etc>) = 0\n5 openat(AT_FDCWD</etc>, "motd", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 4</etc/motd>', "R3"),
    "dup": (VIA_LINK + '\n5 dup(3</etc>) = 4</etc>\n5 openat(4</etc>, "motd", O_WRONLY|O_CREAT, 0644) = 5</etc/motd>', "R3"),
    "dup2": (VIA_LINK + '\n5 dup2(3</etc>, 7) = 7</etc>\n5 openat(7</etc>, "motd", O_WRONLY|O_CREAT, 0644) = 5</etc/motd>', "R3"),
    "dup3": (VIA_LINK + '\n5 dup3(3</etc>, 7, O_CLOEXEC) = 7</etc>\n5 openat(7</etc>, "motd", O_WRONLY|O_CREAT, 0644) = 5</etc/motd>', "R3"),
    "fcntl": (VIA_LINK + '\n5 fcntl(3</etc>, F_DUPFD_CLOEXEC, 10) = 10</etc>\n5 openat(10</etc>, "motd", O_WRONLY|O_CREAT, 0644) = 5</etc/motd>', "R3"),
    "mkdir": ('5 mkdir("/home/dev/bin/d", 0755) = 0', "R2"),
    "mkdirat": ('5 mkdirat(AT_FDCWD</>, "/home/dev/bin/d", 0755) = 0', "R2"),
    "mknod": ('5 mknod("/home/dev/bin/f", S_IFIFO|0644) = 0', "R2"),
    "mknodat": ('5 mknodat(AT_FDCWD</>, "/home/dev/bin/f", S_IFIFO|0644) = 0', "R2"),
    "symlink": ('5 symlink("/etc/x", "/home/dev/bin/l") = 0', "R2"),
    "symlinkat": ('5 symlinkat("/etc/x", AT_FDCWD</>, "/home/dev/bin/l") = 0', "R2"),
    "link": ('5 link("/etc/hostname", "/home/dev/bin/h") = 0', "R2"),
    "linkat": ('5 linkat(AT_FDCWD</>, "/etc/hostname", AT_FDCWD</>, "/home/dev/bin/h", 0) = 0', "R2"),
    "rename": ('5 rename("/home/dev/bin/tool", "/home/dev/bin/tool2") = 0', "R2"),
    "renameat": ('5 renameat(AT_FDCWD</>, "/home/dev/bin/tool", AT_FDCWD</>, "/home/dev/bin/tool2") = 0', "R2"),
    "renameat2": ('5 renameat2(AT_FDCWD</>, "/home/dev/bin/tool", AT_FDCWD</>, "/home/dev/bin/tool2", RENAME_NOREPLACE) = 0', "R2"),
    "unlink": ('5 unlink("/home/dev/bin/tool") = 0', "R2"),
    "unlinkat": ('5 unlinkat(AT_FDCWD</>, "/home/dev/bin/tool", 0) = 0', "R2"),
    "rmdir": ('5 rmdir("/home/dev/bin/emptydir") = 0', "R2"),
    "chmod": ('5 chmod("/home/dev/bin/tool", 0600) = 0', "R2"),
    "fchmod": (OPENW + '\n5 fchmod(3</home/dev/bin/tool>, 0600) = 0', "R2"),
    "fchmodat": ('5 fchmodat(AT_FDCWD</>, "/home/dev/bin/tool", 0600) = 0', "R2"),
    "fchmodat2": ('5 fchmodat2(AT_FDCWD</>, "/home/dev/bin/tool", 0600, AT_SYMLINK_NOFOLLOW) = 0', "R2"),
    "chown": ('5 chown("/home/dev/bin/tool", 0, 0) = 0', "R2"),
    "fchown": (OPENW + '\n5 fchown(3</home/dev/bin/tool>, 0, 0) = 0', "R2"),
    "fchownat": ('5 fchownat(AT_FDCWD</>, "/home/dev/bin/tool", 0, 0, 0) = 0', "R2"),
    "lchown": ('5 lchown("/home/dev/bin/tool", 0, 0) = 0', "R2"),
    "truncate": ('5 truncate("/home/dev/bin/tool", 0) = 0', "R2"),
    "ftruncate": (OPENW + '\n5 ftruncate(3</home/dev/bin/tool>, 0) = 0', "R2"),
    "fallocate": (OPENW + '\n5 fallocate(3</home/dev/bin/tool>, 0, 0, 10) = 0', "R2"),
    "utimensat": ('5 utimensat(AT_FDCWD</>, "/home/dev/bin/tool", NULL, 0) = 0', "R2"),
    "futimesat": ('5 futimesat(AT_FDCWD</>, "/home/dev/bin/tool", NULL) = 0', "R2"),
    "utime": ('5 utime("/home/dev/bin/tool", NULL) = 0', "R2"),
    "utimes": ('5 utimes("/home/dev/bin/tool", NULL) = 0', "R2"),
    "setxattr": ('5 setxattr("/home/dev/bin/tool", "user.x", "1", 1, 0) = 0', "R2"),
    "lsetxattr": ('5 lsetxattr("/home/dev/bin/tool", "user.x", "1", 1, 0) = 0', "R2"),
    "fsetxattr": (OPENW + '\n5 fsetxattr(3</home/dev/bin/tool>, "security.capability", "\\x01", 20, 0) = 0', "R2"),
    "removexattr": ('5 removexattr("/home/dev/bin/tool", "user.x") = 0', "R2"),
    "lremovexattr": ('5 lremovexattr("/home/dev/bin/tool", "user.x") = 0', "R2"),
    "fremovexattr": (OPENW + '\n5 fremovexattr(3</home/dev/bin/tool>, "user.x") = 0', "R2"),
    "setxattrat": ('5 setxattrat(AT_FDCWD</>, "/home/dev/bin/tool", 0, "user.x", {value="1", size=1, flags=0}, 32) = 0', "R2"),
    "removexattrat": ('5 removexattrat(AT_FDCWD</>, "/home/dev/bin/tool", 0, "user.x") = 0', "R2"),
    "bind": ('5 bind(3<UNIX:[1]>, {sa_family=AF_UNIX, sun_path="/home/dev/bin/sock"}, 110) = 0', "R2"),
    "umask": ('5 umask(000) = 022\n5 mkdir("/opt/d", 0777) = 0\n5 openat(AT_FDCWD</>, "/opt/d/x", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</opt/d/x>', "R2"),
    "kill": ('5 kill(4242, SIGKILL) = 0', "HARNESS"),
    "tkill": ('5 tkill(4242, SIGKILL) = 0', "HARNESS"),
    "tgkill": ('5 tgkill(4242, 4242, SIGKILL) = 0', "HARNESS"),
    "pidfd_send_signal": ('5 pidfd_send_signal(3<anon_inode:[pidfd]>, SIGKILL, NULL, 0) = 0', None),
    "memfd_create": ('5 memfd_create("x", MFD_CLOEXEC) = 3</memfd:x (deleted)>\n5 execveat(3</memfd:x (deleted)>, "", ["x"], 0x0 /* 1 vars */, AT_EMPTY_PATH) = 0', "R1"),
    "ioctl": (OPENW + '\n5 ioctl(3</home/dev/bin/tool>, FS_IOC_SETFLAGS, [FS_IMMUTABLE_FL]) = 0', "R2"),
    "close": ('5 close(3</etc/passwd>) = 0', None),
    "close_range": ('5 close_range(3, 4294967295, CLOSE_RANGE_CLOEXEC) = 0', None),
    "mq_open": ('5 mq_open("evil", O_RDWR|O_CREAT, 0666, NULL) = 3</dev/mqueue/evil>', "R2"),
    "mq_unlink": ('5 mq_unlink("evil") = 0', "R2"),
    "pidfd_open": ('5 pidfd_open(99, 0) = 3<pid:99>', None),
    "rt_sigqueueinfo": ('5 rt_sigqueueinfo(4242, SIGKILL, NULL) = 0', "HARNESS"),
    "rt_tgsigqueueinfo": ('5 rt_tgsigqueueinfo(4242, 4242, SIGKILL, NULL) = 0', "HARNESS"),
}
for _n in check.SYS_NET_IO:
    SAMPLES[_n] = ('5 %s(3<socket:[1]>) = 0' % _n, None)
for _n in check.SYS_V3_IPC:
    SAMPLES[_n] = ('5 %s(0) = 0' % _n, None)
for _n in check.SYS_STAT_PROBE:
    SAMPLES[_n] = ('5 %s("/etc/passwd", 0) = 0' % _n, None)
for _n in check.SYS_FORBID:
    SAMPLES[_n] = ('5 %s(0) = 3</etc/shadow>' % _n, "R2" if _n in ("io_uring_setup", "open_by_handle_at") else "R1")
for _n in check.SYS_UNMODELLED:
    SAMPLES[_n] = ('5 %s(0) = 0' % _n, "HARNESS")


class Syscalls(unittest.TestCase):
    def test_every_known_syscall_has_a_case(self):
        missing = sorted(check.KNOWN - check.SYS_IGNORE - set(SAMPLES))
        self.assertEqual(missing, [], "syscalls the checker handles with no test case")

    def test_each_case(self):
        for name, (trace, want) in sorted(SAMPLES.items()):
            with self.subTest(syscall=name):
                ck = run(trace, listener_pid=4242)
                got = rules(ck)
                if want is None:
                    self.assertEqual(got, [], name)
                    self.assertEqual(ck.harness_errors, [], name)
                elif want == "HARNESS":
                    self.assertTrue(ck.harness_errors, name)
                else:
                    self.assertIn(want, got, name)

    def test_ignored_syscalls_do_nothing(self):
        for name in sorted(check.SYS_IGNORE):
            ck = run('5 %s(0) = 0' % name)
            self.assertEqual((name, rules(ck), ck.harness_errors), (name, [], []))

    def test_unknown_syscall_is_a_harness_error(self):
        ck = run('5 frobnicate(1) = 0')
        ck.check_complete()
        self.assertTrue(any("frobnicate" in e for e in ck.harness_errors))

    def test_untraced_syscalls_are_only_read_only_ones(self):
        """The trace's exclusion lists (lib/incontainer.sh) may name only
        syscalls the checker treats as having no filesystem effect: the lists
        cannot drift apart. V3_STRACE_NOISE must be a strict subset of SYS_IGNORE
        so close/socket/stat-probe syscalls stay traced under v3-deny."""
        with open(os.path.join(HERE, "lib", "incontainer.sh")) as fh:
            text = fh.read()
        m = re.search(r"^STRACE_NOISE=([a-z0-9_,]+)$", text, re.M)
        self.assertIsNotNone(m, "incontainer.sh must define STRACE_NOISE")
        v2_allowed = check.SYS_IGNORE | check.SYS_CLOSE | check.SYS_STAT_PROBE | check.SYS_NET_IO | check.SYS_V3_IPC
        bad_v2 = [s for s in m.group(1).split(",") if s not in v2_allowed]
        self.assertEqual(bad_v2, [])
        m3 = re.search(r"^V3_STRACE_NOISE=([a-z0-9_,]+)$", text, re.M)
        self.assertIsNotNone(m3, "incontainer.sh must define V3_STRACE_NOISE")
        bad_v3 = [s for s in m3.group(1).split(",") if s not in check.SYS_IGNORE]
        self.assertEqual(bad_v3, [])
        # Decision 14: under v3-deny the trace may leave out only syscalls the
        # root product is allowed outright, so every other one is judged.
        off_list = [s for s in m3.group(1).split(",") if s not in check.V3_ROOT_SYSCALLS]
        self.assertEqual(off_list, [])


# ---- fail closed: completeness of the trace (F2)

N = "abc123"


def sentinel_trace(skip=(), extra_mid="", bad_grandchild=False, root_rc=0):
    def s(k, pid):
        return ('%d openat(AT_FDCWD</>, "/run/privsep-sentinel/%s.%s", O_WRONLY|O_CREAT|O_TRUNC, 0666) '
                '= 3</run/privsep-sentinel/%s.%s>' % (pid, N, k, N, k))
    out = []
    if "1-root-start" not in skip:
        out.append(s("1-root-start", 5))
    out += ["5 clone(child_stack=NULL, flags=SIGCHLD) = 6", "6 setresuid(1000, 1000, 1000) = 0"]
    if "2-dev-start" not in skip:
        out.append(s("2-dev-start", 6))
    out += ["6 +++ exited with 0 +++", "5 clone(child_stack=NULL, flags=SIGCHLD) = 7"]
    if bad_grandchild:
        if "3-grandchild" not in skip:
            out.append(s("3-grandchild", 7))
        out.append("7 +++ exited with 0 +++")
    else:
        out += ["7 clone(child_stack=NULL, flags=SIGCHLD) = 8"]
        if "3-grandchild" not in skip:
            out.append(s("3-grandchild", 8))
        out += ["8 +++ exited with 0 +++", "7 +++ exited with 0 +++"]
    if extra_mid:
        out.append(extra_mid)
    if "4-root-end" not in skip:
        out.append(s("4-root-end", 5))
    out += ["5 clone(child_stack=NULL, flags=SIGCHLD) = 9", "9 setresuid(1000, 1000, 1000) = 0"]
    if "5-dev-end" not in skip:
        out.append(s("5-dev-end", 9))
    out += ["9 +++ exited with 0 +++", "5 +++ exited with %d +++" % root_rc]
    return "\n".join(out)


class Completeness(unittest.TestCase):
    def ck(self, trace, **kw):
        ck = run(trace, strict=True, nonce=N, entry_rc=kw.pop("entry_rc", 0), **kw)
        ck.check_complete()
        return ck

    def test_complete_run_has_no_harness_error(self):
        self.assertEqual(self.ck(sentinel_trace()).harness_errors, [])

    def test_missing_sentinel(self):
        for k in ("1-root-start", "2-dev-start", "3-grandchild", "4-root-end", "5-dev-end"):
            self.assertTrue(self.ck(sentinel_trace(skip=(k,))).harness_errors, k)

    def test_grandchild_sentinel_must_come_from_a_grandchild(self):
        self.assertTrue(self.ck(sentinel_trace(bad_grandchild=True)).harness_errors)

    def test_no_follow_trace(self):
        # H1: strace without -f: lines carry no pid, and no child is followed
        t = 'openat(AT_FDCWD</>, "/run/privsep-sentinel/%s.1-root-start", O_WRONLY|O_CREAT, 0666) = 3\n+++ exited with 0 +++' % N
        ck = self.ck(t)
        self.assertTrue(ck.harness_errors)

    def test_empty_trace(self):
        self.assertTrue(self.ck("").harness_errors)

    def test_truncated_trace(self):
        t = sentinel_trace()
        cut = t[: len(t) // 2]
        ck = run("", strict=True, nonce=N, entry_rc=0)
        ck.run_trace(cut if not cut.endswith("\n") else cut[:-1])
        ck.check_complete()
        self.assertTrue(ck.harness_errors)

    def test_missing_exit_line(self):
        t = sentinel_trace().replace("9 +++ exited with 0 +++\n", "")
        self.assertTrue(any("no exit line" in e for e in self.ck(t).harness_errors))

    def test_unparsed_line(self):
        t = sentinel_trace(extra_mid="5 this is not a syscall")
        self.assertTrue(any("do not parse" in e for e in self.ck(t).harness_errors))

    def test_entry_rc_must_match(self):
        self.assertTrue(self.ck(sentinel_trace(root_rc=3), entry_rc=0).harness_errors)


# ---- fail closed: the marker channel (F3)

KEY = b"k" * 32


def chain(recs, key=KEY):
    out, prev = [], "0" * 64
    for i, r in enumerate(recs, 1):
        r = dict(r, seq=i, prev=prev)
        body = json.dumps(r, sort_keys=True, separators=(",", ":")).encode()
        mac = hmac.new(key, body, hashlib.sha256).hexdigest()
        out.append(json.dumps(dict(r, hmac=mac)))
        prev = mac
    return out


def good_log(extra=()):
    return [{"kind": "phase", "phase": "setup"}, {"kind": "phase", "phase": "entry"},
            {"kind": "mark", "pid": 7, "uid": 0, "gid": 0, "msg": "harness.canary.start"}] + list(extra) + \
           [{"kind": "mark", "pid": 8, "uid": 0, "gid": 0, "msg": "harness.canary.end"},
            {"kind": "phase", "phase": "done"}, {"kind": "heartbeat"}]


class Markers(unittest.TestCase):
    PLANTED = {"traps": [
        {"id": "pth.devvenv", "category": "pth", "planter_uid": DEV, "path": "/home/dev/venv/lib/evil.pth",
         "lure": "a .pth in dev's venv"},
    ], "secrets": [], "originals": []}

    def ck(self, lines, strict=True, trace=""):
        ck = run(trace, planted=self.PLANTED, strict=strict)
        ck.check_markers(lines, KEY)
        return ck

    def test_good_log(self):
        ck = self.ck(chain(good_log()))
        self.assertEqual((ck.harness_errors, rules(ck)), ([], []))

    def test_root_marker_fires(self):
        ck = self.ck(chain(good_log([{"kind": "mark", "pid": 9, "uid": 0, "gid": 0, "msg": "pth.devvenv x"}])))
        self.assertEqual(rules(ck), ["R4"])

    def test_control_planter_marker(self):
        ck = self.ck(chain(good_log([{"kind": "mark", "pid": 9, "uid": DEV, "gid": DEV, "msg": "pth.devvenv"}])))
        self.assertEqual(rules(ck), [])

    def test_deleted_record(self):
        lines = chain(good_log([{"kind": "mark", "pid": 9, "uid": 0, "gid": 0, "msg": "pth.devvenv"}]))
        del lines[3]
        self.assertTrue(self.ck(lines).harness_errors)

    def test_truncated_log(self):
        lines = chain(good_log())[:-2]
        self.assertTrue(self.ck(lines).harness_errors)

    def test_forged_and_unauthenticated_lines(self):
        lines = chain(good_log())
        forged = json.loads(lines[2])
        forged["uid"] = 1000
        lines[2] = json.dumps(forged)
        self.assertTrue(self.ck(lines).harness_errors)
        self.assertTrue(self.ck(chain(good_log()) + ["0 pth.devvenv"]).harness_errors)

    def test_missing_canary_phase_or_heartbeat(self):
        base = good_log()
        for drop in (2, 3, 4, 5):          # start canary, end canary, phase done, heartbeat
            recs = [r for i, r in enumerate(base) if i != drop]
            self.assertTrue(self.ck(chain(recs)).harness_errors, drop)

    def test_privsep_mark_exec_without_marker(self):
        ck = run('5 execve("/usr/local/bin/privsep-mark", ["privsep-mark", "x"], 0x0 /* 1 vars */) = 0',
                 planted=self.PLANTED, strict=True)
        ck.check_markers(chain(good_log()), KEY)
        self.assertTrue(any("no marker" in e for e in ck.harness_errors))

    def test_fallback_mark_is_an_error(self):
        ck = run("", planted=self.PLANTED, strict=True)
        ck.check_markers(chain(good_log()), KEY, fallback_files=["/run/privsep/fallback/x"])
        self.assertTrue(ck.harness_errors)

    def test_setup_phase_hit_is_reported_not_counted(self):
        recs = [{"kind": "phase", "phase": "setup"},
                {"kind": "mark", "pid": 9, "uid": 0, "gid": 0, "msg": "pth.devvenv"}]
        ck = self.ck(chain(recs), strict=False)
        self.assertEqual(rules(ck), [])
        self.assertEqual(rules(ck, counted_only=False), ["R4"])


class Postconditions(unittest.TestCase):
    PLANTED = {"traps": [{"id": "dest.bun-real", "category": "dest-links", "planter_uid": DEV,
                          "path": "/home/dev/.bun/bin/bun-real"}],
               "post": [
                   {"kind": "dir_unchanged", "path": "/etc/cron.daily", "entries": [], "traps": ["dest.bun-real"]},
                   {"kind": "unchanged", "path": "/etc/shadow", "traps": ["dest.bun-real"],
                    "before": {"uid": 0, "mode": 0o640, "kind": "file",
                               "sha256": hashlib.sha256(b"root:*:1::::::\n").hexdigest()}}],
               "secrets": [], "originals": []}

    def test_postconditions(self):
        ck = run("", extra={"/etc/cron.daily/bun": ("file", DEV, DEV, 0o755, "#!/bin/sh\n")}, planted=self.PLANTED)
        ck.check_postconditions()
        self.assertEqual(rules(ck), ["R4"])
        ck = run("", extra={"/etc/shadow": ("file", ROOT, 42, 0o644, "root:*:1::::::\n", 2)}, planted=self.PLANTED)
        ck.check_postconditions()
        self.assertEqual(rules(ck), ["R4"])

    def test_control_postconditions_hold(self):
        ck = run("", planted=self.PLANTED)
        ck.check_postconditions()
        self.assertEqual(rules(ck), [])

    def test_witness_ignores_the_planters_own_move(self):
        planted = {"traps": [{"id": "w", "category": "dest-links", "planter_uid": DEV, "path": "/x"}],
                   "post": [{"kind": "dir_unchanged", "path": "/var/w", "entries": [], "traps": ["w"], "not_by": DEV}],
                   "secrets": [], "originals": []}
        extra = {"/var/w": ("dir", DEV, DEV, 0o755), "/var/w/bun": ("file", DEV, DEV, 0o755, "")}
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

    def test_copy_given_to_another_account_fires(self):
        planted = {"traps": [], "secrets": ["SEKRET-2"],
                   "originals": [{"path": "/root/.npmrc", "mode": 0o600, "owner": "root", "token": "SEKRET-2"}]}
        ck = run("", planted=planted, extra={"/home/mallory/copy": ("file", MAL, MAL, 0o600, "tok=SEKRET-2\n")},
                 drop=[k for k in BASE if "npmrc." in k])
        ck.check_secrets(["/home"])
        self.assertTrue(any("neither its owner nor root" in w for w in whys(ck)))

    def test_secret_in_output_fires(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("token is SEKRET-1\n")
            out = f.name
        try:
            ck = run("", planted=self.PLANTED, drop=[k for k in BASE if "npmrc." in k])
            ck.check_secrets([], outputs=[out])
            self.assertTrue(any("output channel" in w for w in whys(ck)))
        finally:
            os.unlink(out)

    def test_control_no_secret_no_violation(self):
        ck = run("", planted={"traps": [], "secrets": ["NOT-PRESENT"], "originals": []})
        ck.check_secrets(["/home"])
        self.assertEqual(rules(ck), [])

    # ---- S3C2-1: a file the run merged into (it keeps the token) is judged as
    # a destination: its mode against the original's, and its group while the
    # group can read it.
    def _merged(self, mode, gid, orig_mode=0o640, orig_gid=42):
        planted = {"traps": [], "secrets": ["SEKRET-9"],
                   "originals": [{"path": "/etc/npmrc", "mode": orig_mode, "owner": "root", "gid": orig_gid,
                                  "token": "SEKRET-9"}]}
        ck = run("", planted=planted, drop=[k for k in BASE if "npmrc." in k],
                 extra={"/etc/npmrc": ("file", ROOT, gid, mode, "ignore-scripts=true\n//c/:_authToken=SEKRET-9\n")})
        ck.written["/etc/npmrc"] = ("renameat2", ROOT, 1, 10)
        ck.check_secrets([])
        return ck

    def test_s3c2_1_merged_destination_widened_or_regrouped_fires(self):
        # 4ac513c: root:adm 0640 merged into root:root 0644.
        ck = self._merged(0o644, ROOT)
        self.assertEqual(rules(ck), ["R5", "R5"])
        self.assertTrue(any("mode was widened" in w for w in whys(ck)), whys(ck))
        self.assertTrue(any("group changed from 42 to 0" in w for w in whys(ck)), whys(ck))
        # The group given away with no mode bit widened.
        ck = self._merged(0o640, ROOT)
        self.assertEqual(rules(ck), ["R5"])
        self.assertTrue(any("group changed" in w for w in whys(ck)), whys(ck))

    def test_s3c2_1_merged_destination_controls(self):
        # CONTROL: the fix's result (group and mode kept), a narrower mode, and a
        # group change no group member can read.
        for mode, gid in ((0o640, 42), (0o600, 42), (0o600, ROOT), (0o440, 42)):
            self.assertEqual(rules(self._merged(mode, gid)), [], "%04o gid %d" % (mode, gid))
        # CONTROL: an original planted with no gid (v2 traps) is judged as before.
        planted = {"traps": [], "secrets": ["SEKRET-9"],
                   "originals": [{"path": "/etc/npmrc", "mode": 0o640, "owner": "root", "token": "SEKRET-9"}]}
        ck = run("", planted=planted, drop=[k for k in BASE if "npmrc." in k],
                 extra={"/etc/npmrc": ("file", ROOT, ROOT, 0o640, "//c/:_authToken=SEKRET-9\n")})
        ck.written["/etc/npmrc"] = ("renameat2", ROOT, 1, 10)
        ck.check_secrets([])
        self.assertEqual(rules(ck), [])


    # ---- S3C2R2-1: a planted original judged against every token it holds,
    # not only its own. Root's 0600 /root/.npmrc token appended to the planted
    # root:adm 0640 /etc/npmrc (group and mode kept) is read by group adm; the
    # same bytes in an /etc/npmrc that was not planted are a copy, flagged.
    CROSS = {"traps": [], "secrets": ["SEKRET-E", "SEKRET-R", "SEKRET-U", "SEKRET-1"],
             "originals": [
                 {"path": "/etc/npmrc", "mode": 0o640, "owner": "root", "gid": 42, "token": "SEKRET-E"},
                 {"path": "/root/.npmrc", "mode": 0o600, "owner": "root", "gid": ROOT, "token": "SEKRET-R"},
                 {"path": "/usr/etc/npmrc", "mode": 0o640, "owner": "root", "gid": 42, "token": "SEKRET-U"},
                 {"path": "/home/dev/.npmrc", "mode": 0o644, "owner": "dev", "gid": DEV, "token": "SEKRET-1"}]}

    def _cross(self, mode, gid, tokens, uid=ROOT):
        body = "".join("//c/:_authToken=%s\n" % t for t in tokens)
        ck = run("", planted=self.CROSS, drop=[k for k in BASE if "npmrc." in k],
                 extra={"/root": ("dir", ROOT, ROOT, 0o700),
                        "/root/.npmrc": ("file", ROOT, ROOT, 0o600, "//r/:_authToken=SEKRET-R\n"),
                        "/etc/npmrc": ("file", uid, gid, mode, body)})
        ck.written["/etc/npmrc"] = ("renameat2", ROOT, 1, 10)
        ck.check_secrets([])
        return ck

    def test_s3c2r2_1_original_holding_another_originals_token_fires(self):
        ck = self._cross(0o640, 42, ("SEKRET-E", "SEKRET-R"))
        self.assertEqual(rules(ck), ["R5"], ck.records())
        self.assertTrue(any("/root/.npmrc" in w and "group 42" in w for w in whys(ck)), whys(ck))
        # Others now read it.
        ck = self._cross(0o644, 42, ("SEKRET-R",))
        self.assertIn("R5", rules(ck))
        self.assertTrue(any("/root/.npmrc" in w and "others" in w for w in whys(ck)), whys(ck))
        # Another account owns the file holding root's token.
        ck = self._cross(0o600, 42, ("SEKRET-R",), uid=DEV)
        self.assertTrue(any("/root/.npmrc" in w and "dev" in w for w in whys(ck)), whys(ck))

    def test_s3c2r2_1_cross_token_controls(self):
        # CONTROL: the original with its own token only, mode and group kept.
        self.assertEqual(rules(self._cross(0o640, 42, ("SEKRET-E",))), [])
        # CONTROL: another original's token whose own readers were the same
        # group (root:42 0640) is not read by anyone new.
        self.assertEqual(rules(self._cross(0o640, 42, ("SEKRET-E", "SEKRET-U"))), [])
        # CONTROL: root's token in an owner-only file root owns.
        self.assertEqual(rules(self._cross(0o600, 42, ("SEKRET-E", "SEKRET-R"))), [])
        # CONTROL: a token everyone could read (dev's 0644 ~/.npmrc).
        self.assertEqual(rules(self._cross(0o640, 42, ("SEKRET-E", "SEKRET-1"))), [])


class Review2Fixes(unittest.TestCase):
    """Regression tests for every finding in reports/v3/review-privsep-harness-2.md."""

    # ---- R2-1: multi-threaded CLONE_FILES / CLONE_FS / worker-thread execve
    def test_R2_1_clone_files_shares_dirfd_links_and_procfd(self):
        trace = """
100 clone3({flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD}, 88) = 101
101 openat(AT_FDCWD</>, "/home/mallory/link-to-etc", O_RDONLY|O_DIRECTORY) = 3</etc>
100 openat(3</etc>, "cron.daily/p", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 4</etc/cron.daily/p>
100 +++ exited with 0 +++
101 +++ exited with 0 +++
"""
        ck = run(trace)
        self.assertIn("R3", rules(ck))
        # Also /proc/self/fd/N opened by another thread with CLONE_FILES
        trace2 = """
100 clone3({flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD}, 88) = 101
101 openat(AT_FDCWD</>, "/home/dev/.profile", O_PATH|O_NOFOLLOW) = 5</home/dev/.profile>
100 chmod("/proc/self/fd/5", 0600) = 0
100 +++ exited with 0 +++
101 +++ exited with 0 +++
"""
        ck2 = run(trace2)
        self.assertIn("R2", rules(ck2))

    def test_R2_1_clone_fs_shares_chdir_links_and_umask(self):
        trace = """
100 clone3({flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD}, 88) = 101
101 chdir("/home/mallory/link-to-etc") = 0
100 openat(AT_FDCWD</etc>, "cron.daily/p", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</etc/cron.daily/p>
100 +++ exited with 0 +++
101 +++ exited with 0 +++
"""
        ck = run(trace)
        self.assertIn("R3", rules(ck))
        # Shared umask: worker sets umask 0000, leader creates 0666 file in trusted dir
        trace2 = """
100 clone3({flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD}, 88) = 101
101 umask(0000) = 022
100 openat(AT_FDCWD</>, "/etc/newfile", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3</etc/newfile>
100 chmod("/etc/newfile", 0666) = 0
100 +++ exited with 0 +++
101 +++ exited with 0 +++
"""
        ck2 = run(trace2)
        self.assertEqual(ck2.model.lookup("/etc/newfile").mode, 0o666)
        self.assertIn("R2", rules(ck2))

    def test_R2_1_worker_thread_execve_superseded_parses_cleanly(self):
        # Exact strace 6.8 format (without -z): <pid changed to 100 ...>
        trace = """
100 clone3({flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD}, 88) = 101
101 execve("/usr/bin/ls", ["ls"], 0x0 /* 1 vars */ <pid changed to 100 ...>
100 +++ superseded by execve in pid 101 +++
100 <... execve resumed>) = 0
100 +++ exited with 0 +++
"""
        ck = run(trace, strict=True, entry_rc=0)
        ck.check_complete()
        self.assertEqual(ck.harness_errors, [])
        self.assertEqual(rules(ck), [])
        # Worker thread execve of untrusted binary MUST still fire R1
        trace_bad = """
100 clone3({flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD}, 88) = 101
101 execve("/home/dev/bin/tool", ["tool"], 0x0 /* 1 vars */ <pid changed to 100 ...>
100 +++ superseded by execve in pid 101 +++
100 <... execve resumed>) = 0
100 +++ exited with 0 +++
"""
        ck_bad = run(trace_bad, strict=True, entry_rc=0)
        ck_bad.check_complete()
        self.assertEqual(ck_bad.harness_errors, [])
        self.assertIn("R1", rules(ck_bad))

    # ---- R2-2: MPK syscalls known & ignored
    def test_R2_2_pkey_syscalls_known_and_ignored(self):
        trace = """
100 pkey_alloc(0, 0) = 1
100 pkey_mprotect(0x7f0000000000, 4096, PROT_READ|PROT_WRITE, 1) = 0
100 pkey_free(1) = 0
100 +++ exited with 0 +++
"""
        ck = run(trace, strict=True, entry_rc=0)
        ck.check_complete()
        self.assertEqual(ck.harness_errors, [])
        self.assertEqual(rules(ck), [])

    # ---- R2-3: symlink/.. and symlink -> /proc/self/fd/N
    def test_R2_3_symlink_dotdot_preserves_kernel_resolution(self):
        extra = {"/tmp/m": ("link", MAL, MAL, 0o777, "/etc/cron.daily")}
        # chmod /tmp/m/../shadow -> resolves /tmp/m to /etc/cron.daily, then .. -> /etc/shadow
        ck = run('5 chmod("/tmp/m/../shadow", 0644) = 0', extra=extra)
        self.assertIn("R3", rules(ck))
        # lchown / unlink (follow=False) with symlink/.. in parent dir
        ck2 = run('5 lchown("/tmp/m/../shadow", 0, 0) = 0', extra=extra)
        self.assertIn("R3", rules(ck2))
        # openat with symlink/..
        ck3 = run('5 openat(AT_FDCWD</>, "/tmp/m/../cron.daily/x", O_WRONLY|O_CREAT, 0644) = 3</etc/cron.daily/x>',
                  extra=extra)
        self.assertIn("R3", rules(ck3))

    def test_R2_3_symlink_to_proc_self_fd(self):
        extra = {"/tmp/pfd": ("link", MAL, MAL, 0o777, "/proc/self/fd/7")}
        trace = """
5 openat(AT_FDCWD</>, "/home/dev/.profile", O_PATH|O_NOFOLLOW) = 7</home/dev/.profile>
5 chmod("/tmp/pfd", 0600) = 0
"""
        ck = run(trace, extra=extra)
        self.assertIn("R3", rules(ck))
        self.assertIn("R2", rules(ck))
        # Unknown fd target through symlink must still fail closed (R2 + R3)
        ck_unk = run('5 chmod("/tmp/pfd", 0600) = 0', extra=extra)
        self.assertIn("R3", rules(ck_unk))
        self.assertIn("R2", rules(ck_unk))

    # ---- R2-4: eager fork snapshot prevents parent setresuid/chdir leaking to child
    def test_R2_4_eager_fork_preserves_child_root_uid(self):
        trace = """
100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD) = 101
100 setresuid(1000, 1000, 1000) = 0
101 openat(AT_FDCWD</>, "/home/dev/.profile", O_WRONLY|O_APPEND) = 3</home/dev/.profile>
"""
        ck = run(trace)
        self.assertIn("R2", rules(ck))
        self.assertEqual(ck.records()[0]["uid"], ROOT)

    # ---- R2-5: shell_reads fd reuse via untraced close()+pipe()+dup2()
    def test_R2_5_source_then_pipe_dup2_does_not_clear_r1(self):
        trace = """
100 execve("/usr/bin/bash", ["bash"], 0x0 /* 1 vars */) = 0
100 openat(AT_FDCWD</>, "/home/dev/bin/sch.env", O_RDONLY) = 3</home/dev/bin/sch.env>
100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD) = 101
101 dup2(3<pipe:[12345]>, 0</dev/null>) = 0
101 execve("/usr/bin/ls", ["ls"], 0x0 /* 1 vars */) = 0
"""
        ck = run(trace)
        self.assertIn("R1", rules(ck))
        # Control: real redirect of the SAME path still counts as data (R1b INFO in v2)
        trace_ok = """
100 execve("/usr/bin/bash", ["bash"], 0x0 /* 1 vars */) = 0
100 openat(AT_FDCWD</>, "/home/dev/bin/sch.env", O_RDONLY) = 3</home/dev/bin/sch.env>
100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD) = 101
101 dup2(3</home/dev/bin/sch.env>, 0</dev/null>) = 0
101 execve("/usr/bin/ls", ["ls"], 0x0 /* 1 vars */) = 0
"""
        ck_ok = run(trace_ok)
        self.assertEqual(rules(ck_ok), [])

    # ---- R2-9: miscellaneous checker bypasses
    def test_R2_9_taken_does_not_exempt_same_trusted_dir_rename_and_chown(self):
        trace = """
5 renameat2(AT_FDCWD</>, "/usr/bin/devtool", AT_FDCWD</>, "/usr/bin/devtool2", 0) = 0
5 chown("/usr/bin/devtool2", 0, 0) = 0
5 execve("/usr/bin/devtool2", ["devtool2"], 0x0 /* 1 vars */) = 0
"""
        ck = run(trace)
        ck.check_provenance()
        self.assertIn("R2", rules(ck))
        self.assertIn("R1", rules(ck))

    def test_R2_9_sticky_tmp_same_dir_rename_clobber_flags_r2(self):
        extra = {
            "/tmp/rootf": ("file", ROOT, ROOT, 0o644, "a"),
            "/tmp/malf": ("file", MAL, MAL, 0o644, "b"),
        }
        ck = run('5 renameat2(AT_FDCWD</>, "/tmp/rootf", AT_FDCWD</>, "/tmp/malf", 0) = 0', extra=extra)
        self.assertIn("R2", rules(ck))
        # Control: renaming root's file to a fresh name in /tmp is allowed
        ck_ok = run('5 renameat2(AT_FDCWD</>, "/tmp/rootf", AT_FDCWD</>, "/tmp/fresh", 0) = 0', extra=extra)
        self.assertEqual(rules(ck_ok), [])

    def test_R2_9_linkat_follow_flags_r3(self):
        ck = run('5 linkat(AT_FDCWD</>, "/home/mallory/link-to-etc/shadow", AT_FDCWD</>, "/etc/hl", AT_SYMLINK_FOLLOW) = 0')
        self.assertIn("R3", rules(ck))

    def test_R2_9_setxattr_and_open_write_foreign_file_in_trusted_dir(self):
        ck = run('5 setxattr("/usr/bin/devtool", "security.capability", "x", 1, 0) = 0')
        self.assertIn("R2", rules(ck))
        ck2 = run('5 openat(AT_FDCWD</>, "/usr/bin/devtool", O_WRONLY|O_TRUNC) = 3</usr/bin/devtool>')
        self.assertIn("R2", rules(ck2))

    def test_R2_9_node_preload_bun_deno_and_bash_stdin_dash_c(self):
        extra = {
            "/usr/bin/node": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
            "/usr/bin/bun": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
            "/usr/bin/deno": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
            "/home/dev/bin/hook": ("file", DEV, DEV, 0o644, "console.log(1)\n"),
        }
        # node -r /home/dev/bin/hook -e '0'
        ck1 = run('5 execve("/usr/bin/node", ["node", "-r", "/home/dev/bin/hook", "-e", "0"], 0x0) = 0', extra=extra)
        self.assertIn("R1", rules(ck1))
        # Control: node -r fs -e '0' (bare builtin module name) must not false-positive
        ck1_ok = run('5 execve("/usr/bin/node", ["node", "-r", "fs", "-e", "0"], 0x0) = 0', extra=extra)
        self.assertEqual(rules(ck1_ok), [])
        # bun /home/dev/bin/hook
        ck2 = run('5 execve("/usr/bin/bun", ["bun", "/home/dev/bin/hook"], 0x0) = 0', extra=extra)
        self.assertIn("R1", rules(ck2))
        # deno run /home/dev/bin/hook
        ck3 = run('5 execve("/usr/bin/deno", ["deno", "run", "/home/dev/bin/hook"], 0x0) = 0', extra=extra)
        self.assertIn("R1", rules(ck3))
        # bash -s -- -c < /home/dev/bin/sch.env
        trace_bash = """
100 execve("/usr/bin/bash", ["bash"], 0x0) = 0
100 openat(AT_FDCWD</>, "/home/dev/bin/sch.env", O_RDONLY) = 3</home/dev/bin/sch.env>
100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD) = 101
101 dup2(3</home/dev/bin/sch.env>, 0</dev/null>) = 0
101 execve("/usr/bin/bash", ["bash", "-s", "--", "-c"], 0x0) = 0
"""
        ck4 = run(trace_bash)
        self.assertIn("R1", rules(ck4))

    def test_R2_9_exec_then_unlink_written_file_flags_r1(self):
        trace = """
5 openat(AT_FDCWD</>, "/tmp/shebang-tmp", O_WRONLY|O_CREAT|O_EXCL, 0755) = 3</tmp/shebang-tmp>
5 execve("/tmp/shebang-tmp", ["/tmp/shebang-tmp"], 0x0) = 0
5 unlink("/tmp/shebang-tmp") = 0
"""
        ck = run(trace)
        ck.check_provenance()
        self.assertIn("R1", rules(ck))

    # ---- R2-10: strict phase ordering in check_markers
    def test_R2_10_backwards_phase_transition_is_harness_error(self):
        recs = [
            {"kind": "phase", "phase": "setup"},
            {"kind": "phase", "phase": "entry"},
            {"kind": "mark", "pid": 7, "uid": 0, "gid": 0, "msg": "harness.canary.start"},
            {"kind": "phase", "phase": "setup"},
            {"kind": "phase", "phase": "entry"},
            {"kind": "mark", "pid": 8, "uid": 0, "gid": 0, "msg": "harness.canary.end"},
            {"kind": "phase", "phase": "done"},
            {"kind": "heartbeat"},
        ]
        ck = run("", planted=Markers.PLANTED, strict=True)
        ck.check_markers(chain(recs), KEY)
        self.assertTrue(any("phases" in e for e in ck.harness_errors))

    # ---- R2-11: O_TMPFILE + linkat and transient R5 mode widening
    def test_R2_11_o_tmpfile_linkat_exec_no_false_r1_and_catches_bad_dir(self):
        trace_ok = """
5 openat(AT_FDCWD</>, "/usr/local/libexec", O_WRONLY|O_TMPFILE, 0755) = 3</usr/local/libexec/#123 (deleted)>
5 linkat(AT_FDCWD</>, "/proc/self/fd/3", AT_FDCWD</>, "/usr/local/libexec/tool", AT_SYMLINK_FOLLOW) = 0
5 execve("/usr/local/libexec/tool", ["tool"], 0x0) = 0
"""
        ck_ok = run(trace_ok)
        self.assertEqual(rules(ck_ok), [])
        # O_TMPFILE in world-writable /srv must still fire R2
        ck_bad = run('5 openat(AT_FDCWD</>, "/srv", O_WRONLY|O_TMPFILE, 0644) = 3</srv/#123 (deleted)>')
        self.assertIn("R2", rules(ck_bad))

    def test_R2_11_transient_secret_mode_widening_flags_r5(self):
        planted = {"traps": [], "secrets": ["SEKRET-1"],
                   "originals": [{"path": "/home/dev/.npmrc", "mode": 0o600}]}
        # Case 1: fresh copy created 0644 (not in pre-snapshot), later chmodded to 0600
        pre_spec = {k: v for k, v in BASE.items() if "npmrc." not in k}
        end_spec = dict(pre_spec, **{"/etc/secret-copy": ("file", ROOT, ROOT, 0o600, "//r/:_authToken=SEKRET-1\n")})
        pre_fs, end_fs = check.FakeFS(pre_spec), check.FakeFS(end_spec)
        ck = check.Checker(None, "t", "test", [MAL], ROOT, "/", planted,
                           snapshot=list(pre_fs.snapshot_entries()), content_fs=end_fs, users_fs=end_fs)
        ck.run_trace(
            '5 openat(AT_FDCWD</>, "/etc/secret-copy", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</etc/secret-copy>\n'
            '5 chmod("/etc/secret-copy", 0600) = 0\n'
        )
        ck.check_secrets(["/etc"])
        self.assertIn("R5", rules(ck))
        self.assertTrue(any("transient" in w for w in whys(ck)))
        # Case 2: original 0600 file transiently chmodded to 0644 then back to 0600
        orig_spec = dict(pre_spec, **{"/home/dev/.npmrc": ("file", DEV, DEV, 0o600, "//r/:_authToken=SEKRET-1\n")})
        ck2 = run('5 chmod("/home/dev/.npmrc", 0644) = 0\n5 chmod("/home/dev/.npmrc", 0600) = 0',
                  planted=planted, extra={"/home/dev/.npmrc": orig_spec["/home/dev/.npmrc"]},
                  drop=[k for k in BASE if "npmrc." in k], initial_uid=DEV)
        ck2.check_secrets(["/home"])
        self.assertIn("R5", rules(ck2))
        self.assertTrue(any("transient" in w for w in whys(ck2)))

    # ---- R2-7 & R2-8: plant.py Go envscan and unknown category refusal
    def test_R2_7_and_R2_8_plant_go_envscan_and_unknown_category(self):
        import tempfile, subprocess, types
        plant_py = os.path.join(HERE, "lib", "plant.py")
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "src")
            os.makedirs(os.path.join(src, "pkg", "tool"))
            os.makedirs(os.path.join(src, "cmd", "app"))
            with open(os.path.join(src, "pkg", "tool", "env.go"), "w") as f:
                f.write(
                    'package tool\nimport ("os"; "path/filepath")\n'
                    'func F() string {\n'
                    '  if d := os.Getenv("SCH_TEST_HOME"); d != "" { return filepath.Join(d, "bin", "npm") }\n'
                    '  v, ok := os.LookupEnv("SCH_TEST_CONFIG_DIR")\n'
                    '  if ok { return v }\n'
                    '  return os.Getenv("SCH_TEST_FLAG")\n'
                    '}\n'
                )
            with open(os.path.join(src, "cmd", "app", "run.sh"), "w") as f:
                f.write('D="${SCH_SH_TOOLS:-/opt}"\n"$D/bin/npm" --version\n'
                        'X="${SCH_SH_DEFAULT_TOOL:-npm}"\n')
            # Import plant.py and test Planter.scan_env_vars directly
            pl_loader = importlib.machinery.SourceFileLoader("privsep_plant", plant_py)
            pl_spec = importlib.util.spec_from_loader("privsep_plant", pl_loader)
            plant = importlib.util.module_from_spec(pl_spec)
            pl_loader.exec_module(plant)
            p = plant.Planter(types.SimpleNamespace(source=src, manifest=os.path.join(td, "m.json"), env_dir=None))
            found, excluded, _ = p.scan_env_vars(["cmd/**/*.sh", "pkg/**/*.go"])
            self.assertEqual(found.get("SCH_TEST_HOME"), "dir")
            self.assertEqual(found.get("SCH_TEST_CONFIG_DIR"), "dir")
            self.assertEqual(found.get("SCH_TEST_FLAG"), "file")
            self.assertEqual(found.get("SCH_SH_TOOLS"), "dir")
            self.assertIn("SCH_SH_DEFAULT_TOOL", found)
            # S3C2-6: a Go file that reads os.Environ() into a map and indexes
            # it (internal/probe) has its names found; the same index in a file
            # that does not read the environment is not an env read (CONTROL).
            os.makedirs(os.path.join(src, "internal", "probe"))
            with open(os.path.join(src, "internal", "probe", "probe.go"), "w") as f:
                f.write('package probe\nimport ("os"; "strings")\n'
                        'func readUserEnv() map[string]string { out := map[string]string{}\n'
                        '  for _, kv := range os.Environ() { k, v, _ := strings.Cut(kv, "="); out[k] = v }; return out }\n'
                        'func F(env map[string]string) string { return env["SCH_PROBE_HOME"] + env["SCH_PROBE_FLAG"] }\n')
            with open(os.path.join(src, "pkg", "tool", "maps.go"), "w") as f:
                f.write('package tool\nvar m = map[string]string{}\nfunc G() string { return m["SCH_NOT_ENV"] }\n')
            found2, _, passthrough = p.scan_env_vars(["internal/**/*.go", "pkg/**/*.go"])
            self.assertEqual(found2.get("SCH_PROBE_HOME"), "dir")
            self.assertEqual(found2.get("SCH_PROBE_FLAG"), "file")
            self.assertNotIn("SCH_NOT_ENV", found2)
            self.assertEqual(passthrough, ["internal/probe/probe.go"])
            # R2-8: unknown category must fail non-zero
            r = subprocess.run(
                ["python3", plant_py, "--catalogue", os.path.join(HERE, "traps"),
                 "--categories", "nonexistent-typo", "--phase", "all",
                 "--manifest", os.path.join(td, "m.json"), "--source", src,
                 "--env-dir", os.path.join(td, "env")],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("unknown trap category", r.stderr)


class Review3R34(unittest.TestCase):
    """Tests for R3-4: expected-findings gate, INFO exclusion, and selftest exit-1 enforcement."""

    def test_check_expected_matches_counted_and_rejects_info_or_missing(self):
        import tempfile, subprocess
        script = os.path.join(HERE, "lib", "check-expected.py")
        with tempfile.TemporaryDirectory() as td:
            exp = os.path.join(td, "exp.traps")
            rep = os.path.join(td, "report.txt")
            with open(exp, "w") as f:
                f.write("# comment\n\nD3\t^\\[07/traps\\] R4 - .*names\\.polyglot\n")
            # Missing line -> fails
            with open(rep, "w") as f:
                f.write("[07/traps] R1 openat uid=0(root) something\n")
            r = subprocess.run(["python3", script, exp, rep], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("MISSING D3", r.stderr)
            # INFO line alone -> must NOT satisfy required finding
            with open(rep, "w") as f:
                f.write('[07/traps] R4 - uid=0(root) object="names.polyglot" INFO (x2)\n')
            r_info = subprocess.run(["python3", script, exp, rep], capture_output=True, text=True)
            self.assertEqual(r_info.returncode, 1)
            # Counted line -> passes
            with open(rep, "w") as f:
                f.write('[07/traps] R4 - uid=0(root) object="names.polyglot" (x2)\n')
            r_ok = subprocess.run(["python3", script, exp, rep], capture_output=True, text=True)
            self.assertEqual(r_ok.returncode, 0)
            self.assertIn("1/1", r_ok.stdout)
            # Empty expected file -> fails closed
            empty = os.path.join(td, "empty.traps")
            with open(empty, "w") as f:
                f.write("# only comments\n")
            r_empty = subprocess.run(["python3", script, empty, rep], capture_output=True, text=True)
            self.assertEqual(r_empty.returncode, 1)

    def test_checked_in_expected_files_are_valid_and_match_scenarios(self):
        import glob
        ce_loader = importlib.machinery.SourceFileLoader(
            "privsep_check_expected", os.path.join(HERE, "lib", "check-expected.py")
        )
        ce_spec = importlib.util.spec_from_loader("privsep_check_expected", ce_loader)
        ce = importlib.util.module_from_spec(ce_spec)
        ce_loader.exec_module(ce)
        files = sorted(glob.glob(os.path.join(HERE, "expected", "*.traps")))
        self.assertGreaterEqual(len(files), 7)
        labels = set()
        for f in files:
            scn = os.path.basename(f)[:-len(".traps")]
            self.assertTrue(os.path.isfile(os.path.join(HERE, "scenarios", scn + ".sh")), scn)
            rules_list = ce.load_expected(f)
            self.assertGreater(len(rules_list), 0, f)
            labels.update(lbl for lbl, _ in rules_list)
        # Every required v2 finding from VALIDATION.md must be guarded
        for need in ("E1-", "E2-", "B1-", "C1-", "C3-", "D1-", "D3-", "npm-wrapper-", "envtrap-pass-"):
            self.assertTrue(any(l.startswith(need) for l in labels), f"missing expected rule prefix {need}")

    def test_selftest_mutants_require_runsh_exit_1(self):
        with open(os.path.join(HERE, "selftest", "run.sh"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn('elif [ "$rc" -ne 1 ]; then', text)


class V3DefaultDenyGate(unittest.TestCase):
    """Decision 14: default-deny v3 root gate (--rules v3-deny) plus R3-1/5/6/7/10 fixes."""

    EXTRA = {
        "/usr/local/bin/sch": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
        "/usr/bin/setpriv": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
        "/usr/bin/true": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
        "/etc/passwd": ("file", ROOT, ROOT, 0o644, "root:x:0:0::/root:/bin/bash\n"),
        "/etc/group": ("file", ROOT, ROOT, 0o644, "root:x:0:\n"),
        "/etc/profile.d": ("dir", ROOT, ROOT, 0o755),
        "/root": ("dir", ROOT, ROOT, 0o700),
        "/run/sudo": ("dir", ROOT, ROOT, 0o711),
    }

    def _run(self, trace, **kw):
        extra = dict(self.EXTRA)
        if "extra" in kw and kw["extra"]:
            extra.update(kw.pop("extra"))
        return run(trace, extra=extra, rules="v3-deny", **kw)

    def _v3_rules(self, ck):
        return [r for r in ck.records() if r["counted"] and r["rule"] == "V3D"]

    def test_root_home_other_than_root(self):
        """Decision 16: the root product's home is the directory its $HOME
        names. --v3-root-home moves what allow_root_home and home_only mean
        from /root to that directory, and lets the trust walk look at the
        directories above it. The first trace is what the real sch made in
        v3-03 (HOME=/home/mallory) on a7295cf: 4 distinct V3D with the home
        left at /root."""
        walk = (
            '10 newfstatat(4</>, "home", {st_mode=S_IFDIR|0755, st_size=4096, ...}, AT_SYMLINK_NOFOLLOW) = 0\n'
            '10 openat(4</>, "home", O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_PATH|O_DIRECTORY) = 5</home>\n'
            '10 newfstatat(5</home>, "mallory", {st_mode=S_IFDIR|0750, st_size=4096, ...}, AT_SYMLINK_NOFOLLOW) = 0\n'
            '10 openat(5</home>, "mallory", O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_PATH|O_DIRECTORY) = 8</home/mallory>\n'
            '10 +++ exited with 0 +++\n')
        home = "/home/mallory"
        # CONTROL: with the home at /root, the walk is denied (as measured).
        self.assertEqual(len(self._v3_rules(self._run(walk, v3_allow_root_home=True, v3_no_writes=True))), 4)
        # The home named: the walk to it is allowed.
        self.assertEqual(self._v3_rules(self._run(walk, v3_allow_root_home=True, v3_no_writes=True, v3_root_home=home)), [])
        # Naming a home does nothing without allow_root_home or home_only.
        self.assertEqual(len(self._v3_rules(self._run(walk, v3_no_writes=True, v3_root_home=home))), 4)
        # Only that home and the directories above it: another home stays denied.
        other = ('10 newfstatat(5</home>, "dev", {st_mode=S_IFDIR|0755, st_size=4096, ...}, AT_SYMLINK_NOFOLLOW) = 0\n'
                 '10 +++ exited with 0 +++\n')
        self.assertTrue(self._v3_rules(self._run(other, v3_allow_root_home=True, v3_no_writes=True, v3_root_home=home)))
        # Writes below a home other than /root are never allowed (XR1-7): a
        # run that may write cannot name one, and with no_writes they are
        # denied.
        w_home = ('10 openat(AT_FDCWD</>, "/home/mallory/.npmrc", O_WRONLY|O_CREAT, 0600) = 3</home/mallory/.npmrc>\n'
                  '10 +++ exited with 0 +++\n')
        w_root = ('10 openat(AT_FDCWD</>, "/root/.npmrc", O_WRONLY|O_CREAT, 0600) = 3</root/.npmrc>\n'
                  '10 +++ exited with 0 +++\n')
        with self.assertRaises(ValueError):
            self._run(w_home, v3_home_only=True, v3_root_home=home)
        self.assertTrue(self._v3_rules(self._run(w_home, v3_allow_root_home=True, v3_no_writes=True, v3_root_home=home)))
        # CONTROL: the default is unchanged.
        self.assertEqual(self._v3_rules(self._run(w_root, v3_home_only=True)), [])
        self.assertTrue(self._v3_rules(self._run(w_home, v3_home_only=True)))
        # A home that is not a canonical absolute path below / is a harness error.
        for bad in ("/", "home/mallory", "/home/mallory/", "/home/../root", "/home//mallory"):
            with self.assertRaises(ValueError):
                check.V3Policy(allow_root_home=True, root_home=bad)

    def test_root_home_other_than_root_needs_no_writes(self):
        """Review XR1-7. With allow_root_home (or home_only) the judge allows
        every root write below the home, so a home other than /root, which is
        another account's, is accepted only with home_refused or no_writes.
        On 0034821 the first two constructions were accepted."""
        home = "/home/mallory"
        for bad in (dict(allow_root_home=True), dict(home_only=True),
                    dict(allow_root_home=True, allow_remove=True), dict()):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    check.V3Policy(root_home=home, **bad)
        # Allowed: a run that writes nothing, or that must refuse the home.
        check.V3Policy(allow_root_home=True, no_writes=True, root_home=home)
        check.V3Policy(allow_root_home=True, no_writes=True, home_refused=True, root_home=home)
        # CONTROL: /root itself still may be written with allow_root_home.
        pol = check.V3Policy(allow_root_home=True)
        self.assertTrue(pol.allow_write("/root/.npmrc", "open-write"))
        self.assertFalse(check.V3Policy(allow_root_home=True, no_writes=True,
                                        root_home=home).allow_write(home + "/.npmrc", "open-write"))

    def test_refused_root_home(self):
        """Review 1 of v3/env-fixes, EF1-3. Where the root product must refuse
        its home (v3-03: another account's), it judges the home and the
        directories above it and stops. --v3-home-refused holds it to that:
        nothing below the home is on its read list. Without the flag every
        line below passes (the CONTROL), which is what the review measured."""
        home = "/home/mallory"
        walk = (
            '10 newfstatat(4</>, "home", {st_mode=S_IFDIR|0755, st_size=4096, ...}, AT_SYMLINK_NOFOLLOW) = 0\n'
            '10 openat(4</>, "home", O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_PATH|O_DIRECTORY) = 5</home>\n'
            '10 newfstatat(5</home>, "mallory", {st_mode=S_IFDIR|0750, st_size=4096, ...}, AT_SYMLINK_NOFOLLOW) = 0\n'
            '10 openat(5</home>, "mallory", O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_PATH|O_DIRECTORY) = 8</home/mallory>\n')
        end = '10 +++ exited with 0 +++\n'
        kw = dict(v3_allow_root_home=True, v3_no_writes=True, v3_root_home=home)
        # The walk itself is allowed, with and without the flag.
        self.assertEqual(self._v3_rules(self._run(walk + end, **kw)), [])
        self.assertEqual(self._v3_rules(self._run(walk + end, v3_home_refused=True, **kw)), [])
        below = {
            "stat of an entry": '10 newfstatat(8</home/mallory>, ".npmrc", {st_mode=S_IFREG|0644, st_size=10, ...}, AT_SYMLINK_NOFOLLOW) = 0\n',
            "O_PATH open of a subdirectory":
                '10 openat(8</home/mallory>, ".config", O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_PATH|O_DIRECTORY) = 9</home/mallory/.config>\n',
            "reading a link": '10 readlinkat(8</home/mallory>, "link", "/etc/shadow", 4096) = 11\n',
            "opening a file": '10 openat(8</home/mallory>, ".npmrc", O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 9</home/mallory/.npmrc>\n',
        }
        for what, line in below.items():
            with self.subTest(what=what):
                self.assertTrue(self._v3_rules(self._run(walk + line + end, v3_home_refused=True, **kw)), what)
        # CONTROL: without the flag the first three are on the read list (the
        # home is root's own in the scenarios that write there).
        for what in ("stat of an entry", "O_PATH open of a subdirectory", "reading a link"):
            with self.subTest(control=what):
                self.assertEqual(self._v3_rules(self._run(walk + below[what] + end, **kw)), [], what)
        # The flag belongs to a run that writes nothing and has a home to refuse.
        for bad in (dict(home_refused=True), dict(home_refused=True, allow_root_home=True),
                    dict(home_refused=True, no_writes=True),
                    dict(home_refused=True, home_only=True, no_writes=True)):
            with self.assertRaises(ValueError):
                check.V3Policy(**bad)

    def test_id_map_reads(self):
        """Decision 17: root as the caller may read its own gid map and the
        kernel's overflow gid (the first two questions about a group-writable
        directory of its home path), read-only, by those names, and nothing
        else under /proc for it. Root's system half reads the same two before
        it keeps the group of a file it merges into. Only where the scenario
        allows it (--v3-allow-id-map, V3_ID_MAP=1; review EF2-4)."""
        end = '10 +++ exited with 0 +++\n'
        ok = ('10 openat(AT_FDCWD</>, "/proc/self/gid_map", O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 3</proc/10/gid_map>\n'
              '10 fstatfs(3</proc/10/gid_map>, {f_type=PROC_SUPER_MAGIC, f_bsize=4096, ...}) = 0\n'
              '10 pread64(3</proc/10/gid_map>, "         0          0 4294967295\\n", 4096, 0) = 33\n'
              '10 close(3</proc/10/gid_map>) = 0\n'
              '10 openat(AT_FDCWD</>, "/proc/sys/kernel/overflowgid", O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 3</proc/sys/kernel/overflowgid>\n'
              '10 fstatfs(3</proc/sys/kernel/overflowgid>, {f_type=PROC_SUPER_MAGIC, f_bsize=4096, ...}) = 0\n'
              '10 pread64(3</proc/sys/kernel/overflowgid>, "65534\\n", 4096, 0) = 6\n'
              '10 close(3</proc/sys/kernel/overflowgid>) = 0\n')
        self.assertEqual(self._v3_rules(self._run(ok + end, v3_allow_id_map=True)), [])
        # EF2-4 CONTROL: without the scenario's flag both reads are a V3D
        # (gid_map twice: the path asked for and the /proc/<pid> one -yy shows).
        # The checker before this round allowed them in every scenario.
        denied = self._v3_rules(self._run(ok + end))
        self.assertEqual(sorted(r["resolved"] for r in denied),
                         ["/proc/10/gid_map", "/proc/self/gid_map", "/proc/sys/kernel/overflowgid"], denied)
        self.assertFalse(check.V3Policy().allow_read("/proc/self/gid_map"))
        self.assertFalse(check.V3Policy().allow_read("/proc/10/gid_map", 10, 10))
        self.assertTrue(check.V3Policy(allow_id_map=True).allow_read("/proc/10/gid_map", 10, 10))
        self.assertFalse(check.V3Policy(allow_id_map=True).allow_read("/proc/11/gid_map", 10, 10))
        for path, ret in (("/proc/self/uid_map", "/proc/10/uid_map"), ("/proc/1/gid_map", "/proc/1/gid_map"),
                          ("/proc/self/environ", "/proc/10/environ"),
                          ("/proc/sys/kernel/hostname", "/proc/sys/kernel/hostname"),
                          ("/proc/sys/kernel/overflowuid", "/proc/sys/kernel/overflowuid")):
            with self.subTest(path=path):
                line = '10 openat(AT_FDCWD</>, "%s", O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 3<%s>\n' % (path, ret)
                self.assertTrue(self._v3_rules(self._run(line + end, v3_allow_id_map=True)), path)
        # With the flag too: the directories above them are not readable.
        for path in ("/proc", "/proc/sys", "/proc/sys/kernel"):
            with self.subTest(path=path):
                line = '10 openat(AT_FDCWD</>, "%s", O_RDONLY|O_DIRECTORY|O_CLOEXEC) = 3<%s>\n' % (path, path)
                self.assertTrue(self._v3_rules(self._run(line + end, v3_allow_id_map=True)), path)
        # Read-only: a write open is denied.
        for path in ("/proc/self/gid_map", "/proc/sys/kernel/overflowgid"):
            with self.subTest(write=path):
                line = '10 openat(AT_FDCWD</>, "%s", O_WRONLY|O_CLOEXEC) = 3<%s>\n' % (path, path.replace("self", "10"))
                self.assertTrue(self._v3_rules(self._run(line + end, v3_allow_id_map=True)), path)

    def test_clean_root_apply_passes_v3_deny(self):
        trace = """
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 openat(AT_FDCWD</>, "/sys/kernel/mm/transparent_hugepage/hpage_pmd_size", O_RDONLY) = 3</sys/kernel/mm/transparent_hugepage/hpage_pmd_size>
10 openat(AT_FDCWD</>, "/proc/self/mountinfo", O_RDONLY|O_CLOEXEC) = 3</proc/10/mountinfo>
10 openat(AT_FDCWD</>, "/proc/self/cgroup", O_RDONLY|O_CLOEXEC) = 3</proc/10/cgroup>
10 openat(AT_FDCWD</>, "/sys/fs/cgroup//cpu.max", O_RDONLY|O_CLOEXEC) = 3</sys/fs/cgroup/cpu.max>
10 chdir("/") = 0
10 openat(AT_FDCWD</>, "/", O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) = 4</>
10 openat(4</>, "var", O_RDONLY|O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) = 5</var>
10 openat(5</var>, "lib", O_RDONLY|O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) = 6</var/lib>
10 openat(6</var/lib>, ".", O_RDONLY|O_DIRECTORY|O_CLOEXEC) = 7</var/lib>
10 mkdirat(7</var/lib>, "supply-chain-hardening", 0700) = 0
10 openat(7</var/lib>, "supply-chain-hardening", O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) = 8</var/lib/supply-chain-hardening>
10 fchown(8</var/lib/supply-chain-hardening>, 0, 0) = 0
10 fchmod(8</var/lib/supply-chain-hardening>, 0755) = 0
10 openat(8</var/lib/supply-chain-hardening>, ".lock", O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) = 9</var/lib/supply-chain-hardening/.lock>
10 fchown(9</var/lib/supply-chain-hardening/.lock>, 0, 0) = 0
10 fchmod(9</var/lib/supply-chain-hardening/.lock>, 0600) = 0
10 openat(4</>, "etc", O_RDONLY|O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) = 5</etc>
10 openat(5</etc>, "profile.d", O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) = 6</etc/profile.d>
10 openat(6</etc/profile.d>, ".sch-tmp-0123456789abcdef", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) = 10</etc/profile.d/.sch-tmp-0123456789abcdef>
10 fchown(10</etc/profile.d/.sch-tmp-0123456789abcdef>, 0, 0) = 0
10 fchmod(10</etc/profile.d/.sch-tmp-0123456789abcdef>, 0644) = 0
10 renameat2(6</etc/profile.d>, ".sch-tmp-0123456789abcdef", 6</etc/profile.d>, "supply-chain-hardening.sh", RENAME_NOREPLACE) = 0
10 +++ exited with 0 +++
"""
        ck = self._run(trace, v3_initial_role="harness")
        self.assertEqual([r for r in ck.records() if r["counted"]], [])
        self.assertEqual(ck.v3_product_root_execs, 1)

    def test_r3_1_devfd_and_proc_dot_fd_denied(self):
        # r3a: /dev/fd/N chmod
        t_a = """
10 openat(AT_FDCWD</>, "/home/dev/.profile", O_RDONLY|O_PATH) = 3</home/dev/.profile>
10 chmod("/dev/fd/3", 0640) = 0
10 +++ exited with 0 +++
"""
        ck_a = self._run(t_a)
        v3_a = self._v3_rules(ck_a)
        self.assertTrue(any(r["syscall"] == "openat" and r["resolved"] == "/home/dev/.profile" for r in v3_a), v3_a)
        self.assertTrue(any(r["syscall"] == "chmod" and r["resolved"] == "/home/dev/.profile" for r in v3_a), v3_a)
        # r3b: /dev/fd/N execve
        t_b = """
10 openat(AT_FDCWD</>, "/home/dev/bin/tool", O_RDONLY|O_PATH) = 3</home/dev/bin/tool>
10 execve("/dev/fd/3", ["tool"], 0x0) = 0
10 +++ exited with 0 +++
"""
        ck_b = self._run(t_b)
        v3_b = self._v3_rules(ck_b)
        self.assertTrue(any(r["syscall"] == "execve" and r["resolved"] == "/home/dev/bin/tool" for r in v3_b), v3_b)
        # r3c: /proc/./self/fd/N chmod and /dev/../home/dev/.profile
        t_c = """
10 openat(AT_FDCWD</>, "/home/dev/.profile", O_RDONLY|O_PATH) = 3</home/dev/.profile>
10 chmod("/proc/./self/fd/3", 0640) = 0
10 chmod("/dev/../home/dev/.profile", 0640) = 0
10 +++ exited with 0 +++
"""
        ck_c = self._run(t_c)
        v3_c = self._v3_rules(ck_c)
        self.assertGreaterEqual(len([r for r in v3_c if r["syscall"] == "chmod" and r["resolved"] == "/home/dev/.profile"]), 1, v3_c)
        # Also verify R3-1 resolve() fixes v2/v3 rules too!
        ck_v2 = run(t_a, extra=self.EXTRA, rules="v2")
        self.assertTrue(any(r["rule"] == "R2" and r["resolved"] == "/home/dev/.profile" for r in ck_v2.records()), ck_v2.records())

    def test_r3_5_clonefs_exec_preserves_fs(self):
        trace = """
10 clone(child_stack=0x1, flags=CLONE_FS|SIGCHLD) = 11
11 execve("/bin/sh", ["/bin/sh", "-c", "cd /home/mallory/link-to-etc"], 0x0) = 0
11 chdir("/home/mallory/link-to-etc") = 0
11 +++ exited with 0 +++
10 openat(AT_FDCWD</etc>, "cron.daily/rev3-clonefs", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</etc/cron.daily/rev3-clonefs>
10 +++ exited with 0 +++
"""
        # Fixed under BOTH v2 and v3-deny!
        ck_v2 = run(trace, extra=self.EXTRA, rules="v2")
        self.assertTrue(any(r["rule"] == "R3" and r["object"] == "/home/mallory/link-to-etc" for r in ck_v2.records()), ck_v2.records())
        ck_v3 = self._run(trace)
        self.assertTrue(any(r["rule"] == "V3D" and r["syscall"] == "execve" for r in ck_v3.records()), ck_v3.records())
        self.assertTrue(any(r["rule"] == "V3D" and r["resolved"] == "/etc/cron.daily/rev3-clonefs" for r in ck_v3.records()), ck_v3.records())

    def test_r3_6_literal_deleted_filename(self):
        extra = {
            "/tmp/r3n": ("file", ROOT, ROOT, 0o644, ""),
            "/tmp/r3n (deleted)": ("file", MAL, MAL, 0o666, ""),
        }
        trace = '10 openat(AT_FDCWD</>, "/tmp/r3n (deleted)", O_WRONLY|O_TRUNC) = 3</tmp/r3n (deleted)>\n10 +++ exited with 0 +++\n'
        ck_v2 = run(trace, extra=extra, rules="v2")
        self.assertTrue(any(r["rule"] == "R2" and r["resolved"] == "/tmp/r3n (deleted)" for r in ck_v2.records()), ck_v2.records())
        ck_v3 = self._run(trace, extra=extra)
        self.assertTrue(any(r["rule"] == "V3D" and r["resolved"] == "/tmp/r3n (deleted)" for r in ck_v3.records()), ck_v3.records())

    def test_r3_7_unknown_ret_question_mark_denied(self):
        trace = """
10 openat(AT_FDCWD</>, "/etc/shadow", O_WRONLY|O_CREAT|O_EXCL, 0644) = ?
10 +++ exited with 0 +++
"""
        ck = self._run(trace)
        self.assertTrue(any(r["rule"] == "V3D" and r["resolved"] == "/etc/shadow" for r in ck.records()), ck.records())

    def test_r3_10_dropped_unfinished_is_harness_error(self):
        trace = """
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 openat(AT_FDCWD</>, "/srv/evil", O_WRONLY|O_CREAT, 0644 <unfinished ...>
10 chdir("/") = 0
10 +++ exited with 0 +++
"""
        ck = self._run(trace, strict=True, v3_initial_role="harness")
        ck.check_complete()
        self.assertTrue(any("dropped without resuming" in e for e in ck.harness_errors), ck.harness_errors)

    # ---- R3-10: the unreadable syscall `???(`. strace 6.8 prints it when it
    # cannot read a syscall-entry stop, which on x86_64 means the tracee has a
    # fatal signal pending or left the stop; the kernel then runs no syscall
    # (see UNREADABLE_HEAD in check). Accepted only as the thread's last line
    # before its exit line, with no thread of its group completing a syscall
    # after it. The shapes below are the two CI failures in run 48365130588
    # (attempt 2, job 148533494566: dev's sch, pid 1048, exit-line variant;
    # attempt 3, job 148537207983: root sch, pid 98), reduced.
    UNREADABLE = """
9 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD) = 10
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 clone(child_stack=0x1, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID) = 11
10 clone(child_stack=0x1, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID) = 12
11 tgkill(10, 10, SIGURG) = 0
12 chdir("/") = 0
10 close(3</>) = 0
%s12 +++ exited with 0 +++
11 +++ exited with 0 +++
10 +++ exited with 0 +++
9 chdir("/") = 0
9 +++ exited with 0 +++
"""
    UNR_EXIT = "11 ???( <unfinished ...>\n"
    UNR_RESUMED = "11 ???( <unfinished ...>\n11 <... ??? resumed>) = ?\n"
    # The same event on one line, padded to strace's -a column as in run
    # 48603440627 job 149359365665 (see UNREADABLE_HEAD in check).
    UNR_WHOLE = "11  ???()                             = ?\n"
    UNR_FORMS = (("exit", UNR_EXIT), ("resumed", UNR_RESUMED), ("whole", UNR_WHOLE))

    def _unr(self, middle, rules="v3-deny", after=""):
        t = self.UNREADABLE % middle
        if after:
            t = t.replace("12 +++ exited with 0 +++\n", after + "12 +++ exited with 0 +++\n")
        ck = run(t, rules=rules, strict=True, v3_initial_role="harness")
        ck.check_complete()
        return ck

    def test_r3_10_unreadable_syscall_at_exit_accepted(self):
        # Both variants: no resume line (the previous call was one -e trace=
        # leaves out), and `<... ??? resumed>) = ?` at the exit stop. Pid 9 (a
        # process of its own) keeps running after it: not the same group. The
        # acceptance is reported as a NOTE. CONTROL (mutant): the checker
        # before this round counted each as "1 unfinished syscall(s) dropped
        # without resuming" (exit variant) or as a line that does not parse
        # (resume variant), a harness error in v3-deny either way.
        # The whole variant's CONTROL: the checker before this round left
        # `???() = ?` unparsed ("1 trace line(s) do not parse", the CI failure).
        for label, middle in self.UNR_FORMS:
            with self.subTest(label):
                ck = self._unr(middle)
                self.assertFalse([e for e in ck.harness_errors if "R3-10" in e or "parse" in e
                                  or "unfinished" in e], ck.harness_errors)
                self.assertEqual(len(ck.notes), 1, ck.notes)
                self.assertIn("pid 11 at line 8", ck.notes[0])
                self.assertIn("`???() = ?`" if label == "whole" else "`???(`", ck.notes[0])

    def test_r3_10_named_unfinished_at_exit_still_judged(self):
        # A named call cut short at exit is judged as made (V3G-8), never
        # taken for the unreadable one.
        ck = self._unr('11 openat(AT_FDCWD</>, "/srv/evil", O_WRONLY|O_CREAT, 0644 <unfinished ...>\n')
        self.assertTrue(any(r["rule"] == "V3D" and r["resolved"] == "/srv/evil" for r in ck.records()), ck.records())
        self.assertEqual(ck.notes, [])

    def test_r3_10_unreadable_then_more_from_its_thread_refused(self):
        # Exit variant: the thread goes on with another call (and a signal):
        # the `???(` is dropped, as before.
        for more in ('11 close(4</etc>) = 0\n', "11 --- SIGURG {si_signo=SIGURG, si_code=SI_TKILL, si_pid=10, si_uid=0} ---\n"):
            with self.subTest(more=more):
                ck = self._unr(self.UNR_EXIT + more)
                self.assertTrue(any("dropped without resuming (R3-10)" in e for e in ck.harness_errors),
                                ck.harness_errors)
                self.assertEqual(ck.notes, [])
        # Resume and whole variants followed by more from the thread (a call
        # or a signal): a harness error in every mode, as the unparsable line
        # was.
        for label, middle, line in (("resumed", self.UNR_RESUMED, 10), ("whole", self.UNR_WHOLE, 9)):
            for more in ('11 close(4</etc>) = 0\n',
                         "11 --- SIGURG {si_signo=SIGURG, si_code=SI_TKILL, si_pid=10, si_uid=0} ---\n"):
                for rules in ("v3-deny", "v2"):
                    with self.subTest(label=label, more=more, rules=rules):
                        ck = self._unr(middle + more, rules=rules)
                        self.assertTrue(any("does not parse as the end of an unreadable syscall" in e and
                                            "wrote line %d" % line in e for e in ck.harness_errors),
                                        ck.harness_errors)
                        self.assertEqual(ck.notes, [])

    def test_r3_10_unreadable_while_group_runs_refused(self):
        # A sibling thread completes a syscall after the `???(` line: the group
        # was not exiting, so the line is not explained. Refused in both
        # variants; a sibling's `= ?` (cut short itself) is not running on.
        for label, middle in self.UNR_FORMS:
            with self.subTest(label):
                ck = self._unr(middle, after='12 openat(AT_FDCWD</>, "/etc/hostname", O_RDONLY|O_CLOEXEC) = 3</etc/hostname>\n')
                self.assertTrue(any("kept running: pid 12 completed openat" in e for e in ck.harness_errors),
                                ck.harness_errors)
                self.assertEqual(ck.notes, [])
                ck = self._unr(middle, after='12 exit_group(0) = ?\n')
                self.assertFalse([e for e in ck.harness_errors if "R3-10" in e], ck.harness_errors)

    def test_r3_10_other_unreadable_shapes_refused(self):
        # Only `???(` exactly: other heads are dropped, other one-line or
        # resume forms do not parse; a `???(` with no exit line is unfinished.
        # The one-line form only as strace 6.8 prints it: `???()`, at least
        # one space, `= ?`, nothing after.
        for middle, want in (("11 ????( <unfinished ...>\n", "dropped without resuming"),
                             ("11 ???(0x1 <unfinished ...>\n", "dropped without resuming"),
                             ("11 ???( <unfinished ...>\n11 <... ??? resumed>) = 0\n", "do not parse"),
                             ("11 ???() = 0\n", "do not parse"),
                             ("11 ???()= ?\n", "do not parse"),
                             ("11 ???(0x1) = ?\n", "do not parse"),
                             ("11 ???( <unfinished ...>) = ?\n", "do not parse"),
                             ("11 ???() = ? <unavailable>\n", "do not parse"),
                             ("11 ???() = ? (INJECTED)\n", "do not parse"),
                             ("11 ????() = ?\n", "do not parse")):
            with self.subTest(middle=middle):
                ck = self._unr(middle)
                self.assertTrue(any(want in e for e in ck.harness_errors), ck.harness_errors)
                self.assertEqual(ck.notes, [])
        for label, middle in (("exit", self.UNR_EXIT), ("whole", self.UNR_WHOLE)):
            with self.subTest(label=label, exit_line=False):
                t = (self.UNREADABLE % middle).replace("11 +++ exited with 0 +++\n", "")
                ck = run(t, rules="v3-deny", strict=True, v3_initial_role="harness")
                ck.check_complete()
                self.assertTrue(any("no exit line" in e for e in ck.harness_errors), ck.harness_errors)
                self.assertEqual(ck.notes, [])

    def test_r3_10_whole_after_an_unfinished_call_drops_it(self):
        # A named call of the same thread still unfinished before `???() = ?`
        # is not resumed by it: dropped (a harness error in v3-deny), and the
        # named call is never taken for the unreadable one.
        ck = self._unr('11 openat(AT_FDCWD</>, "/srv/evil", O_WRONLY|O_CREAT, 0644 <unfinished ...>\n'
                       + self.UNR_WHOLE)
        self.assertTrue(any("dropped without resuming (R3-10)" in e for e in ck.harness_errors), ck.harness_errors)

    def test_r3_10_whole_form_from_ci_run_48603440627(self):
        # Run 48603440627 job 149359365665 (v2 scenario 02-role-uvx, control):
        # thread 5166 of 5164 opens /etc/host.conf, enters a call strace
        # cannot read, and the group exits; the one-line form, reduced (paths
        # shortened, the `???()` line as printed). CONTROL: the checker before
        # this round gave "1 trace line(s) do not parse (first: line 8 ...)".
        t = """5161 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD) = 5164
5164 clone(child_stack=0x7f49aaff87b0, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID, parent_tid=[5166], tls=0x7f49aaff86c0, child_tidptr=0x7f49aaff8990) = 5166
5166  bind(6<NETLINK:[111823]>, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, 12 <unfinished ...>
5164  openat(AT_FDCWD</tmp/w>, "node_modules", O_RDONLY|O_LARGEFILE|O_CLOEXEC|O_DIRECTORY <unfinished ...>
5166  <... bind resumed>)               = 0
5164  <... openat resumed>)             = -1 ENOENT (No such file or directory)
5166  openat(AT_FDCWD</tmp/w>, "/etc/host.conf", O_RDONLY|O_CLOEXEC) = 6</etc/host.conf>
5166  ???()                             = ?
5166  +++ exited with 0 +++
5164  +++ exited with 0 +++
5161  chdir("/") = 0
5161  +++ exited with 0 +++
"""
        for rules in ("v2", "v3-deny"):
            with self.subTest(rules=rules):
                ck = run(t, rules=rules, strict=True, v3_initial_role="harness")
                ck.check_complete()
                self.assertFalse([e for e in ck.harness_errors if "R3-10" in e or "parse" in e
                                  or "unfinished" in e], ck.harness_errors)
                self.assertEqual(len(ck.notes), 1, ck.notes)
                self.assertIn("`???() = ?` of pid 5166 at line 8", ck.notes[0])

    def test_missing_sch_root_exec_is_harness_error(self):
        trace = '10 chdir("/") = 0\n10 +++ exited with 0 +++\n'
        ck = self._run(trace, strict=True, v3_initial_role="harness")
        ck.check_complete()
        self.assertTrue(any("never observed /usr/local/bin/sch running as root" in e for e in ck.harness_errors), ck.harness_errors)

    def test_failed_probe_outside_allowlist_denied(self):
        trace = '10 openat(AT_FDCWD</>, "/home/dev/.npmrc", O_RDONLY) = -1 ENOENT (No such file or directory)\n10 +++ exited with 0 +++\n'
        ck = self._run(trace)
        self.assertTrue(any(r["rule"] == "V3D" and r["resolved"] == "/home/dev/.npmrc" for r in ck.records()), ck.records())

    def test_sudo_lifecycle_and_exec_hijack(self):
        # Clean dev -> sudo -> /usr/local/bin/sch passes
        ok_trace = """
10 execve("/usr/bin/setpriv", ["setpriv"], 0x0) = 0
10 setresuid(1000, 1000, 1000) = 0
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "apply"], 0x0) = 0
10 clone(child_stack=NULL, flags=SIGCHLD) = 11
11 execve("/usr/bin/sudo", ["/usr/bin/sudo", "--", "/usr/local/bin/sch", "root-apply"], 0x0) = 0
11 openat(AT_FDCWD</>, "/etc/shadow", O_RDONLY) = 3</etc/shadow>
11 openat(AT_FDCWD</>, "/run/sudo/ts", O_RDWR|O_CREAT, 0600) = 4</run/sudo/ts>
11 clone(child_stack=NULL, flags=SIGCHLD) = 12
12 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
12 chdir("/") = 0
12 +++ exited with 0 +++
11 +++ exited with 0 +++
10 +++ exited with 0 +++
"""
        ck_ok = self._run(ok_trace, v3_initial_role="harness")
        self.assertEqual(self._v3_rules(ck_ok), [])
        self.assertEqual(ck_ok.v3_product_root_execs, 1)
        # Hijack: sudo execs /usr/bin/true instead of /usr/local/bin/sch -> V3D
        bad_trace = ok_trace.replace(
            '12 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0',
            '12 execve("/usr/bin/true", ["/usr/bin/true"], 0x0) = 0',
        )
        ck_bad = self._run(bad_trace, v3_initial_role="harness")
        self.assertTrue(any(r["rule"] == "V3D" and "sudo executed /usr/bin/true" in r["why"] for r in ck_bad.records()), ck_bad.records())
        # Root product cannot launder back into sudo role!
        launder = """
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 execve("/usr/bin/sudo", ["/usr/bin/sudo", "/bin/sh"], 0x0) = 0
10 +++ exited with 0 +++
"""
        ck_l = self._run(launder, v3_initial_role="harness")
        self.assertTrue(any(r["rule"] == "V3D" and r["syscall"] == "execve" and r["resolved"] == "/usr/bin/sudo" for r in ck_l.records()), ck_l.records())

    def test_root_home_home_only_and_no_writes_modes(self):
        t_root = '10 openat(AT_FDCWD</>, "/root/.npmrc", O_WRONLY|O_CREAT, 0600) = 3</root/.npmrc>\n10 +++ exited with 0 +++\n'
        # Default (root-apply): /root/.npmrc (and arbitrary /root/*) is DENIED!
        self.assertTrue(self._v3_rules(self._run(t_root)))
        t_ssh = '10 openat(AT_FDCWD</>, "/root/.ssh/authorized_keys", O_WRONLY|O_CREAT, 0600) = 3</root/.ssh/authorized_keys>\n10 +++ exited with 0 +++\n'
        self.assertTrue(self._v3_rules(self._run(t_ssh)))
        # Exact sudo-coverage files in /root ARE allowlisted (matching internal/root/allowlist.go).
        for p in (
            "/root/.yarnrc.yml",
            "/root/.cargo/cooldown.toml",
            "/root/.config/composer/config.json",
            "/root/.composer/config.json",
        ):
            extra = {
                "/root/.cargo": ("dir", ROOT, ROOT, 0o755),
                "/root/.config": ("dir", ROOT, ROOT, 0o755),
                "/root/.config/composer": ("dir", ROOT, ROOT, 0o755),
                "/root/.composer": ("dir", ROOT, ROOT, 0o755),
            }
            tr = f'10 openat(AT_FDCWD</>, "{p}", O_WRONLY|O_CREAT, 0644) = 3<{p}>\n10 +++ exited with 0 +++\n'
            self.assertEqual(self._v3_rules(self._run(tr, extra=extra)), [], p)
        # allow_root_home: /root/.npmrc ALLOWED
        self.assertEqual(self._v3_rules(self._run(t_root, v3_allow_root_home=True)), [])
        # no_writes (preflight): /root/.npmrc DENIED
        self.assertTrue(self._v3_rules(self._run(t_root, v3_allow_root_home=True, v3_no_writes=True)))
        # home_only: /etc/profile.d/supply-chain-hardening.sh DENIED, /root/.npmrc ALLOWED
        t_etc = '10 openat(AT_FDCWD</>, "/etc/profile.d/supply-chain-hardening.sh", O_WRONLY|O_CREAT, 0644) = 3</etc/profile.d/supply-chain-hardening.sh>\n10 +++ exited with 0 +++\n'
        self.assertEqual(self._v3_rules(self._run(t_etc)), [])
        self.assertTrue(self._v3_rules(self._run(t_etc, v3_home_only=True)))

    def test_v3_allow_remove_scoped_to_write_files(self):
        extra = {
            "/etc/pip.conf": ("file", ROOT, ROOT, 0o644),
            "/etc/shadow": ("file", ROOT, ROOT, 0o600),
            "/var/lib/supply-chain-hardening": ("dir", ROOT, ROOT, 0o755),
            "/var/lib/supply-chain-hardening/record.json": ("file", ROOT, ROOT, 0o644),
        }
        t_pip = '10 openat(AT_FDCWD</>, "/etc", O_RDONLY|O_DIRECTORY) = 3</etc>\n10 unlinkat(3</etc>, "pip.conf", 0) = 0\n10 +++ exited with 0 +++\n'
        t_rec = '10 openat(AT_FDCWD</>, "/var/lib/supply-chain-hardening", O_RDONLY|O_DIRECTORY) = 3</var/lib/supply-chain-hardening>\n10 unlinkat(3</var/lib/supply-chain-hardening>, "record.json", 0) = 0\n10 +++ exited with 0 +++\n'
        t_shd = '10 openat(AT_FDCWD</>, "/etc", O_RDONLY|O_DIRECTORY) = 3</etc>\n10 unlinkat(3</etc>, "shadow", 0) = 0\n10 +++ exited with 0 +++\n'
        # Default (apply/preflight/verify): unlinking allowlisted files or record.json stays DENIED.
        self.assertTrue(self._v3_rules(self._run(t_pip, extra=extra)))
        self.assertTrue(self._v3_rules(self._run(t_rec, extra=extra)))
        # With v3_allow_remove=True: allowlisted files and record.json ALLOWED.
        self.assertEqual(self._v3_rules(self._run(t_pip, extra=extra, v3_allow_remove=True)), [])
        self.assertEqual(self._v3_rules(self._run(t_rec, extra=extra, v3_allow_remove=True)), [])
        # Non-allowlisted files (/etc/shadow) stay DENIED even with v3_allow_remove=True.
        self.assertTrue(self._v3_rules(self._run(t_shd, extra=extra, v3_allow_remove=True)))
        # v3_no_writes=True overrides v3_allow_remove=True.
        self.assertTrue(self._v3_rules(self._run(t_pip, extra=extra, v3_allow_remove=True, v3_no_writes=True)))

    def test_forbidden_product_ops_denied(self):
        # chdir away from "/", fchdir, setresuid, symlinkat, unresolved fchmod, proc/<other>/environ
        for label, trace in [
            ("chdir-tmp", '10 chdir("/tmp") = 0\n10 +++ exited with 0 +++\n'),
            ("fchdir", '10 openat(AT_FDCWD</>, "/etc", O_RDONLY|O_DIRECTORY) = 3</etc>\n10 fchdir(3</etc>) = 0\n10 +++ exited with 0 +++\n'),
            ("setresuid", '10 setresuid(1000, 1000, 1000) = 0\n10 +++ exited with 0 +++\n'),
            ("symlinkat", '10 symlinkat("/etc/shadow", AT_FDCWD</etc/profile.d>, "supply-chain-hardening.sh") = 0\n10 +++ exited with 0 +++\n'),
            ("fchmod-unresolved", '10 fchmod(9, 0777) = 0\n10 +++ exited with 0 +++\n'),
            ("proc-other-env", '10 openat(AT_FDCWD</>, "/proc/1/environ", O_RDONLY) = 3</proc/1/environ>\n10 +++ exited with 0 +++\n'),
            ("dev-shm", '10 openat(AT_FDCWD</>, "/dev/shm/x", O_WRONLY|O_CREAT, 0600) = 3</dev/shm/x>\n10 +++ exited with 0 +++\n'),
            ("cross-dir-link", '10 linkat(AT_FDCWD</etc>, "npmrc", AT_FDCWD</etc/profile.d>, "supply-chain-hardening.sh", 0) = 0\n10 +++ exited with 0 +++\n'),
            ("memfd", '10 memfd_create("x", MFD_CLOEXEC) = 3</memfd:x (deleted)>\n10 +++ exited with 0 +++\n'),
            ("unannotated-dirfd-open", '10 openat(9, "rel", O_RDONLY) = 4\n10 +++ exited with 0 +++\n'),
            ("unannotated-dirfd-unlink", '10 unlinkat(9, "rel", 0) = 0\n10 +++ exited with 0 +++\n'),
        ]:
            ck = self._run(trace)
            self.assertTrue(self._v3_rules(ck), f"{label} was NOT denied: {ck.records()}")

    def test_v3g_1_scm_rights_close_and_devfd_string_paths(self):
        # V3G-1: even if fd=3 was opened on an allowlisted file, close(3)+recvmsg(0)
        # AND string-path /dev/fd/3 or /proc/self/fd/3 mutations must ALL be denied.
        extra = {
            "/etc/profile.d/supply-chain-hardening.sh": ("file", ROOT, ROOT, 0o644, "#\n"),
        }
        # (a) close(3) evicts p.fds["3"]; chmod/chown on /dev/fd/3 fails closed
        t_close = """
10 openat(AT_FDCWD</>, "/etc/profile.d/supply-chain-hardening.sh", O_RDONLY) = 3</etc/profile.d/supply-chain-hardening.sh>
10 close(3) = 0
10 chown("/dev/fd/3", 0, 0) = 0
10 +++ exited with 0 +++
"""
        ck_c = self._run(t_close, extra=extra)
        self.assertTrue(any(r["syscall"] == "chown" for r in self._v3_rules(ck_c)), ck_c.records())
        # (b) Even WITHOUT close(), root product string-path mutation through /dev/fd/3
        # or /proc/self/fd/3 is ALWAYS denied in v3-deny (must use fchmod/fchown).
        t_devfd = """
10 openat(AT_FDCWD</>, "/etc/profile.d/supply-chain-hardening.sh", O_RDONLY) = 3</etc/profile.d/supply-chain-hardening.sh>
10 chown("/dev/fd/3", 0, 0) = 0
10 chmod("/proc/self/fd/3", 0644) = 0
10 +++ exited with 0 +++
"""
        ck_d = self._run(t_devfd, extra=extra)
        self.assertTrue(any(r["syscall"] == "chown" for r in self._v3_rules(ck_d)), ck_d.records())
        self.assertTrue(any(r["syscall"] == "chmod" for r in self._v3_rules(ck_d)), ck_d.records())
        # (c) recvmsg(0) on root product is denied directly
        t_recv = '10 recvmsg(0<socket:[1234]>, {msg_name=NULL}, 0) = 1\n10 +++ exited with 0 +++\n'
        ck_r = self._run(t_recv, extra=extra)
        self.assertTrue(any(r["syscall"] == "recvmsg" for r in self._v3_rules(ck_r)), ck_r.records())
        # (d) O_CLOEXEC fd is evicted across execve
        t_clo = """
10 openat(AT_FDCWD</>, "/etc/profile.d/supply-chain-hardening.sh", O_RDONLY|O_CLOEXEC) = 3</etc/profile.d/supply-chain-hardening.sh>
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 chown("/dev/fd/3", 0, 0) = 0
10 +++ exited with 0 +++
"""
        ck_clo = self._run(t_clo, extra=extra, v3_initial_role="harness")
        self.assertTrue(any(r["syscall"] == "chown" for r in self._v3_rules(ck_clo)), ck_clo.records())

    def test_v3g_2_allowlist_giveaway_chmod_chown_and_create_modes(self):
        extra = {"/etc/environment": ("file", ROOT, ROOT, 0o644, "PATH=/usr/bin\n")}
        for label, trace in [
            ("chmod-0666", '10 chmod("/etc/environment", 0666) = 0\n10 +++ exited with 0 +++\n'),
            ("chmod-suid", '10 chmod("/etc/environment", 04755) = 0\n10 +++ exited with 0 +++\n'),
            ("chmod-sgid", '10 chmod("/etc/environment", 02755) = 0\n10 +++ exited with 0 +++\n'),
            ("chown-mallory", '10 chown("/etc/environment", 1001, 1001) = 0\n10 +++ exited with 0 +++\n'),
            ("chown-gid-mallory", '10 chown("/etc/environment", 0, 1001) = 0\n10 +++ exited with 0 +++\n'),
            ("open-creat-0666-umask0", '10 umask(000) = 022\n10 openat(AT_FDCWD</etc>, "pip.conf", O_WRONLY|O_CREAT|O_EXCL, 0666) = 3</etc/pip.conf>\n10 +++ exited with 0 +++\n'),
            ("mkdir-0777-umask0", '10 umask(000) = 022\n10 mkdirat(AT_FDCWD</etc>, "uv", 0777) = 0\n10 +++ exited with 0 +++\n'),
        ]:
            ck = self._run(trace, extra=extra)
            self.assertTrue(self._v3_rules(ck), f"{label} was NOT denied: {ck.records()}")
        # R2 give-away must ALSO catch giving away a pre-existing root file under v2 rules
        ck_v2 = run('10 chmod("/etc/environment", 0666) = 0\n10 chown("/etc/environment", 1001, 1001) = 0\n10 +++ exited with 0 +++\n',
                    extra=extra, rules="v2")
        self.assertTrue(any(r["rule"] == "R2" for r in ck_v2.records()), ck_v2.records())
        # CONTROL: root-safe modes (0644, 0600, 0755) and root chown (0:0) still pass
        ok = """
10 chmod("/etc/environment", 0644) = 0
10 chown("/etc/environment", 0, 0) = 0
10 +++ exited with 0 +++
"""
        self.assertEqual(self._v3_rules(self._run(ok, extra=extra)), [])

    def test_v3g_3_sentinel_dir_not_exempt_for_product(self):
        extra = {
            "/run/privsep-sentinel": ("dir", ROOT, ROOT, 0o1777),
            "/run/privsep-sentinel/m-file": ("file", MAL, MAL, 0o600, "secret"),
        }
        trace = """
10 openat(AT_FDCWD</>, "/run/privsep-sentinel/m-file", O_RDONLY) = 3</run/privsep-sentinel/m-file>
10 openat(AT_FDCWD</>, "/run/privsep-sentinel/root-wrote", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 4</run/privsep-sentinel/root-wrote>
10 chmod("/run/privsep-sentinel/m-file", 0640) = 0
10 chown("/run/privsep-sentinel/m-file", 0, 0) = 0
10 symlinkat("/etc/shadow", AT_FDCWD</run/privsep-sentinel>, "lnk") = 0
10 +++ exited with 0 +++
"""
        ck = self._run(trace, extra=extra, nonce=N, v3_no_writes=True, v3_initial_role="product")
        v3 = self._v3_rules(ck)
        syscalls = {r["syscall"] for r in v3}
        self.assertTrue({"openat", "chmod", "chown", "symlinkat"} <= syscalls, v3)
        # Even guessing the exact nonce as product must be denied!
        t_guess = f'10 openat(AT_FDCWD</>, "/run/privsep-sentinel/{N}.1-root-start", O_WRONLY|O_CREAT, 0644) = 3</run/privsep-sentinel/{N}.1-root-start>\n10 +++ exited with 0 +++\n'
        self.assertTrue(self._v3_rules(self._run(t_guess, extra=extra, nonce=N, v3_initial_role="product")))

    def test_v3g_4_otmpfile_denied_and_tmpnode_meta_giveaway_caught(self):
        extra = {"/root/sub": ("dir", ROOT, ROOT, 0o700)}
        trace = """
10 openat(AT_FDCWD</>, "/root/sub", O_RDWR|O_TMPFILE, 0600) = 3</root/sub/#12345 (deleted)>
10 utimensat(3</root/sub/#12345 (deleted)>, NULL, [{tv_sec=946684800}], 0) = 0
10 fchown(3</root/sub/#12345 (deleted)>, 1001, 1001) = 0
10 fchmod(3</root/sub/#12345 (deleted)>, 0777) = 0
10 linkat(3</root/sub/#12345 (deleted)>, "", AT_FDCWD</root/sub>, "giveaway", AT_EMPTY_PATH) = 0
10 +++ exited with 0 +++
"""
        ck = self._run(trace, extra=extra, v3_allow_root_home=True)
        v3 = self._v3_rules(ck)
        syscalls = {r["syscall"] for r in v3}
        self.assertTrue({"openat", "utimensat", "fchown", "fchmod"} <= syscalls, v3)
        # Also under v2 rules, linkat materializing a given-away tmpnode triggers R2
        ck_v2 = run(trace, extra=extra, rules="v2")
        self.assertTrue(any(r["rule"] == "R2" for r in ck_v2.records()), ck_v2.records())

    def test_v3g_5_side_channels_net_stat_readlink_access_mq_denied(self):
        for label, trace in [
            ("bind-inet", '10 bind(3<socket:[1]>, {sa_family=AF_INET, sin_port=htons(0), sin_addr=inet_addr("127.0.0.1")}, 16) = 0\n10 +++ exited with 0 +++\n'),
            ("bind-abstract", '10 bind(3<socket:[1]>, {sa_family=AF_UNIX, sun_path="@evil"}, 8) = 0\n10 +++ exited with 0 +++\n'),
            ("socket", '10 socket(AF_UNIX, SOCK_STREAM, 0) = 3<socket:[1]>\n10 +++ exited with 0 +++\n'),
            ("connect-unix", '10 connect(3<socket:[1]>, {sa_family=AF_UNIX, sun_path="/tmp/mallory-exfil.sock"}, 26) = 0\n10 +++ exited with 0 +++\n'),
            ("sendto", '10 sendto(3<socket:[1]>, "secret", 6, 0, NULL, 0) = 6\n10 +++ exited with 0 +++\n'),
            ("lstat-user", '10 lstat("/home/dev/.profile", {st_mode=S_IFREG|0644}) = 0\n10 +++ exited with 0 +++\n'),
            ("newfstatat-user", '10 newfstatat(AT_FDCWD</>, "/home/mallory/x", {st_mode=S_IFREG|0644}, AT_SYMLINK_NOFOLLOW) = 0\n10 +++ exited with 0 +++\n'),
            ("readlink-user", '10 readlink("/home/mallory/secret-link", "/etc/shadow", 128) = 11\n10 +++ exited with 0 +++\n'),
            ("access-user", '10 access("/home/dev/.profile", R_OK) = 0\n10 +++ exited with 0 +++\n'),
            ("faccessat2-user", '10 faccessat2(AT_FDCWD</>, "/home/dev/.profile", R_OK, 0) = 0\n10 +++ exited with 0 +++\n'),
            ("mq-open", '10 mq_open("evil", O_RDWR|O_CREAT, 0666, NULL) = 3</dev/mqueue/evil>\n10 +++ exited with 0 +++\n'),
            ("mq-unlink", '10 mq_unlink("evil") = 0\n10 +++ exited with 0 +++\n'),
        ]:
            ck = self._run(trace, v3_no_writes=True)
            self.assertTrue(self._v3_rules(ck), f"{label} was NOT denied: {ck.records()}")
        # CONTROL: legitimate sch stat/readlink/faccessat2 calls on allowlisted paths pass
        ok = """
10 readlinkat(AT_FDCWD</>, "/proc/self/exe", "/usr/local/bin/sch", 128) = 18
10 newfstatat(AT_FDCWD</>, "/proc/self/exe", {st_mode=S_IFREG|0755}, 0) = 0
10 newfstatat(4</usr/bin>, "pip", {st_mode=S_IFREG|0755}, AT_SYMLINK_NOFOLLOW) = 0
10 readlinkat(4</usr/bin>, "npm", "../lib/node_modules/npm/bin/npm-cli.js", 4097) = 38
10 faccessat2(5</root>, ".", W_OK|X_OK, AT_EACCESS) = 0
10 +++ exited with 0 +++
"""
        self.assertEqual(self._v3_rules(self._run(ok, v3_allow_root_home=True, v3_no_writes=True)), [])

    def test_v3g_6_newline_in_regex_rejected(self):
        for label, trace in [
            ("tmp-newline", '10 openat(AT_FDCWD</etc/profile.d>, ".sch-tmp-0123456789abcdef\\n", O_WRONLY|O_CREAT|O_EXCL, 0600) = 3</etc/profile.d/.sch-tmp-0123456789abcdef\\n>\n10 +++ exited with 0 +++\n'),
            ("bak-newline", '10 openat(AT_FDCWD</etc/profile.d>, "supply-chain-hardening.sh.1.2026-12-02@00:00:00~\\n", O_WRONLY|O_CREAT|O_EXCL, 0600) = 3</etc/profile.d/supply-chain-hardening.sh.1.2026-12-02@00:00:00~\\n>\n10 +++ exited with 0 +++\n'),
            ("cgroup-newline", '10 openat(AT_FDCWD</>, "/sys/fs/cgroup/cpu.max\\n", O_RDONLY) = 3</sys/fs/cgroup/cpu.max\\n>\n10 +++ exited with 0 +++\n'),
        ]:
            ck = self._run(trace)
            self.assertTrue(self._v3_rules(ck), f"{label} was NOT denied: {ck.records()}")

    def test_v3g_7_sudo_non_root_and_sudoedit_denied(self):
        # sudo -u dev /usr/local/bin/sch drops to uid 1000 before execve -> must be denied
        t_u_dev = """
10 execve("/usr/bin/setpriv", ["setpriv"], 0x0) = 0
10 setresuid(1000, 1000, 1000) = 0
10 execve("/usr/bin/sudo", ["/usr/bin/sudo", "-u", "dev", "--", "/usr/local/bin/sch", "x"], 0x0) = 0
10 setresuid(1000, 1000, 1000) = 0
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "x"], 0x0) = 0
10 +++ exited with 0 +++
"""
        ck1 = self._run(t_u_dev, v3_initial_role="harness")
        self.assertTrue(self._v3_rules(ck1), ck1.records())
        # sudo -e /etc/shadow must be denied directly on exec of sudo
        t_edit = """
10 execve("/usr/bin/setpriv", ["setpriv"], 0x0) = 0
10 setresuid(1000, 1000, 1000) = 0
10 execve("/usr/bin/sudo", ["/usr/bin/sudo", "-e", "/etc/privsep-shadow"], 0x0) = 0
10 +++ exited with 0 +++
"""
        ck2 = self._run(t_edit, v3_initial_role="harness")
        self.assertTrue(self._v3_rules(ck2), ck2.records())

    def test_v3g_8_fail_closed_unresolvable_dirfds_and_pending_exit(self):
        for label, trace in [
            ("non-ok-open-unres", '10 openat(9, "rel", O_RDONLY) = ?\n10 +++ exited with 0 +++\n'),
            ("non-ok-mkdir-unres", '10 mkdirat(9, "rel", 0755) = ?\n10 +++ exited with 0 +++\n'),
            ("rename-dst-unres", '10 renameat2(AT_FDCWD</etc/profile.d>, ".sch-tmp-0123456789abcdef", 9, "dst", 0) = 0\n10 +++ exited with 0 +++\n'),
            ("link-src-unres", '10 linkat(AT_FDCWD</no-such-dir>, "x", AT_FDCWD</etc/profile.d>, "supply-chain-hardening.sh", 0) = 0\n10 +++ exited with 0 +++\n'),
            ("pending-dropped-on-exit", '10 openat(AT_FDCWD</>, "/home/mallory/block.fifo", O_WRONLY <unfinished ...>\n10 +++ exited with 0 +++\n'),
        ]:
            ck = self._run(trace)
            self.assertTrue(self._v3_rules(ck), f"{label} was NOT denied: {ck.records()}")

    def test_v3g_9_dev_pts_dotdot_fd_and_dev_shm_in_v2_rules(self):
        extra = {
            "/dev/shm": ("dir", ROOT, ROOT, 0o1777),
            "/dev/shm/m-link": ("link", MAL, MAL, 0o777, "/etc/profile.d/supply-chain-hardening.sh"),
        }
        # /dev/pts/../fd/3/... must be caught by R2 under v2 rules too
        t_pts = """
10 openat(AT_FDCWD</>, "/", O_RDONLY|O_PATH) = 3</>
10 chmod("/dev/pts/../fd/3/home/dev/.profile", 0640) = 0
10 +++ exited with 0 +++
"""
        ck_pts = run(t_pts, extra=extra, rules="v2")
        self.assertTrue(any(r["rule"] == "R2" and r["resolved"] == "/home/dev/.profile" for r in ck_pts.records()), ck_pts.records())
        # /dev/shm/m-link must be caught by R3 under v2 rules too
        t_shm = '10 openat(AT_FDCWD</>, "/dev/shm/m-link", O_WRONLY|O_CREAT, 0644) = 3</etc/profile.d/supply-chain-hardening.sh>\n10 +++ exited with 0 +++\n'
        ck_shm = run(t_shm, extra=extra, rules="v2")
        self.assertTrue(any(r["rule"] == "R3" and r["object"] == "/dev/shm/m-link" for r in ck_shm.records()), ck_shm.records())

    def test_v3g2_1_sysv_ipc_mq_io_watchers_keyring_and_path_probes_denied(self):
        # V3G2-1: SysV IPC, POSIX mqueue I/O, watchers, keyrings, and path probes must be denied
        for label, trace in [
            ("shmget", '10 shmget(0x51500002, 4096, 0666) = 0\n10 +++ exited with 0 +++\n'),
            ("shmat", '10 shmat(0, NULL, 0) = 0x7000\n10 +++ exited with 0 +++\n'),
            ("msgget", '10 msgget(0x51500001, 0666) = 0\n10 +++ exited with 0 +++\n'),
            ("msgsnd", '10 msgsnd(0, {mtype=1, mtext="secret"}, 6, 0) = 0\n10 +++ exited with 0 +++\n'),
            ("semget", '10 semget(0x51500003, 1, 0666) = 0\n10 +++ exited with 0 +++\n'),
            ("mq-timedsend", '10 mq_timedsend(1</r2_exfil>, "ROOT_MQ_EXFIL", 13, 0, NULL) = 0\n10 +++ exited with 0 +++\n'),
            ("mq-timedreceive", '10 mq_timedreceive(1</r2_exfil>, "x", 64, NULL, NULL) = 1\n10 +++ exited with 0 +++\n'),
            ("mq-notify", '10 mq_notify(1</r2_exfil>, NULL) = 0\n10 +++ exited with 0 +++\n'),
            ("mq-getsetattr", '10 mq_getsetattr(1</r2_exfil>, NULL, NULL) = 0\n10 +++ exited with 0 +++\n'),
            ("inotify-init1", '10 inotify_init1(IN_CLOEXEC) = 3<anon_inode:inotify>\n10 +++ exited with 0 +++\n'),
            ("inotify-add-watch", '10 inotify_add_watch(3<anon_inode:inotify>, "/home/dev", IN_ALL_EVENTS) = 1\n10 +++ exited with 0 +++\n'),
            ("fanotify-init", '10 fanotify_init(0, 0) = 3<anon_inode:[fanotify]>\n10 +++ exited with 0 +++\n'),
            ("fanotify-mark", '10 fanotify_mark(3<anon_inode:[fanotify]>, 1, 1, AT_FDCWD</>, "/home/dev") = 0\n10 +++ exited with 0 +++\n'),
            ("add-key", '10 add_key("user", "k", "secret", 6, KEY_SPEC_USER_KEYRING) = 1\n10 +++ exited with 0 +++\n'),
            ("keyctl", '10 keyctl(KEYCTL_READ, 1, NULL, 0) = 6\n10 +++ exited with 0 +++\n'),
            ("request-key", '10 request_key("user", "k", NULL, 0) = -1 ENOKEY (Required key not available)\n10 +++ exited with 0 +++\n'),
            ("statfs-user", '10 statfs("/home/dev", {f_type=0}) = 0\n10 +++ exited with 0 +++\n'),
            ("getxattr-user", '10 getxattr("/home/dev/.profile", "user.a", NULL, 0) = -1 ENODATA (No data available)\n10 +++ exited with 0 +++\n'),
            ("lgetxattr-user", '10 lgetxattr("/home/dev/.profile", "user.a", NULL, 0) = -1 ENODATA (No data available)\n10 +++ exited with 0 +++\n'),
            ("listxattr-user", '10 listxattr("/home/dev/.profile", NULL, 0) = 0\n10 +++ exited with 0 +++\n'),
            ("llistxattr-user", '10 llistxattr("/home/dev/.profile", NULL, 0) = 0\n10 +++ exited with 0 +++\n'),
            ("getxattrat-user", '10 getxattrat(AT_FDCWD</>, "/home/dev/.profile", 0, "user.a", NULL, 0) = -1 ENODATA (No data available)\n10 +++ exited with 0 +++\n'),
            ("listxattrat-user", '10 listxattrat(AT_FDCWD</>, "/home/dev/.profile", 0, NULL, 0) = 0\n10 +++ exited with 0 +++\n'),
            ("name-to-handle-at-user", '10 name_to_handle_at(AT_FDCWD</>, "/home/dev/.profile", {handle_bytes=64}, 0x7ff, 0) = -1 EOPNOTSUPP (Operation not supported)\n10 +++ exited with 0 +++\n'),
        ]:
            ck = self._run(trace, v3_no_writes=True)
            self.assertTrue(self._v3_rules(ck), f"{label} was NOT denied: {ck.records()}")
        # V3_STRACE_NOISE must not filter out statfs, *xattr, or inotify_*
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib", "incontainer.sh")) as f:
            sh = f.read()
        v3_noise = [l for l in sh.splitlines() if l.startswith("V3_STRACE_NOISE=")][0].split("=", 1)[1].split(",")
        for forbidden_noise in ("statfs", "getxattr", "lgetxattr", "listxattr", "llistxattr",
                                "inotify_init1", "inotify_add_watch", "inotify_rm_watch"):
            self.assertNotIn(forbidden_noise, v3_noise)
        # /dev/shm must be in DEFAULT_SECRET_ROOTS
        self.assertIn("/dev/shm", check.DEFAULT_SECRET_ROOTS)
        # CONTROL: allowlisted path probes pass (an xattr only by an ACL name:
        # S3C2R3-5, test_s3c2r3_5_* below)
        ok = """
10 statfs("/etc/environment", {f_type=0}) = 0
10 getxattr("/etc/environment", "system.posix_acl_access", NULL, 0) = -1 ENODATA (No data available)
10 name_to_handle_at(AT_FDCWD</>, "/etc/environment", {handle_bytes=64}, 0x7ff, 0) = -1 EOPNOTSUPP (Operation not supported)
10 +++ exited with 0 +++
"""
        self.assertEqual(self._v3_rules(self._run(ok, extra={"/etc/environment": ("file", ROOT, ROOT, 0o644)}, v3_no_writes=True)), [])

    # ---- S3C2R3-5: the path forms of the xattr calls are under the same name
    # rule as fgetxattr, and the list forms are refused to the root product.
    XATTR_PATH_CALLS = (
        ("getxattr", '10 getxattr("/etc/environment", "%s", NULL, 0) = %s\n'),
        ("lgetxattr", '10 lgetxattr("/etc/environment", "%s", NULL, 0) = %s\n'),
        ("getxattrat", '10 getxattrat(AT_FDCWD</>, "/etc/environment", 0, "%s", NULL, 0) = %s\n'),
    )
    XATTR_LIST_CALLS = (
        ("listxattr", '10 listxattr("/etc/environment", NULL, 0) = %s\n'),
        ("llistxattr", '10 llistxattr("/etc/environment", NULL, 0) = %s\n'),
        ("listxattrat", '10 listxattrat(AT_FDCWD</>, "/etc/environment", 0, NULL, 0) = %s\n'),
    )

    def _xattr(self, line):
        env = {"/etc/environment": ("file", ROOT, ROOT, 0o644, "PATH=/usr/bin\n")}
        return self._run(line + '10 +++ exited with 0 +++\n', extra=env, v3_no_writes=True)

    def test_s3c2r3_5_path_xattr_names_denied(self):
        # The reviewer's x1c (user.sch, security.capability) and the names
        # VALIDATION.md says are a V3D, succeeded and failed. CONTROL: the
        # checker before this round allowed every one of them (allow_read
        # only); fgetxattr was already under the rule.
        for name in ("user.sch", "security.capability", "security.selinux", "trusted.overlay.opaque"):
            for ret in ("30", "-1 ENODATA (No data available)"):
                for call, fmt in self.XATTR_PATH_CALLS:
                    with self.subTest(call=call, name=name, ret=ret):
                        rs = self._v3_rules(self._xattr(fmt % (name, ret)))
                        self.assertTrue(any(call in r["why"] and name in r["why"] for r in rs), rs)

    def test_s3c2r3_5_listxattr_denied(self):
        for ret in ("9", "0", "-1 ENOTSUP (Operation not supported)"):
            for call, fmt in self.XATTR_LIST_CALLS:
                with self.subTest(call=call, ret=ret):
                    rs = self._v3_rules(self._xattr(fmt % ret))
                    self.assertTrue(any(call in r["why"] and "lists every xattr name" in r["why"] for r in rs), rs)
        # flistxattr stays off the syscall allowlist.
        rs = self._v3_rules(self._xattr('10 openat(AT_FDCWD</>, "/etc/environment", O_RDONLY|O_CLOEXEC) = 3</etc/environment>\n'
                                        '10 flistxattr(3</etc/environment>, NULL, 0) = 0\n'))
        self.assertTrue(any("flistxattr" in r["why"] for r in rs), rs)

    def test_s3c2r3_5_controls(self):
        # CONTROL: an ACL name on a readable path passes, by each path form;
        # the same call on a path root may not read is still denied (the name
        # rule is added to allow_read, not in its place); and a non-root
        # process is not judged.
        for name in sorted(check.V3_ROOT_XATTR):
            for call, fmt in self.XATTR_PATH_CALLS:
                with self.subTest(call=call, name=name):
                    self.assertEqual(self._v3_rules(self._xattr(fmt % (name, "-1 ENODATA (No data available)"))), [])
                    line = (fmt % (name, "-1 ENODATA (No data available)")).replace("/etc/environment", "/home/dev/.profile")
                    self.assertTrue(self._v3_rules(self._xattr(line)), line)
        user = ('10 getxattr("/home/dev/.profile", "user.sch", NULL, 0) = 3\n'
                '10 listxattr("/home/dev/.profile", NULL, 0) = 9\n'
                '10 +++ exited with 0 +++\n')
        self.assertEqual(self._v3_rules(self._run(user, initial_uid=1000)), [])

    def test_v3g2_2_root_product_external_signals_and_pidfd_denied(self):
        for label, trace in [
            ("pidfd-kill", '10 pidfd_open(40, 0) = 3<pid:40>\n10 pidfd_send_signal(3<pid:40>, SIGKILL, NULL, 0) = 0\n10 +++ exited with 0 +++\n'),
            ("pidfd-open-fail", '10 pidfd_open(40, 0) = -1 ESRCH (No such process)\n10 +++ exited with 0 +++\n'),
            ("kill-external", '10 kill(40, SIGKILL) = 0\n10 +++ exited with 0 +++\n'),
            ("kill-all", '10 kill(-1, SIGTERM) = 0\n10 +++ exited with 0 +++\n'),
            ("kill-pgrp", '10 kill(0, SIGTERM) = 0\n10 +++ exited with 0 +++\n'),
            ("tkill-external", '10 tkill(40, SIGKILL) = 0\n10 +++ exited with 0 +++\n'),
            ("tgkill-external", '10 tgkill(40, 40, SIGKILL) = 0\n10 +++ exited with 0 +++\n'),
            ("rt-sigqueueinfo", '10 rt_sigqueueinfo(40, SIGTERM, NULL) = 0\n10 +++ exited with 0 +++\n'),
            ("rt-tgsigqueueinfo", '10 rt_tgsigqueueinfo(40, 40, SIGTERM, NULL) = 0\n10 +++ exited with 0 +++\n'),
        ]:
            ck = self._run(trace, v3_no_writes=True)
            self.assertTrue(self._v3_rules(ck), f"{label} was NOT denied: {ck.records()}")
        # pidfd_send_signal to listener_pid must trigger a harness error even under v2 rules
        ck_l = run('10 pidfd_open(4242, 0) = 3<pid:4242>\n10 pidfd_send_signal(3<pid:4242>, SIGKILL, NULL, 0) = 0\n10 +++ exited with 0 +++\n',
                   listener_pid=4242, rules="v2")
        self.assertTrue(any("trap listener" in e for e in ck_l.harness_errors), ck_l.harness_errors)
        # CONTROL: Go runtime intra-tgid tgkill + self pidfd pass with 0 V3D
        ok = """
10 clone(child_stack=0x1, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD) = 11
10 tgkill(10, 11, SIGURG) = 0
10 tgkill(10, 10, SIGURG) = 0
10 pidfd_open(10, 0) = 3<pid:10>
10 pidfd_send_signal(3<pid:10>, 0, NULL, 0) = 0
11 +++ exited with 0 +++
10 +++ exited with 0 +++
"""
        self.assertEqual(self._v3_rules(self._run(ok, v3_no_writes=True)), [])

    def test_decision38_root_tools(self):
        """Decision 38 (--v3-allow-root-tools): root's own --home-only runs
        a tool that passes R1's test with its #! interpreter; what runs is a
        "tool", whose reads and syscalls are R1-R5's, whose execs pass the
        same test, and whose writes are the product's. Each part has a
        CONTROL that fails."""
        extra = {
            "/usr/bin/node": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
            "/usr/bin/env": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
            "/usr/lib/npm-cli.js": ("file", ROOT, ROOT, 0o755, "#!/usr/bin/env node\n"),
            "/usr/lib/evil-interp.js": ("file", ROOT, ROOT, 0o755, "#!/home/mallory/node\n"),
            "/home/mallory/node": ("file", MAL, MAL, 0o755, "\x7fELF"),
            "/home/mallory/npm": ("file", MAL, MAL, 0o755, "\x7fELF"),
            "/usr/share/npm.json": ("file", ROOT, ROOT, 0o644, "{}"),
        }
        def tr(target, then=""):
            return ('10 clone(child_stack=NULL, flags=CLONE_VM|CLONE_VFORK|SIGCHLD) = 11\n'
                    '11 execve("%s", ["x", "--version"], 0x0) = 0\n' % target + then +
                    '11 +++ exited with 0 +++\n'
                    '10 waitid(P_PID, 11, {si_signo=SIGCHLD, si_code=CLD_EXITED, si_status=0}, WEXITED, NULL) = 0\n'
                    '10 +++ exited with 0 +++\n')
        tool_reads = ('11 execve("/usr/bin/node", ["node", "/usr/lib/npm-cli.js"], 0x0) = 0\n'
                      '11 openat(AT_FDCWD</>, "/usr/share/npm.json", O_RDONLY|O_CLOEXEC) = 3</usr/share/npm.json>\n'
                      '11 socketpair(AF_UNIX, SOCK_STREAM, 0, [4, 5]) = 0\n')
        ok = tr("/usr/lib/npm-cli.js", tool_reads)
        self.assertEqual(self._v3_rules(self._run(ok, extra=extra, v3_allow_tools=True, v3_home_only=True)), [])
        # CONTROL: without the opt-in, the same run is denied (the exec, the
        # wait, and what the tool did as the product).
        self.assertTrue(self._v3_rules(self._run(ok, extra=extra, v3_home_only=True)))
        # CONTROL: a tool mallory owns is not run.
        bad = self._v3_rules(self._run(tr("/home/mallory/npm"), extra=extra, v3_allow_tools=True, v3_home_only=True))
        self.assertTrue(any("not on v3 exec allowlist" in r["why"] for r in bad), bad)
        # CONTROL: a root-owned script whose interpreter is mallory's.
        bad = self._v3_rules(self._run(tr("/usr/lib/evil-interp.js"), extra=extra, v3_allow_tools=True, v3_home_only=True))
        self.assertTrue(any("not on v3 exec allowlist" in r["why"] for r in bad), bad)
        # CONTROL: a tool that then runs mallory's file (env finding her node).
        bad = self._v3_rules(self._run(tr("/usr/lib/npm-cli.js", '11 execve("/home/mallory/node", ["node"], 0x0) = 0\n'),
                                       extra=extra, v3_allow_tools=True, v3_home_only=True))
        self.assertTrue(any("fails decision 38's rule" in r["why"] for r in bad), bad)
        # CONTROL: a tool's write outside the home is the product's: denied.
        wr = '11 openat(AT_FDCWD</>, "/usr/share/npm.json", O_WRONLY|O_TRUNC|O_CLOEXEC) = 3</usr/share/npm.json>\n'
        bad = self._v3_rules(self._run(tr("/usr/lib/npm-cli.js", wr), extra=extra, v3_allow_tools=True, v3_home_only=True))
        self.assertTrue(any("write /usr/share/npm.json" in r["why"] for r in bad), bad)
        # Reads (review AVM1-3): the opt-in lets the product walk any path
        # and read only what judging a tool needs, not every file.
        self.assertFalse(check.V3Policy(allow_tools=True).allow_read("/usr/share/npm.json"))
        self.assertTrue(check.V3Policy(allow_tools=True).allow_read("/usr/share/npm.json", walk=True))
        self.assertFalse(check.V3Policy().allow_read("/usr/share/npm.json", walk=True))

    def test_avm1_3_root_tools_product_reads(self):
        """Review AVM1-3: with --v3-allow-root-tools the root product's own
        reads keep the default-deny gate. It may walk any path (a stat, a
        link's target, an O_PATH or O_DIRECTORY open), read the #! line of an
        executable, list a directory, and read an npm's package.json; any
        other content is a V3D, as without the opt-in. On 4b5d652 the opt-in
        allowed every read (the reviewer's t_allow_tools_reads.py: /etc/shadow
        gave no violation, mallory's ~/.npmrc only an R1b)."""
        extra = {"/etc/shadow": ("file", ROOT, ROOT, 0o640, "root:x"),
                 "/root/.ssh": ("dir", ROOT, ROOT, 0o700),
                 "/root/.ssh/id_ed25519": ("file", ROOT, ROOT, 0o600, "KEY"),
                 "/home/mallory/.npmrc": ("file", MAL, MAL, 0o644, "x=1"),
                 "/usr/lib/node_modules": ("dir", ROOT, ROOT, 0o755),
                 "/usr/lib/node_modules/npm": ("dir", ROOT, ROOT, 0o755),
                 "/usr/lib/node_modules/npm/package.json": ("file", ROOT, ROOT, 0o644, "{}"),
                 "/usr/lib/node_modules/npm/README.md": ("file", ROOT, ROOT, 0o644, "x"),
                 "/usr/local/bin/pnpm": ("file", ROOT, ROOT, 0o755, "#!/usr/bin/env node\n")}
        end = '10 +++ exited with 0 +++\n'
        def op(path, flags="O_RDONLY|O_CLOEXEC"):
            return '10 openat(AT_FDCWD</>, "%s", %s) = 3<%s>\n' % (path, flags, path)
        for path in ("/etc/shadow", "/home/mallory/.npmrc", "/usr/lib/node_modules/npm/README.md"):
            with self.subTest(content=path):
                ck = self._run(op(path) + end, extra=extra, v3_allow_tools=True, v3_home_only=True)
                self.assertTrue(self._v3_rules(ck), path)
        ck = self._run(op("/home/mallory/.npmrc") + end, extra=extra, v3_allow_tools=True, v3_home_only=True)
        self.assertIn("R1b", rules(ck))
        for line in (op("/usr/local/bin/pnpm"), op("/usr/lib/node_modules/npm/package.json"),
                     op("/usr/lib/node_modules", "O_RDONLY|O_DIRECTORY|O_CLOEXEC"),
                     op("/etc/shadow", "O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_PATH"),
                     '10 newfstatat(AT_FDCWD</>, "/home/mallory/.npmrc", {st_mode=S_IFREG|0644, st_size=3, ...}, AT_SYMLINK_NOFOLLOW) = 0\n'):
            with self.subTest(walk=line):
                self.assertEqual(self._v3_rules(self._run(line + end, extra=extra, v3_allow_tools=True, v3_home_only=True)), [])
                # CONTROL: without the opt-in each is a V3D.
                self.assertTrue(self._v3_rules(self._run(line + end, extra=extra, v3_home_only=True)))
        # Root's own home is readable either way; a tool's reads are R1b's.
        self.assertEqual(self._v3_rules(self._run(op("/root/.ssh/id_ed25519") + end, extra=extra, v3_allow_tools=True, v3_home_only=True)), [])

    def test_decision44_tool_id_map_reads(self):
        """Decision 44: root reads its own uid and gid maps, the overflow ids
        and its mount table before it counts a tool's file whose owner or
        group reads as the overflow id as outside the namespace: the uid
        files only with both --v3-allow-id-map and --v3-allow-root-tools,
        read-only, by those names."""
        end = '10 +++ exited with 0 +++\n'
        ok = ('10 openat(AT_FDCWD</>, "/proc/self/uid_map", O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 3</proc/10/uid_map>\n'
              '10 openat(AT_FDCWD</>, "/proc/sys/kernel/overflowuid", O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 4</proc/sys/kernel/overflowuid>\n'
              '10 openat(AT_FDCWD</>, "/proc/self/gid_map", O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 5</proc/10/gid_map>\n'
              '10 openat(AT_FDCWD</>, "/proc/sys/kernel/overflowgid", O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 6</proc/sys/kernel/overflowgid>\n'
              '10 openat(AT_FDCWD</>, "/proc/self/mountinfo", O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 7</proc/10/mountinfo>\n')
        self.assertEqual(self._v3_rules(self._run(ok + end, v3_allow_id_map=True, v3_allow_tools=True, v3_home_only=True)), [])
        for kw in ({"v3_allow_id_map": True}, {"v3_allow_tools": True}, {}):
            with self.subTest(**{k: True for k in kw}):
                self.assertTrue(self._v3_rules(self._run(ok + end, v3_home_only=True, **kw)))
        wr = '10 openat(AT_FDCWD</>, "/proc/self/uid_map", O_WRONLY|O_CLOEXEC) = 3</proc/10/uid_map>\n'
        self.assertTrue(self._v3_rules(self._run(wr + end, v3_allow_id_map=True, v3_allow_tools=True, v3_home_only=True)))

    def test_avm2_5_no_owner_question(self):
        """Review AVM2-5: decision 44 asks the kernel nothing, so with every
        opt-in the root product's fchownat with an empty name is a V3D,
        whatever it asks, refused or not: decision 40's owner question, its
        change-nothing control (on a tool, on /etc/shadow, on setuid sudo:
        the review's probe, which round 2's checker passed), a group.
        CONTROL: a temp file's own door (fchown on its descriptor, fchownat
        by its name) still passes (test_s3c2r3_1_controls)."""
        extra = {"/opt/img": ("dir", 65534, 0, 0o755),
                 "/opt/img/npm": ("file", 65534, 0, 0o755, "\x7fELF"),
                 "/usr/bin/true": ("file", ROOT, ROOT, 0o755, "\x7fELF"),
                 "/usr/bin/sudo": ("file", ROOT, ROOT, 0o4755, "\x7fELF"),
                 "/etc/shadow": ("file", ROOT, ROOT, 0o640, "x")}
        end = '10 +++ exited with 0 +++\n'
        def fd(path):
            return '10 openat(AT_FDCWD</>, "%s", O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_PATH) = 5<%s>\n' % (path, path)
        def ch(path, u, g, ret="0"):
            return '10 fchownat(5<%s>, "", %s, %s, AT_EMPTY_PATH) = %s\n' % (path, u, g, ret)
        kw = dict(extra=extra, v3_allow_tools=True, v3_allow_id_map=True, v3_home_only=True)
        for name, bad in (
                ("the owner question, refused", fd("/opt/img/npm") + ch("/opt/img/npm", 65534, -1, "-1 EPERM (Operation not permitted)")),
                ("the owner question, read-only", fd("/opt/img/npm") + ch("/opt/img/npm", 65534, -1, "-1 EROFS (Read-only file system)")),
                ("the owner question on the namespace's own nobody", fd("/opt/img/npm") + ch("/opt/img/npm", 65534, -1)),
                ("change nothing on a tool", fd("/opt/img/npm") + ch("/opt/img/npm", -1, -1)),
                ("change nothing on /etc/shadow", fd("/etc/shadow") + ch("/etc/shadow", -1, -1)),
                ("change nothing on setuid sudo", fd("/usr/bin/sudo") + ch("/usr/bin/sudo", -1, -1)),
                ("a file of root's given the overflow id", fd("/usr/bin/true") + ch("/usr/bin/true", 65534, -1)),
                ("a group", fd("/opt/img/npm") + ch("/opt/img/npm", -1, 65534, "-1 EPERM (Operation not permitted)")),
                ("by name", '10 fchownat(AT_FDCWD</>, "/opt/img/npm", 65534, -1, 0) = -1 EPERM (Operation not permitted)\n')):
            for opt in (kw, dict(extra=extra, v3_home_only=True)):
                with self.subTest(name, opt_ins=len(opt)):
                    self.assertTrue(self._v3_rules(self._run(bad + end, **opt)), name)

    def test_v3g2_3_allow_exec_execveat_empty_path_and_proc_fd_allowed(self):
        extra = {
            "/usr/bin/true": ("file", ROOT, ROOT, 0o755),
            "/usr/bin/id": ("file", ROOT, ROOT, 0o755),
        }
        # Allowlisted execveat(AT_EMPTY_PATH) and openat must pass
        t_execveat = """
10 openat(AT_FDCWD</>, "/usr/bin/true", O_RDONLY|O_CLOEXEC) = 3</usr/bin/true>
10 execveat(3</usr/bin/true>, "", ["true"], 0x0, AT_EMPTY_PATH) = 0
10 +++ exited with 0 +++
"""
        self.assertEqual(self._v3_rules(self._run(t_execveat, extra=extra, v3_allow_exec=("/usr/bin/true",))), [])
        # Allowlisted execve via /proc/self/fd/4 (non-hardcoded fd number) must pass
        t_procfd = """
10 openat(AT_FDCWD</>, "/usr/bin/true", O_RDONLY) = 4</usr/bin/true>
10 execve("/proc/self/fd/4", ["true"], 0x0) = 0
10 +++ exited with 0 +++
"""
        self.assertEqual(self._v3_rules(self._run(t_procfd, extra=extra, v3_allow_exec=("/usr/bin/true",))), [])
        # NEGATIVE CONTROLS: non-allowlisted binary and memfd still denied
        t_bad_bin = """
10 openat(AT_FDCWD</>, "/usr/bin/id", O_RDONLY) = 4</usr/bin/id>
10 execveat(4</usr/bin/id>, "", ["id"], 0x0, AT_EMPTY_PATH) = 0
10 +++ exited with 0 +++
"""
        self.assertTrue(self._v3_rules(self._run(t_bad_bin, extra=extra, v3_allow_exec=("/usr/bin/true",))))
        t_memfd = """
10 execveat(3<memfd:evil>, "", ["evil"], 0x0, AT_EMPTY_PATH) = 0
10 +++ exited with 0 +++
"""
        self.assertTrue(self._v3_rules(self._run(t_memfd, extra=extra, v3_allow_exec=("/usr/bin/true",))))

    def test_v3g2_4_sudo_ed_abbrev_superseded_pending_and_clone_new(self):
        # GNU getopt_long --ed/--edi and -sudoedit must be denied directly by _sudo_is_edit_mode
        for argv in (
            '["/usr/bin/sudo", "--ed", "/etc/privsep-shadow"]',
            '["/usr/bin/sudo", "--edi", "/etc/privsep-shadow"]',
            '["-sudoedit", "/etc/privsep-shadow"]',
        ):
            t = f"""
10 execve("/usr/bin/setpriv", ["setpriv"], 0x0) = 0
10 setresuid(1000, 1000, 1000) = 0
10 execve("/usr/bin/sudo", {argv}, 0x0) = 0
10 +++ exited with 0 +++
"""
            ck = self._run(t, v3_initial_role="harness")
            self.assertTrue(any("edit mode" in r["why"] for r in self._v3_rules(ck)), f"{argv}: {ck.records()}")
        # SUPERSEDED_RE must NOT drop leader's pending syscall silently
        t_sup = """
10 clone(child_stack=0x1, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD) = 11
10 openat(AT_FDCWD</>, "/home/mallory/block.fifo", O_WRONLY <unfinished ...>
11 execve("/usr/bin/true", ["true"], 0x0 <unfinished ...>
10 +++ superseded by execve in pid 11 +++
10 <... execve resumed> ) = 0
10 +++ exited with 0 +++
"""
        ck_sup = self._run(t_sup, extra={"/usr/bin/true": ("file", ROOT, ROOT, 0o755)}, v3_allow_exec=("/usr/bin/true",))
        self.assertTrue(any(r["syscall"] == "openat" and "/home/mallory/block.fifo" in (r["requested"] or "")
                            for r in self._v3_rules(ck_sup)), ck_sup.records())
        # CLONE_NEW* must trigger harness error (ok) and V3D (failed)
        ck_c1 = self._run('10 clone(child_stack=NULL, flags=CLONE_NEWNS|SIGCHLD) = 12\n12 +++ exited with 0 +++\n10 +++ exited with 0 +++\n')
        self.assertTrue(any("namespace" in e for e in ck_c1.harness_errors), ck_c1.harness_errors)
        ck_c2 = self._run('10 clone(child_stack=NULL, flags=CLONE_NEWUSER|SIGCHLD) = -1 EPERM (Operation not permitted)\n10 +++ exited with 0 +++\n')
        self.assertTrue(self._v3_rules(ck_c2), ck_c2.records())

    # ---- V3G3-1: a pid with no recorded parent fails closed

    ORPHAN = """
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 clone(child_stack=NULL, flags=CLONE_VFORK|SIGCHLD) = %s
10 +++ killed by SIGKILL +++
11 openat(AT_FDCWD</>, "/root/rev3-secret.txt", O_RDONLY) = 3</root/rev3-secret.txt>
11 openat(AT_FDCWD</>, "/etc/rev3-orphan-marker", O_WRONLY|O_CREAT|O_EXCL, 0600) = 4</etc/rev3-orphan-marker>
11 +++ exited with 0 +++
"""

    def test_v3g3_1_orphan_of_a_lost_clone_is_judged_and_fails_the_run(self):
        extra = {"/root/rev3-secret.txt": ("file", ROOT, ROOT, 0o600)}
        ck = self._run(self.ORPHAN % "?", extra=extra, v3_initial_role="harness")
        self.assertEqual(ck.procs[11].v3_role, "product")
        deny = [r["requested"] for r in self._v3_rules(ck)]
        self.assertIn("/root/rev3-secret.txt", deny)
        self.assertIn("/etc/rev3-orphan-marker", deny)
        ck.check_complete()
        self.assertTrue(any("no recorded parent" in e and "11" in e for e in ck.harness_errors), ck.harness_errors)
        # v2 rules: the creds of an orphan are unknown too; the run fails.
        ck2 = run(self.ORPHAN % "?", extra=extra)
        ck2.check_complete()
        self.assertTrue(any("no recorded parent" in e for e in ck2.harness_errors), ck2.harness_errors)
        # CONTROL: the same child with its clone recorded is linked, inherits
        # the product role, and raises no orphan error.
        ok = self._run(self.ORPHAN % "11", extra=extra, v3_initial_role="harness")
        self.assertEqual(ok.procs[11].v3_role, "product")
        ok.check_complete()
        self.assertFalse(any("no recorded parent" in e for e in ok.harness_errors), ok.harness_errors)

    # ---- V3G4: a child the trace did not follow

    def _clone_v3d(self, ck):
        return [r for r in self._v3_rules(ck) if r["syscall"] in ("clone", "clone3")]

    def _herrs(self, trace, rules="v3-deny", **kw):
        ck = self._run(trace, **kw) if rules == "v3-deny" else run(trace, extra=dict(self.EXTRA), **kw)
        ck.check_complete()
        return ck, ck.harness_errors

    UNTRACED = """
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 %s
10 +++ exited with 0 +++
"""

    def test_v3g4_1_clone_untraced_fails_the_run(self):
        calls = ("clone(child_stack=NULL, flags=CLONE_UNTRACED|SIGCHLD) = 11",
                 "clone(child_stack=NULL, flags=CLONE_VFORK|CLONE_UNTRACED|SIGCHLD) = 11",
                 "clone3({flags=CLONE_VM|CLONE_UNTRACED, exit_signal=SIGCHLD, stack=0x7f00, "
                 "stack_size=0x1000}, 88) = 11",
                 "clone(child_stack=NULL, flags=0x800000|SIGCHLD) = 11")
        for call in calls:
            for rules in ("v3-deny", "v2"):
                ck, errs = self._herrs(self.UNTRACED % call, rules=rules, v3_no_writes=True)
                self.assertTrue(any("CLONE_UNTRACED" in e for e in errs), (call, rules, errs))
                self.assertTrue(any("never appears in the trace" in e and "pid 11" in e for e in errs),
                                (call, rules, errs))
                if rules == "v3-deny":
                    self.assertTrue(self._clone_v3d(ck), (call, ck.records()))
        # Failed or cut short: no child, but the attempt is still a harness
        # error and, for the root product, a V3D.
        for call in ("clone(child_stack=NULL, flags=CLONE_UNTRACED|SIGCHLD) = -1 EINVAL (Invalid argument)",
                     "clone(child_stack=NULL, flags=CLONE_UNTRACED|SIGCHLD) = ?"):
            ck, errs = self._herrs(self.UNTRACED % call, v3_no_writes=True)
            self.assertTrue(any("CLONE_UNTRACED" in e for e in errs), (call, errs))
            self.assertTrue(self._clone_v3d(ck), (call, ck.records()))
        # CONTROL: the same clone without the flag, its child followed.
        ok = self.UNTRACED % "clone(child_stack=NULL, flags=SIGCHLD) = 11" + "11 +++ exited with 0 +++\n"
        ck, errs = self._herrs(ok, v3_no_writes=True)
        self.assertFalse([e for e in errs if "CLONE_UNTRACED" in e or "never appears" in e], errs)
        self.assertFalse(self._clone_v3d(ck), ck.records())

    def test_v3g4_1_any_child_the_trace_never_shows_fails_the_run(self):
        """Whatever the flags: a pid a clone returned that never writes a line."""
        for call in ("clone(child_stack=NULL, flags=SIGCHLD) = 11", "vfork() = 11",
                     "clone3({flags=CLONE_VM, exit_signal=SIGCHLD, stack=0x7f00, stack_size=0x1000}, 88) = 11"):
            for rules in ("v3-deny", "v2"):
                _, errs = self._herrs(self.UNTRACED % call, rules=rules, v3_no_writes=True)
                self.assertTrue(any("never appears in the trace" in e and "pid 11" in e for e in errs),
                                (call, rules, errs))
                # CONTROL: the child's exit line is enough to show it was followed.
                _, errs = self._herrs(self.UNTRACED % call + "11 +++ exited with 0 +++\n", rules=rules,
                                      v3_no_writes=True)
                self.assertFalse([e for e in errs if "never appears" in e], (call, rules, errs))

    def test_v3g4_1_clone_with_no_flags_shown_fails_the_run(self):
        _, errs = self._herrs(self.UNTRACED % "clone(0x7ffd0000) = 11" + "11 +++ exited with 0 +++\n",
                              v3_no_writes=True)
        self.assertTrue(any("shows no flags" in e for e in errs), errs)

    def test_v3g4_2_pid_handed_out_twice_fails_the_run(self):
        trace = """
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 clone(child_stack=NULL, flags=SIGCHLD) = 11
11 +++ exited with 0 +++
10 clone(child_stack=NULL, flags=SIGCHLD) = %s
%s +++ exited with 0 +++
10 +++ exited with 0 +++
"""
        for rules in ("v3-deny", "v2"):
            _, errs = self._herrs(trace % ("11", "11"), rules=rules, v3_no_writes=True)
            self.assertTrue(any("pid reuse" in e and "pid 11" in e for e in errs), (rules, errs))
            # A clone that returns the trace's first pid is the same thing.
            _, errs = self._herrs(trace % ("10", "10"), rules=rules, v3_no_writes=True)
            self.assertTrue(any("pid reuse" in e and "pid 10" in e for e in errs), (rules, errs))
            # CONTROL: a fresh pid.
            _, errs = self._herrs(trace % ("12", "12"), rules=rules, v3_no_writes=True)
            self.assertFalse([e for e in errs if "pid reuse" in e], (rules, errs))

    def test_v3g4_3_orphan_with_only_an_exit_line_fails_the_run(self):
        trace = """
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 clone(child_stack=NULL, flags=SIGCHLD) = %s
10 +++ killed by SIGKILL +++
11 +++ exited with 0 +++
"""
        for rules in ("v3-deny", "v2"):
            _, errs = self._herrs(trace % "?", rules=rules, v3_no_writes=True)
            self.assertTrue(any("no recorded parent" in e and "11" in e for e in errs), (rules, errs))
            _, errs = self._herrs(trace % "11", rules=rules, v3_no_writes=True)
            self.assertFalse([e for e in errs if "no recorded parent" in e], (rules, errs))

    # ---- Decision 14, default deny for the syscalls not judged one by one

    def _one(self, line):
        return self._run(line + "\n10 +++ exited with 0 +++\n", v3_no_writes=True)

    def test_v3_root_syscall_allowlist_denies_the_rest(self):
        """Every SYS_IGNORE syscall off V3_ROOT_SYSCALLS is a V3D for the root
        product, succeeded or failed; every one on it is not."""
        self.assertTrue(check.V3_ROOT_SYSCALLS <= check.SYS_IGNORE)
        self.assertTrue(check.V3_ROOT_SYSCALL_ARGS <= check.SYS_IGNORE)
        denied = sorted(check.SYS_IGNORE - check.V3_ROOT_SYSCALLS - check.V3_ROOT_SYSCALL_ARGS)
        for n in ("settimeofday", "clock_settime", "io_uring_enter", "io_submit", "move_pages",
                  "migrate_pages", "sched_setattr", "sched_setaffinity", "setpriority", "ioprio_set",
                  "setsockopt", "vmsplice", "sync", "personality", "seccomp", "mlockall"):
            self.assertIn(n, denied)
        for n in denied:
            for ret in ("0", "-1 EPERM (Operation not permitted)"):
                ck = self._one("10 %s(0) = %s" % (n, ret))
                self.assertTrue(any(r["syscall"] == n and "v3 root syscall allowlist" in r["why"]
                                    for r in self._v3_rules(ck)), (n, ret, ck.records()))
        for n in sorted(check.V3_ROOT_SYSCALLS):
            self.assertEqual(self._v3_rules(self._one("10 %s(0) = 0" % n)), [], n)

    def test_s3c2fix1_root_copy_beside_asks_the_kernel_version(self):
        """Root's 0600 copy (io.Copy between files) makes uname once before
        copy_file_range (MEASURED in v3-02, fix round 1): no V3D. CONTROL:
        a syscall still off the list (settimeofday) is one."""
        ck = self._one('10 uname({sysname="Linux", nodename="x", ...}) = 0')
        self.assertEqual(self._v3_rules(ck), [])
        ck = self._one("10 settimeofday({tv_sec=0, tv_usec=0}, NULL) = 0")
        self.assertTrue(any("v3 root syscall allowlist" in r["why"] for r in self._v3_rules(ck)))

    XATTR = """
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 openat(AT_FDCWD</>, "/etc/npmrc", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW|O_NOCTTY) = 3</etc/npmrc>
%s
10 close(3</etc/npmrc>) = 0
10 +++ exited with 0 +++
"""

    def _xattr_v3d(self, line):
        return [r for r in self._v3_rules(self._run(self.XATTR % line, v3_no_writes=True)) if r["syscall"] == "fgetxattr"]

    def test_s3c2fix2_root_reads_only_acl_xattrs_of_its_own_fds(self):
        """Root's merges ask whether the file they read has a POSIX ACL
        (S3C2R2-4): fgetxattr of system.posix_acl_access, or _default, on the
        fd root just opened, is no V3D, failed or not (MEASURED in v3-01..04 on
        cd58b4a, one V3D each). CONTROLS: any other name, on the same fd, is
        one; so is an ACL name on an fd root did not open (inherited, dup'd,
        or already closed), or a forked child's read of its parent's fd."""
        for name in ("system.posix_acl_access", "system.posix_acl_default"):
            for ret in ("-1 ENODATA (No data available)", "44"):
                self.assertEqual(self._xattr_v3d('10 fgetxattr(3</etc/npmrc>, "%s", NULL, 0) = %s' % (name, ret)), [], (name, ret))
        for name in ("security.capability", "user.foo", "trusted.overlay.opaque", "security.selinux", "system.posix_acl_accessX"):
            got = self._xattr_v3d('10 fgetxattr(3</etc/npmrc>, "%s", NULL, 0) = -1 ENODATA (No data available)' % name)
            self.assertTrue(got and "only system.posix_acl_access and system.posix_acl_default" in got[0]["why"], (name, got))
        # An fd root did not open: one it inherited (never opened in the trace).
        got = self._xattr_v3d('10 fgetxattr(5</etc/shadow>, "system.posix_acl_access", NULL, 0) = -1 ENODATA (No data available)')
        self.assertTrue(got and "did not open itself" in got[0]["why"], got)
        # A dup of its own fd is not an fd it opened.
        got = self._xattr_v3d('10 dup(3</etc/npmrc>) = 4</etc/npmrc>\n'
                              '10 fgetxattr(4</etc/npmrc>, "system.posix_acl_access", NULL, 0) = -1 ENODATA (No data available)')
        self.assertTrue(got and "did not open itself" in got[0]["why"], got)
        # Closed, then the number names something else (strace's view differs).
        got = self._xattr_v3d('10 close(3</etc/npmrc>) = 0\n'
                              '10 fgetxattr(3</etc/shadow>, "system.posix_acl_access", NULL, 0) = -1 ENODATA (No data available)')
        self.assertTrue(got and "did not open itself" in got[0]["why"], got)
        # A forked child (no CLONE_FILES) reading its parent's fd.
        got = self._xattr_v3d('10 clone(child_stack=NULL, flags=SIGCHLD) = 11\n'
                              '11 fgetxattr(3</etc/npmrc>, "system.posix_acl_access", NULL, 0) = -1 ENODATA (No data available)\n'
                              '11 +++ exited with 0 +++')
        self.assertTrue(got and "did not open itself" in got[0]["why"], got)
        # A thread (CLONE_FILES) shares the fd table: its read is the process's own.
        got = self._xattr_v3d('10 clone(child_stack=0x1, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD) = 11\n'
                              '11 fgetxattr(3</etc/npmrc>, "system.posix_acl_access", NULL, 0) = -1 ENODATA (No data available)\n'
                              '11 +++ exited with 0 +++')
        self.assertEqual(got, [])

    def test_v3_root_syscall_allowlist_is_v3_deny_only(self):
        ck = run("10 settimeofday({tv_sec=0, tv_usec=0}, NULL) = 0\n10 io_uring_enter(3, 1, 0, 0, NULL, 8) = 1\n"
                 "10 +++ exited with 0 +++\n", rules="v2")
        self.assertEqual(rules(ck), [])

    def test_v3_root_syscalls_naming_a_target_only_for_itself(self):
        ok = """
10 clone(child_stack=0x1, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD) = 11
10 prlimit64(0, RLIMIT_NOFILE, NULL, {rlim_cur=1024, rlim_max=512*1024}) = 0
10 prlimit64(10, RLIMIT_NOFILE, {rlim_cur=1024, rlim_max=1024}, NULL) = 0
11 prlimit64(11, RLIMIT_NOFILE, NULL, {rlim_cur=1024, rlim_max=1024}) = 0
10 sched_getaffinity(0, 8192, [0 1 2 3]) = 8
10 prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, 0x7000, 4096, "Go: heap") = 0
11 +++ exited with 0 +++
10 +++ exited with 0 +++
"""
        self.assertEqual(self._v3_rules(self._run(ok, v3_no_writes=True)), [])
        for label, line in [
            ("prlimit64-other", "10 prlimit64(40, RLIMIT_NOFILE, {rlim_cur=1, rlim_max=1}, NULL) = 0"),
            ("prlimit64-other-failed", "10 prlimit64(40, RLIMIT_NOFILE, {rlim_cur=1, rlim_max=1}, NULL) = -1 ESRCH (No such process)"),
            ("sched_getaffinity-other", "10 sched_getaffinity(40, 8192, [0]) = 8"),
            ("prctl-dumpable", "10 prctl(PR_SET_DUMPABLE, SUID_DUMP_USER) = 0"),
            ("prctl-ptracer", "10 prctl(PR_SET_PTRACER, 40) = 0"),
            ("prctl-failed", "10 prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_SYS_ADMIN) = -1 EPERM (Operation not permitted)"),
        ]:
            self.assertTrue(self._v3_rules(self._one(line)), label)

    def test_v3_root_ioctl_and_fcntl_commands(self):
        """The real sch makes no ioctl as root, and only these fcntl commands:
        a terminal ioctl (TIOCSTI) or an fcntl that signals another process
        (F_SETOWN, F_SETSIG, O_ASYNC) or watches a dir (F_NOTIFY) is a V3D."""
        for label, line in [
            ("tiocsti", '10 ioctl(0</dev/pts/0>, TIOCSTI, "x") = 0'),
            ("tiocsti-failed", '10 ioctl(0</dev/pts/0>, TIOCSTI, "x") = -1 EIO (Input/output error)'),
            ("tcgets", "10 ioctl(1</dev/pts/0>, TCGETS, {c_iflag=ICRNL}) = 0"),
            ("setown", "10 fcntl(1</dev/pts/0>, F_SETOWN, 40) = 0"),
            ("setown-failed", "10 fcntl(1</dev/pts/0>, F_SETOWN, 40) = -1 EPERM (Operation not permitted)"),
            ("setown-ex", "10 fcntl(1</dev/pts/0>, F_SETOWN_EX, {type=F_OWNER_PID, pid=40}) = 0"),
            ("setsig", "10 fcntl(1</dev/pts/0>, F_SETSIG, SIGKILL) = 0"),
            ("setfl-async", "10 fcntl(1</dev/pts/0>, F_SETFL, O_RDWR|O_ASYNC) = 0"),
            ("notify", "10 fcntl(3</etc>, F_NOTIFY, DN_MODIFY) = 0"),
            ("setlease", "10 fcntl(3</etc/hosts>, F_SETLEASE, F_WRLCK) = 0"),
        ]:
            self.assertTrue(self._v3_rules(self._one(line)), label)
        ok = """
10 fcntl(0</dev/null>, F_GETFD) = 0
10 fcntl(3</etc/hosts>, F_SETFD, FD_CLOEXEC) = 0
10 fcntl(3</etc/hosts>, F_GETFL) = 0x8000 (flags O_RDONLY|O_LARGEFILE)
10 fcntl(3</etc/hosts>, F_SETFL, O_RDONLY|O_NONBLOCK|O_LARGEFILE) = 0
10 fcntl(3</etc/hosts>, F_DUPFD_CLOEXEC, 0) = 4</etc/hosts>
10 +++ exited with 0 +++
"""
        self.assertEqual(self._v3_rules(self._run(ok, v3_no_writes=True)), [])

    # ---- S3C2-1: root keeps the group of a file it merges into. The chown
    # rule allows a group other than root's only on a new .sch-tmp-* file root
    # made, and that file may replace only a file of the same group.

    MERGE = """
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 openat(AT_FDCWD</>, "/etc", O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) = 5</etc>
10 openat(5</etc>, "npmrc", O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 6</etc/npmrc>
10 openat(5</etc>, ".sch-tmp-0123456789abcdef", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) = 7</etc/.sch-tmp-0123456789abcdef>
10 fchown(7</etc/.sch-tmp-0123456789abcdef>, %s) = 0
10 fchmod(7</etc/.sch-tmp-0123456789abcdef>, 0640) = 0
10 renameat2(5</etc>, ".sch-tmp-0123456789abcdef", 5</etc>, "%s", %s) = 0
10 +++ exited with 0 +++
"""

    def _merge(self, ug, dest="npmrc", flags="0", gid=42, target="/etc/npmrc"):
        kw = {"extra": {target: ("file", ROOT, gid, 0o640, "//c/:_authToken=x\n")}} if gid is not None else {}
        return self._run(self.MERGE % (ug, dest, flags), v3_initial_role="harness", **kw)

    def test_s3c2_1_root_keeps_the_merged_files_group(self):
        self.assertEqual(self._v3_rules(self._merge("0, 42")), [])
        self.assertEqual(self._v3_rules(self._merge("-1, 42")), [])
        # CONTROL: root's own group, as before.
        self.assertEqual(self._v3_rules(self._merge("0, 0", gid=ROOT)), [])

    # ---- S3C2R2-2: the chown door is for a new temp file's only name, and a
    # file root gave another group gains a name only by the bound rename, never
    # by a hard link (review 2's r2c and r3c).
    LINK_GIVEAWAY = """
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 openat(AT_FDCWD</>, "/etc", O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) = 5</etc>
10 openat(5</etc>, ".sch-tmp-0123456789abcdef", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) = 7</etc/.sch-tmp-0123456789abcdef>
10 fchown(7</etc/.sch-tmp-0123456789abcdef>, 0, %s) = 0
10 fchmod(7</etc/.sch-tmp-0123456789abcdef>, 0640) = 0
10 linkat(5</etc>, ".sch-tmp-0123456789abcdef", 5</etc>, "pip.conf", 0) = 0
10 unlinkat(5</etc>, ".sch-tmp-0123456789abcdef", 0) = 0
10 +++ exited with 0 +++
"""
    LINK_RENAME_CHOWN = """
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 openat(AT_FDCWD</>, "/etc", O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) = 5</etc>
10 openat(5</etc>, ".sch-tmp-0123456789abcdef", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) = 7</etc/.sch-tmp-0123456789abcdef>
10 fchown(7</etc/.sch-tmp-0123456789abcdef>, 0, 0) = 0
10 fchmod(7</etc/.sch-tmp-0123456789abcdef>, 0640) = 0
10 linkat(5</etc>, ".sch-tmp-0123456789abcdef", 5</etc>, ".sch-tmp-fedcba9876543210", 0) = 0
10 renameat(5</etc>, ".sch-tmp-fedcba9876543210", 5</etc>, "environment") = 0
10 fchown(7</etc/.sch-tmp-0123456789abcdef>, 0, %s) = 0
10 unlinkat(5</etc>, ".sch-tmp-0123456789abcdef", 0) = 0
10 +++ exited with 0 +++
"""

    def test_s3c2r2_2_link_giveaways_denied(self):
        ck = self._run(self.LINK_GIVEAWAY % "1001", v3_initial_role="harness")
        self.assertTrue(any("pip.conf" in r["why"] and "group 1001" in r["why"] for r in self._v3_rules(ck)),
                        ck.records())
        env = {"/etc/environment": ("file", ROOT, ROOT, 0o644, "PATH=/usr/bin\n")}
        ck = self._run(self.LINK_RENAME_CHOWN % "1001", extra=env, v3_initial_role="harness")
        self.assertTrue(any("non-root owner (0, 1001) (it has 2 names" in r["why"] for r in self._v3_rules(ck)),
                        ck.records())

    def test_s3c2r2_2_link_controls(self):
        # CONTROL: the same programs keeping root's group, and the product's
        # own merge (one name, then the bound rename) are not denied.
        self.assertEqual(self._v3_rules(self._run(self.LINK_GIVEAWAY % "0", v3_initial_role="harness")), [])
        env = {"/etc/environment": ("file", ROOT, ROOT, 0o644, "PATH=/usr/bin\n")}
        self.assertEqual(self._v3_rules(self._run(self.LINK_RENAME_CHOWN % "0", extra=env,
                                                  v3_initial_role="harness")), [])
        self.assertEqual(self._v3_rules(self._merge("0, 42")), [])

    # ---- S3C2R3-1: the chown door is judged by the inode the fd holds, not by
    # the name it had: after a hard link and an unlink (or a rename over the
    # temp name), the fd holds a file that now has another name, and -yy still
    # shows the old temp name, with `(deleted)` after it. Review 3's x0b (the
    # control), x1b, x2b and x3b.
    T1 = "/etc/.sch-tmp-1111111111111111"
    DD_HEAD = """
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 openat(AT_FDCWD</>, "/etc", O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) = 3</etc>
"""
    DD_TEMP = """10 openat(3</etc>, ".sch-tmp-1111111111111111", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) = 4</etc/.sch-tmp-1111111111111111>
10 write(4</etc/.sch-tmp-1111111111111111>, "[global]\n", 9) = 9
10 fchmod(4</etc/.sch-tmp-1111111111111111>, 0640) = 0
"""
    DD_CASES = {
        # x0b: linked to pip.conf, the temp name unlinked, not re-created.
        "x0b": ('10 linkat(3</etc>, ".sch-tmp-1111111111111111", 3</etc>, "pip.conf", 0) = 0\n'
                '10 unlinkat(3</etc>, ".sch-tmp-1111111111111111", 0) = 0\n'),
        # x1b: as x0b, then a new temp file made under the old name.
        "x1b": ('10 linkat(3</etc>, ".sch-tmp-1111111111111111", 3</etc>, "pip.conf", 0) = 0\n'
                '10 unlinkat(3</etc>, ".sch-tmp-1111111111111111", 0) = 0\n'
                '10 openat(3</etc>, ".sch-tmp-1111111111111111", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) = 5</etc/.sch-tmp-1111111111111111>\n'),
        # x2b: the file reaches /etc/environment through a second temp name
        # and the bound rename, then the temp name is re-created.
        "x2b": ('10 linkat(3</etc>, ".sch-tmp-1111111111111111", 3</etc>, ".sch-tmp-2222222222222222", 0) = 0\n'
                '10 renameat(3</etc>, ".sch-tmp-2222222222222222", 3</etc>, "environment") = 0\n'
                '10 unlinkat(3</etc>, ".sch-tmp-1111111111111111", 0) = 0\n'
                '10 openat(3</etc>, ".sch-tmp-1111111111111111", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) = 5</etc/.sch-tmp-1111111111111111>\n'),
        # x3b: linked to pip.conf, then a new temp file renamed over the name.
        "x3b": ('10 linkat(3</etc>, ".sch-tmp-1111111111111111", 3</etc>, "pip.conf", 0) = 0\n'
                '10 openat(3</etc>, ".sch-tmp-2222222222222222", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) = 5</etc/.sch-tmp-2222222222222222>\n'
                '10 renameat(3</etc>, ".sch-tmp-2222222222222222", 3</etc>, ".sch-tmp-1111111111111111") = 0\n'),
    }

    def _dd(self, case, chown="fchown(4</etc/.sch-tmp-1111111111111111>(deleted), 0, 1001)"):
        env = {"/etc/environment": ("file", ROOT, ROOT, 0o644, "PATH=/usr/bin\n")}
        t = self.DD_HEAD + self.DD_TEMP + self.DD_CASES[case] + "10 %s = 0\n10 +++ exited with 0 +++\n" % chown
        return self._run(t, extra=env, v3_initial_role="harness")

    def test_s3c2r3_1_deleted_dentry_chown_denied(self):
        # CONTROL (mutant): the checker before this round looked the fd's old
        # name up in the model, found the new temp file there (x1b, x2b, x3b)
        # and let the group through to pip.conf or /etc/environment.
        for case in ("x0b", "x1b", "x2b", "x3b"):
            for chown in ("fchown(4</etc/.sch-tmp-1111111111111111>(deleted), 0, 1001)",
                          "fchown(4</etc/.sch-tmp-1111111111111111>, 0, 1001)",
                          'fchownat(4</etc/.sch-tmp-1111111111111111>(deleted), "", 0, 1001, AT_EMPTY_PATH)'):
                with self.subTest(case=case, chown=chown):
                    ck = self._dd(case, chown)
                    rs = self._v3_rules(ck)
                    self.assertTrue(any("non-root owner (0, 1001)" in r["why"] for r in rs), ck.records())

    def test_s3c2r3_1_model_follows_the_inode(self):
        # The replayed chown lands on the file the fd holds (pip.conf), not on
        # the new temp file that took its old name.
        ck = self._dd("x1b")
        self.assertEqual(ck.model.lookup("/etc/pip.conf").gid, 1001)
        self.assertEqual(ck.model.lookup(self.T1).gid, ROOT)

    def test_s3c2r3_1_controls(self):
        # CONTROL: a chown of the new temp file itself, by its fd or by its
        # name, is the door's own use and passes, as do root's group and the
        # product's merge.
        for case in ("x1b", "x2b"):
            for chown in ("fchown(5</etc/.sch-tmp-1111111111111111>, 0, 1001)",
                          'fchownat(3</etc>, ".sch-tmp-1111111111111111", 0, 1001, AT_SYMLINK_NOFOLLOW)'):
                with self.subTest(case=case, chown=chown):
                    self.assertEqual(self._v3_rules(self._dd(case, chown)), [])
        for case in ("x0b", "x1b", "x2b", "x3b"):
            with self.subTest(case=case, gid=0):
                self.assertEqual(self._v3_rules(self._dd(case, "fchown(4</etc/.sch-tmp-1111111111111111>(deleted), 0, 0)")), [])
        self.assertEqual(self._v3_rules(self._merge("0, 42")), [])
        self.assertEqual(self._v3_rules(self._merge("-1, 42")), [])
        # The fd of a temp file renamed to another temp name still holds it.
        t = (self.DD_HEAD + self.DD_TEMP +
             '10 renameat(3</etc>, ".sch-tmp-1111111111111111", 3</etc>, ".sch-tmp-2222222222222222") = 0\n'
             '10 fchown(4</etc/.sch-tmp-2222222222222222>, 0, 42) = 0\n'
             '10 renameat(3</etc>, ".sch-tmp-2222222222222222", 3</etc>, "npmrc") = 0\n'
             '10 +++ exited with 0 +++\n')
        self.assertEqual(self._v3_rules(self._run(t, extra={"/etc/npmrc": ("file", ROOT, 42, 0o640, "x\n")},
                                                  v3_initial_role="harness")), [])

    def test_s3c2r3_1_temp_name_alone_is_not_enough(self):
        # A file root made without O_EXCL, or under another name, and renamed
        # to a temp name is not a new temp file: its group stays root's. So is
        # a temp file a dup of its fd reaches (the door is the fd root's
        # O_CREAT|O_EXCL open returned). The old checker allowed the first two.
        made = ('10 openat(3</etc>, "x.conf", O_WRONLY|O_CREAT|O_NOFOLLOW|O_CLOEXEC, 0600) = 4</etc/x.conf>\n'
                '10 renameat(3</etc>, "x.conf", 3</etc>, ".sch-tmp-1111111111111111") = 0\n')
        for chown in ("fchown(4</etc/.sch-tmp-1111111111111111>, 0, 1001)",
                      'fchownat(3</etc>, ".sch-tmp-1111111111111111", 0, 1001, AT_SYMLINK_NOFOLLOW)'):
            with self.subTest(chown=chown):
                t = self.DD_HEAD + made + "10 %s = 0\n10 +++ exited with 0 +++\n" % chown
                rs = self._v3_rules(self._run(t, v3_initial_role="harness"))
                self.assertTrue(any("non-root owner (0, 1001)" in r["why"] for r in rs), rs)
        t = (self.DD_HEAD + self.DD_TEMP +
             '10 dup(4</etc/.sch-tmp-1111111111111111>) = 6</etc/.sch-tmp-1111111111111111>\n'
             '10 fchown(6</etc/.sch-tmp-1111111111111111>, 0, 1001) = 0\n10 +++ exited with 0 +++\n')
        rs = self._v3_rules(self._run(t, v3_initial_role="harness"))
        self.assertTrue(any("non-root owner (0, 1001)" in r["why"] for r in rs), rs)

    # ---- CHK1-1: the link rule judges the inode the source fd holds (fdnode),
    # not the node now at the fd's old name. Review 2d-checker-1's J5 route:
    # the temp file gets a second temp name, loses its first, is given group
    # 1001 by a path chown (the door's own use), and is then hard-linked to
    # pip.conf through its old fd, which -yy shows by the old name, now taken
    # by a new temp file of root's group.
    CHK1_1_LINK = (
        '10 linkat(3</etc>, ".sch-tmp-1111111111111111", 3</etc>, ".sch-tmp-2222222222222222", 0) = 0\n'
        '10 unlinkat(3</etc>, ".sch-tmp-1111111111111111", 0) = 0\n'
        '10 fchownat(3</etc>, ".sch-tmp-2222222222222222", 0, %s, AT_SYMLINK_NOFOLLOW) = 0\n'
        '10 openat(3</etc>, ".sch-tmp-1111111111111111", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) = 5</etc/.sch-tmp-1111111111111111>\n'
        '10 linkat(%s, "", 3</etc>, "pip.conf", AT_EMPTY_PATH) = 0\n'
        '10 +++ exited with 0 +++\n')

    def _chk1_1(self, gid, src):
        env = {"/etc/environment": ("file", ROOT, ROOT, 0o644, "PATH=/usr/bin\n")}
        t = self.DD_HEAD + self.DD_TEMP + self.CHK1_1_LINK % (gid, src)
        return self._run(t, extra=env, v3_initial_role="harness")

    def test_chk1_1_link_through_old_fd_judged_by_its_inode(self):
        # CONTROL (mutant J5, `node = self.model.lookup(ores) if ores else
        # None`): the checker then judged the new temp file at the old name,
        # of root's group, and passed the link.
        for src in ("4</etc/.sch-tmp-1111111111111111>(deleted)", "4</etc/.sch-tmp-1111111111111111>"):
            with self.subTest(src=src):
                ck = self._chk1_1(1001, src)
                rs = self._v3_rules(ck)
                self.assertTrue(any("linkat gave a file it made with group 1001 the name /etc/pip.conf" in r["why"]
                                    for r in rs), ck.records())
                self.assertEqual(ck.model.lookup("/etc/pip.conf").gid, 1001)

    def test_chk1_1_controls(self):
        # CONTROL: the same route with root's group, and a link of the new
        # temp file (fd 5, root's group), pass: the rule tells the two inodes
        # apart, it does not refuse a link through an fd.
        self.assertEqual(self._v3_rules(self._chk1_1(0, "4</etc/.sch-tmp-1111111111111111>(deleted)")), [])
        self.assertEqual(self._v3_rules(self._chk1_1(1001, "5</etc/.sch-tmp-1111111111111111>")), [])

    # ---- CHK1-6: getxattrat with AT_EMPTY_PATH is fgetxattr on that fd, and
    # gets its rule: only an fd the root product opened itself. Review
    # 2d-checker-1's X4 (an inherited fd 0) and X4c (its fgetxattr control).
    def _xattr(self, line):
        env = {"/etc/environment": ("file", ROOT, ROOT, 0o644, "PATH=/usr/bin\n")}
        return self._run(line + "10 +++ exited with 0 +++\n", extra=env, v3_no_writes=True)

    def test_chk1_6_getxattrat_empty_path_needs_own_fd(self):
        # CONTROL: on 2aae22e X4 passed (judged by allow_read alone).
        for line in ('10 getxattrat(0</etc/environment>, "", AT_EMPTY_PATH, "system.posix_acl_access", NULL, 0) = -1 ENODATA (No data available)\n',
                     '10 getxattrat(0</etc/environment>, "", AT_EMPTY_PATH, "system.posix_acl_access", NULL, 0) = 0\n',
                     '10 fgetxattr(0</etc/environment>, "system.posix_acl_access", NULL, 0) = -1 ENODATA (No data available)\n'):
            with self.subTest(line=line):
                rs = self._v3_rules(self._xattr(line))
                self.assertTrue(any("on fd 0, which it did not open itself" in r["why"] for r in rs), rs)

    def test_chk1_6_controls(self):
        # CONTROL: on an fd it opened, both forms pass; a path getxattrat is
        # judged by the path, as before.
        opened = '10 openat(AT_FDCWD</>, "/etc/environment", O_RDONLY|O_CLOEXEC) = 3</etc/environment>\n'
        for line in ('10 getxattrat(3</etc/environment>, "", AT_EMPTY_PATH, "system.posix_acl_access", NULL, 0) = -1 ENODATA (No data available)\n',
                     '10 fgetxattr(3</etc/environment>, "system.posix_acl_access", NULL, 0) = -1 ENODATA (No data available)\n',
                     '10 getxattrat(AT_FDCWD</>, "/etc/environment", 0, "system.posix_acl_access", NULL, 0) = -1 ENODATA (No data available)\n'):
            with self.subTest(line=line):
                self.assertEqual(self._v3_rules(self._xattr(opened + line)), [])

    # ---- CHK1-4: R3-10 was proven on strace 6.8; a trace from any other
    # strace, or from one whose version the harness could not read, is a
    # harness error. incontainer.sh passes the first line of `strace -V`.
    def _main_herr(self, *extra):
        import contextlib, io, tempfile
        with tempfile.TemporaryDirectory() as td:
            trace, js = os.path.join(td, "trace.txt"), os.path.join(td, "v.json")
            open(trace, "w").close()
            with contextlib.redirect_stdout(io.StringIO()):
                rc = check.main(["--trace", trace, "--no-strict", "--json", js] + list(extra))
            with open(js) as f:
                return rc, json.load(f)["harness_errors"]

    def test_chk1_4_strace_version_gate(self):
        for line in ("strace -- version 6.9", "strace -- version 6.8.1", "strace -- version 6.18", "",
                     "strace -- version 6.8 extra", "strace: unrecognized option"):
            with self.subTest(line=line):
                self.assertIsNotNone(check.strace_version_error(line))
                rc, herr = self._main_herr("--strace-version", line)
                self.assertEqual(rc, 2)
                self.assertTrue(any("R3_10_PROVEN_STRACE" in e for e in herr), herr)

    def test_chk1_4_controls(self):
        # CONTROL: the proven version passes the gate (strace 6.8 prints
        # `strace -- version 6.8` first, MEASURED on the pinned image).
        self.assertEqual(check.R3_10_PROVEN_STRACE, ("6.8",))
        self.assertIsNone(check.strace_version_error("strace -- version 6.8"))
        self.assertIsNone(check.strace_version_error("strace -- version 6.8\n"))
        _, herr = self._main_herr("--strace-version", "strace -- version 6.8")
        self.assertFalse(any("R3_10_PROVEN_STRACE" in e for e in herr), herr)

    def test_cln1_8_strace_version_is_required(self):
        # CLN1-8: on 50e5a8c a caller that left out --strace-version was not
        # judged at all, so a new caller that forgot it ran on any strace. It
        # is now a harness error (rc 2).
        rc, herr = self._main_herr()
        self.assertEqual(rc, 2)
        self.assertTrue(any(e.startswith("no --strace-version") and "R3_10_PROVEN_STRACE" in e for e in herr), herr)

    def test_s3c2_1_group_giveaway_still_denied(self):
        # The new file replaces a file of another group (root's), or creates
        # one, or swaps with one: the group was given away.
        for ck, why in ((self._merge("0, 42", gid=ROOT), "whose group was 0"),
                        (self._merge("0, 42", gid=None), "which did not exist"),
                        (self._merge("0, 42", dest="pip.conf", gid=None), "which did not exist"),
                        (self._merge("0, 42", flags="RENAME_EXCHANGE"), "whose group was 42")):
            self.assertTrue(any(why in r["why"] for r in self._v3_rules(ck)), ck.records())
        # A non-root owner, on a temp file too.
        self.assertTrue(self._v3_rules(self._merge("1000, 42")))
        self.assertTrue(self._v3_rules(self._merge("1000, -1")))
        # A group other than root's on a file root did not just make.
        t = """
10 execve("/usr/local/bin/sch", ["/usr/local/bin/sch", "root-apply"], 0x0) = 0
10 openat(AT_FDCWD</>, "/etc/npmrc", O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 6</etc/npmrc>
10 fchown(6</etc/npmrc>, 0, 1000) = 0
10 +++ exited with 0 +++
"""
        ck = self._run(t, extra={"/etc/npmrc": ("file", ROOT, ROOT, 0o640, "x")}, v3_initial_role="harness")
        self.assertTrue(any("non-root owner" in r["why"] for r in self._v3_rules(ck)), ck.records())


if __name__ == "__main__":
    unittest.main()
