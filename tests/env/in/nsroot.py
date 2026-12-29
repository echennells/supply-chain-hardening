#!/usr/bin/env python3
"""nsroot.py [--keep-groups] OUTER COUNT command...: run a command as uid 0 of a new user namespace.

The namespace maps its ids 0..COUNT-1 to this namespace's OUTER..OUTER+COUNT-1,
for users and for groups. With OUTER=1 and COUNT=65535 that is the shape of the
Hatch VM: root with root's capabilities, the overflow id (65534) inside the map,
and every id from 65536 up outside it.

The child makes the namespace and waits; this process, which made the child and
so owns the namespace, writes the maps; the child then becomes uid 0 and runs
the command. Nothing is executed between making the namespace and becoming its
uid 0, so the child keeps the capabilities it needs for that. (unshare(1) can do
this with --map-users, but some versions need newuidmap for it.)

The command gets gid 0 and no other group. With --keep-groups it keeps the
supplementary groups this process has: a group the map leaves out then reads as
the overflow id inside, and the kernel still grants what that group grants.
"""
import os
import sys

keep_groups = sys.argv[1:2] == ["--keep-groups"]
if keep_groups:
    del sys.argv[1]
outer, count = int(sys.argv[1]), int(sys.argv[2])
ready_r, ready_w = os.pipe()
go_r, go_w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(ready_r)
    os.close(go_w)
    os.unshare(os.CLONE_NEWUSER)
    os.write(ready_w, b"x")
    os.close(ready_w)
    if os.read(go_r, 1) != b"x":
        os._exit(125)
    os.close(go_r)
    if not keep_groups:
        os.setgroups([])
    os.setgid(0)
    os.setuid(0)
    os.execvp(sys.argv[3], sys.argv[3:])
os.close(ready_w)
os.close(go_r)
if os.read(ready_r, 1) != b"x":
    sys.exit("nsroot.py: the child did not make its user namespace")
for name in ("uid_map", "gid_map"):
    with open("/proc/%d/%s" % (pid, name), "w") as fh:
        fh.write("0 %d %d\n" % (outer, count))
os.write(go_w, b"x")
_, status = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(status))
