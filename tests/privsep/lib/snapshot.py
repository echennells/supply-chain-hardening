#!/usr/bin/python3 -IS
"""snapshot.py <out.jsonl>: owner, mode, type and link target of every entry
in the container's filesystem, taken just before the traced entry starts.

The checker loads it into a model and replays the trace's changes on it, so
each syscall is judged on the filesystem as it was at that moment (a temp dir
or a link removed later is still seen). Files that accounts other than root
own get a sha256 (up to 64 MB): the checker's provenance test compares what
root later runs with them.

Walks / without crossing into the pseudo filesystems (/proc, /sys, /dev except
/dev/shm and /dev/mqueue) or the harness's own mounts and state (/results,
/src, /var/lib/privsep, /run/privsep). One JSON object per line:
  {"p": path, "k": dir|file|link|other, "u": uid, "g": gid, "m": mode,
   "t": link target, "i": "dev:ino" (hard links), "n": nlink, "h": sha256}
"""
import hashlib
import json
import os
import stat
import sys

SKIP = {"/proc", "/sys", "/results", "/src", "/var/lib/privsep", "/run/privsep"}
DEV_KEEP = {"/dev/shm", "/dev/mqueue"}
HASH_MAX = 64 << 20


def kind(m):
    if stat.S_ISLNK(m):
        return "link"
    if stat.S_ISDIR(m):
        return "dir"
    if stat.S_ISREG(m):
        return "file"
    return "other"


def entry(path, st):
    k = kind(st.st_mode)
    r = {"p": path, "k": k, "u": st.st_uid, "g": st.st_gid, "m": stat.S_IMODE(st.st_mode),
         "n": st.st_nlink}
    if k == "link":
        try:
            r["t"] = os.readlink(path)
        except OSError:
            r["t"] = ""
    if k == "file" and st.st_nlink > 1:
        r["i"] = "%d:%d" % (st.st_dev, st.st_ino)
    if k == "file" and (st.st_uid != 0 or (stat.S_IMODE(st.st_mode) & 0o002)) and st.st_size <= HASH_MAX:
        try:
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            r["h"] = h.hexdigest()
        except OSError:
            pass
    return r


def main():
    out = sys.argv[1]
    n = 0
    with open(out, "w", encoding="utf-8", errors="surrogateescape") as f:
        def emit(path):
            nonlocal n
            try:
                st = os.lstat(path)
            except OSError:
                return None
            f.write(json.dumps(entry(path, st), ensure_ascii=False) + "\n")
            n += 1
            return st
        emit("/")
        stack = ["/"]
        while stack:
            d = stack.pop()
            try:
                names = sorted(os.listdir(d))
            except OSError:
                continue
            for name in names:
                path = (d.rstrip("/") + "/" + name)
                if path in SKIP:
                    continue
                if path == "/dev":
                    st = emit(path)
                    for keep in sorted(DEV_KEEP):
                        if os.path.isdir(keep):
                            emit(keep)
                            stack.append(keep)
                    continue
                st = emit(path)
                if st is not None and stat.S_ISDIR(st.st_mode):
                    stack.append(path)
    print("snapshot: %d entries -> %s" % (n, out))


if __name__ == "__main__":
    main()
