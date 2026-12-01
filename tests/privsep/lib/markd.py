#!/usr/bin/python3 -IS
"""The trap listener: the only writer of the marker log.

A trap that fires runs /usr/local/bin/privsep-mark, which connects to
/run/privsep/mark.sock and sends the trap's id. The listener does not take
the sender's word for who it is: it asks the kernel (SO_PEERCRED) for the
connecting process's pid, uid and gid, and writes that. Each record carries
an HMAC-SHA256 under a key only root can read (/var/lib/privsep/key), so a
line anyone else puts in the log, root included if it is tricked into
writing there, fails the checker's authentication.

    /run/privsep/           0755 root   (nobody else can replace the socket)
    /run/privsep/mark.sock  0666        (anyone can report)
    /var/lib/privsep/       0700 root   the log, the key, the control socket

The harness (root, outside the trace) marks phases through ctl.sock:
"phase setup", "phase entry", "phase done", then "heartbeat" as the last
record: the checker requires all of them, a gapless sequence, an unbroken
HMAC chain (each record MACs the previous record's MAC), and the start and
end canary marks the entry runner sends, so a listener that died, a log cut
short and a line deleted are all harness errors, not silence.
"""

import hashlib
import hmac
import json
import os
import selectors
import socket
import struct
import sys
import time

RUN = "/run/privsep"
PRIV = "/var/lib/privsep"
SOCK = RUN + "/mark.sock"
CTL = PRIV + "/ctl.sock"
LOG = PRIV + "/markers.log"
KEY = PRIV + "/key"


def ancestry(pid, depth=6):
    out = []
    while pid and pid > 1 and depth > 0:
        try:
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
            with open("/proc/%d/status" % pid) as f:
                st = dict(l.split(":", 1) for l in f if ":" in l)
            uid = int(st.get("Uid", "-1").split()[1])
            ppid = int(st.get("PPid", "0").strip())
        except (OSError, ValueError, IndexError):
            break
        out.append({"pid": pid, "euid": uid, "argv": argv[:4]})
        pid = ppid
        depth -= 1
    return out


def main():
    os.umask(0o077)
    os.makedirs(PRIV, mode=0o700, exist_ok=True)
    os.chmod(PRIV, 0o700)
    os.makedirs(RUN, mode=0o755, exist_ok=True)
    os.chmod(RUN, 0o755)
    key = os.urandom(32).hex().encode()
    fd = os.open(KEY, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    os.write(fd, key)
    os.close(fd)
    log = os.open(LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)

    for p in (SOCK, CTL):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
    mark = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    mark.bind(SOCK)
    os.chmod(SOCK, 0o666)
    mark.listen(64)
    ctl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ctl.bind(CTL)
    os.chmod(CTL, 0o600)
    ctl.listen(4)

    seq = [0]
    prev = ["0" * 64]

    def write(rec):
        # Each record carries its sequence number and the previous record's MAC,
        # and is MACed with them: a deleted, reordered or edited line breaks the
        # chain, and a cut tail loses the closing heartbeat.
        seq[0] += 1
        rec["seq"] = seq[0]
        rec["prev"] = prev[0]
        rec["t"] = int(time.time() * 1000)
        body = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()
        mac = hmac.new(key, body, hashlib.sha256).hexdigest()
        rec["hmac"] = mac
        prev[0] = mac
        os.write(log, json.dumps(rec, sort_keys=True).encode() + b"\n")
        os.fsync(log)

    ctl_token = os.environ.get("PRIVSEP_CTL_TOKEN", "")
    # Strict monotonic phase state machine (R2-10): setup -> entry -> done -> heartbeat.
    cur_phase = ["setup"]
    next_phase = {"setup": "entry", "entry": "done"}
    write({"kind": "phase", "phase": "setup"})
    sel = selectors.DefaultSelector()
    sel.register(mark, selectors.EVENT_READ, "mark")
    sel.register(ctl, selectors.EVENT_READ, "ctl")
    fmt = "3i"
    while True:
        for k, _ in sel.select():
            conn, _ = k.fileobj.accept()
            try:
                conn.settimeout(3)
                pid, uid, gid = struct.unpack(fmt, conn.getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize(fmt)))
                data = b""
                while len(data) < 4096:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                msg = data.decode("utf-8", "replace").replace("\n", "\\n").strip()[:2000]
                if k.data == "ctl":
                    if uid != 0:
                        conn.sendall(b"err")
                        continue
                    if ctl_token:
                        parts = msg.split(" ", 1)
                        if len(parts) != 2 or not hmac.compare_digest(parts[0], ctl_token):
                            conn.sendall(b"err")
                            continue
                        cmd = parts[1].strip()
                    else:
                        cmd = msg
                    if cmd.startswith("phase "):
                        want = cmd[6:].strip()
                        if next_phase.get(cur_phase[0]) != want:
                            conn.sendall(b"err")
                            continue
                        cur_phase[0] = want
                        write({"kind": "phase", "phase": want})
                    elif cmd == "heartbeat":
                        if cur_phase[0] != "done":
                            conn.sendall(b"err")
                            continue
                        cur_phase[0] = "heartbeat"
                        write({"kind": "heartbeat"})
                    elif cmd == "quit":
                        conn.sendall(b"ok")
                        return 0
                    else:
                        conn.sendall(b"err")
                        continue
                else:
                    write({"kind": "mark", "pid": pid, "uid": uid, "gid": gid, "msg": msg,
                           "ancestry": ancestry(pid)})
                conn.sendall(b"ok")
            except (OSError, struct.error):
                pass
            finally:
                conn.close()


if __name__ == "__main__":
    sys.exit(main())
