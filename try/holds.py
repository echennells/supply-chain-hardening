import os, sys, threading, time, ctypes
sys.path.insert(0, os.path.dirname(__file__))
from lib import *


def hold_when_there(path, seconds, stop, hits):
    """open the file as soon as it is there, as any Python program opens it, and keep it open"""
    while not stop.is_set():
        try:
            f = open(path, "rb")
        except OSError:
            continue
        hits.append(1)
        time.sleep(seconds)
        f.close()
        return


def hold_temps(d, seconds, stop, hits):
    while not stop.is_set():
        try:
            names = [n for n in os.listdir(d) if n.startswith(".sch-tmp-")]
        except OSError:
            continue
        for n in names:
            try:
                f = open(d / n, "rb")
            except OSError:
                continue
            hits.append(n)
            time.sleep(seconds)
            f.close()


def scenarios(tag):
    title(tag + " W1a the marker is opened for 3 s once it is there")
    for rnd in (1, 2):
        h, env = home(f"{tag}w1a{rnd}")
        userfiles(h)
        stop, hits = threading.Event(), []
        t = threading.Thread(target=hold_when_there, args=(h / ".sch-apply-pending", 3.0, stop, hits))
        t.start()
        run(env, "apply", exe=EXE)
        stop.set(); t.join()
        print("    held:", len(hits), "marker left:", (h / ".sch-apply-pending").exists())
    print("  after the file was closed:")
    run(env, "apply", exe=EXE)
    run(env, "remove", exe=EXE)

    title(tag + " W1b the marker is opened for 0.3 s")
    for rnd in (1, 2, 3):
        h, env = home(f"{tag}w1b{rnd}")
        userfiles(h)
        stop, hits = threading.Event(), []
        t = threading.Thread(target=hold_when_there, args=(h / ".sch-apply-pending", 0.3, stop, hits))
        t.start()
        c, _ = run(env, "apply", exe=EXE, show=rnd == 1)
        stop.set(); t.join()
        print("    exit", c, "held:", len(hits), "marker left:", (h / ".sch-apply-pending").exists())

    title(tag + " W1c each temporary file in the home folder is opened for 0.3 s")
    for rnd in (1, 2, 3):
        h, env = home(f"{tag}w1c{rnd}")
        userfiles(h)
        stop, hits = threading.Event(), []
        t = threading.Thread(target=hold_temps, args=(h, 0.3, stop, hits))
        t.start()
        c, _ = run(env, "apply", exe=EXE, show=rnd == 1)
        stop.set(); t.join()
        print("    exit", c, "temporary files held:", len(hits), "left:", [n for n in odd(h) if "tmp" in n or "pending" in n])

    title(tag + " W1d .npmrc is held open during preflight and apply")
    h, env = home(f"{tag}w1d")
    userfiles(h)
    before = (h / ".npmrc").read_bytes()
    f = open(h / ".npmrc", "rb")
    run(env, "preflight", exe=EXE, limit=4)
    run(env, "apply", exe=EXE)
    f.close()
    print("    .npmrc unchanged:", (h / ".npmrc").read_bytes() == before, "odd:", odd(h))
    run(env, "apply", exe=EXE, limit=3)

    for label, seconds in (("W2a record.json held during remove, released only after it", None), ("W2b record.json held 0.6 s during remove", 0.6)):
        title(tag + " " + label)
        h, env = home(f"{tag}w2{'a' if seconds is None else 'b'}")
        userfiles(h)
        rec = h / ".config/supply-chain-hardening/record.json"
        orig = state(h)
        run(env, "apply", exe=EXE, limit=3)
        f = open(rec, "rb")
        if seconds:
            threading.Timer(seconds, f.close).start()
        t0 = time.time()
        run(env, "remove", exe=EXE)
        print("    remove took %.1f s; record there: %s" % (time.time() - t0, rec.exists()))
        f.close()
        now = state(h)
        print("    user files as before sch:", all(now.get(n) == orig[n] for n in orig))
        if rec.exists():
            print("  now that nothing holds the record:")
            run(env, "remove", exe=EXE, limit=12)
            run(env, "apply", exe=EXE, limit=12)

    title(tag + " W2c record.json held during a second apply with another wait")
    h, env = home(f"{tag}w2c")
    userfiles(h)
    rec = h / ".config/supply-chain-hardening/record.json"
    orig = state(h)
    run(env, "apply", exe=EXE, limit=3)
    first = state(h)
    f = open(rec, "rb")
    run(env, "apply", "--release-age-hours", "72", exe=EXE)
    f.close()
    second = state(h)
    print("    files changed by the second apply:", sum(1 for n in first if second.get(n) != first[n]), "marker left:", (h / ".sch-apply-pending").exists())
    run(env, "remove", exe=EXE, limit=4)
    if (h / ".sch-apply-pending").exists():
        os.remove(h / ".sch-apply-pending")
        print("  marker deleted by hand:")
    run(env, "remove", exe=EXE, limit=24, keep=r"refused|^\S*\d+ files")
    now = state(h)
    print("    user files as before sch:", all(now.get(n) == orig[n] for n in orig))


EXE = sys.argv[1] if len(sys.argv) > 1 else None
if EXE:
    scenarios("repaired")
    sys.exit(0)
scenarios("asis")

title("W9 CARGO_HOME written in another case")
h, env = home("w9")
cargo = h / "cargo home"
cargo.mkdir()
a = str(cargo)
b = a.lower()
run(envfor(h, CARGO_HOME=a), "apply", limit=3)
run(envfor(h, CARGO_HOME=b), "apply", "--release-age-hours", "72", limit=4)
run(envfor(h, CARGO_HOME=a), "apply", keep=r"refused|^\S*\d+ files|changed since")
import json
rec = json.loads((h / ".config/supply-chain-hardening/record.json").read_text())
print("    record keys with cargo:", [x for x in rec["files"] if "cargo" in x.lower()])
run(envfor(h, CARGO_HOME=a), "remove", limit=6, keep=r"refused|^\S*\d+ files|cargo")

title("W11 a folder that sch made is held open during remove")
h, env = home("w11")
run(env, "apply", limit=3)
uv = h / "AppData/Roaming/uv"
hd = k.CreateFileW(str(uv), 0x80000000, 3, None, 3, 0x02000000, None)
run(env, "remove")
k.CloseHandle(hd)
print("    folder left:", uv.exists(), "record there:", (h / ".config/supply-chain-hardening/record.json").exists())
run(env, "remove")
print("    folder left after that:", uv.exists())
