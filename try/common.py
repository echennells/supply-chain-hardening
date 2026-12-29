"""Sessions on Windows, looked at with two builds of sch: the current one and an earlier one."""
import json, os, re, shutil, subprocess, sys, time, traceback
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

NOW, EARLIER = (str(Path(p).resolve()) for p in sys.argv[1:3])
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
AWAY = r"\\localhost\C$"
there = lambda p: AWAY + str(p)[2:]


def run(*cmd, cwd=HOME, **more):
    e = {k: v for k, v in {**env, **more}.items() if v is not None}
    try:
        return subprocess.run([str(c) for c in cmd], cwd=cwd, env=e, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=240, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 999, "TIMEOUT", "TIMEOUT")


def must(*cmd, **more):
    p = run(*cmd, **more)
    if p.returncode:
        print("!! failed:", cmd, (p.stdout + p.stderr)[-1500:], flush=True)
    return p.stdout


def shell(line, cwd=HOME, **more):
    p = run(env["COMSPEC"], "/d", "/c", line, cwd=cwd, **more)
    return (p.stdout + p.stderr).strip()[-300:]


def rows(exe, cwd=HOME, **more):
    t = time.time()
    p = run(exe, "verify", "--json", cwd=cwd, **more)
    took = time.time() - t
    if not p.stdout.startswith("{"):
        return {"!": {"status": "FAILED", "detail": (p.stdout + p.stderr)[-600:]}}, took, p.returncode
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]}, took, p.returncode


def show(title, want=(), cwd=HOME, only_now=False, short=260, **more):
    """prints the rows named in want for both builds, and each row that the builds judge in two ways"""
    print(f"\n## {title}", flush=True)
    with ThreadPoolExecutor(2) as pool:
        a, b = (pool.submit(rows, exe, cwd, **more) for exe in (NOW, EARLIER))
        (now, t1, c1), (old, t2, c2) = a.result(), b.result()
    print(f"   time now {t1:.1f}s earlier {t2:.1f}s exit {c1}/{c2}")
    for n in sorted(set(now) | set(old)):
        a, b = now.get(n), old.get(n)
        sa, sb = a and a["status"], b and b["status"]
        if any(n.startswith(w) for w in want) or (not only_now and sa != sb):
            print(f"   {'*' if sa != sb and not only_now else ' '} {n}: now {sa} earlier {sb}")
            if a: print("        now:", a["detail"][:short])
            if b and (not a or a["detail"] != b["detail"]): print("        earlier:", b["detail"][:short])
    return now, old


def changed(base, now, short=260):
    for n in sorted(set(now) | set(base)):
        a, b = now.get(n, {}).get("status"), base.get(n, {}).get("status")
        if a != b:
            print(f"   > {n}: usual {b}, here {a}: {now.get(n, {}).get('detail', '')[:short]}")


def link(name, target, *kind):
    p = run("cmd", "/c", "mklink", *kind, str(name), str(target))
    if p.returncode:
        print("!! mklink", name, target, p.stdout + p.stderr)


def part(f):
    try:
        f()
    except Exception:
        traceback.print_exc()
    sys.stdout.flush(); sys.stderr.flush()


def venv(folder, pip):
    must(sys.executable, "-m", "venv", folder)
    must(Path(folder) / "Scripts/python.exe", "-m", "pip", "install", "-q", "pip==" + pip)
