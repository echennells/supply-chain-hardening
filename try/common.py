import os, re, subprocess, sys, time
from pathlib import Path
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|" \
       r"PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
HOME = Path(os.environ["USERPROFILE"])
SCH = os.environ.get("SCH", r"C:\t\sch.exe")

def run(*cmd, **more):
    t = time.time()
    p = subprocess.run([str(c) for c in cmd], cwd=HOME, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    run.took = time.time() - t
    return p.returncode, p.stdout + p.stderr

def lines(out, *words):
    return "\n".join("      " + l for l in out.splitlines() if any(w.lower() in l.lower() for w in words))

def acl(p):
    return run("icacls", p)[1].split("Successfully")[0].strip()
