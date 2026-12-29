"""order.py: which global file npm takes, and icacls with the top of a drive in both shells."""
import os, shutil, subprocess
from pathlib import Path
home = Path(r"C:\order"); home.mkdir()
npm = shutil.which("npm")
def ask(rc, **more):
    (home / ".npmrc").write_text(rc)
    env = {k: v for k, v in os.environ.items() if not k.lower().startswith("npm_config") and k.upper() not in ("PREFIX", "HOME")}
    env.update(USERPROFILE=str(home), **more)
    p = subprocess.run([npm, "config", "get", "globalconfig"], cwd=home, env=env, capture_output=True, text=True)
    print(f"{rc.strip()!r} {more} -> {p.stdout.strip()} {p.stderr.strip()[:200]}")
print(subprocess.run([npm, "--version"], capture_output=True, text=True).stdout)
f, n, g = r"prefix=C:\file", r"C:\new", r"globalconfig=C:\file\g"
ask("")
ask(f)
ask(f, npm_config_prefix=n)
ask(f, NPM_CONFIG_PREFIX="")
ask(f, PREFIX=n)
ask("", PREFIX=n)
ask(g + "\n" + f)
ask(g, npm_config_prefix=n)
ask(f, npm_config_globalconfig=r"C:\new\g")
ask(g, npm_config_globalconfig=r"C:\new\g")
for shell in (["cmd", "/d", "/c", 'icacls "C:\\."'], ["powershell", "-NoProfile", "-Command", 'icacls "C:\\."'], ["pwsh", "-NoProfile", "-Command", 'icacls "C:\\."']):
    p = subprocess.run(" ".join(shell) if shell[0] == "cmd" else shell, capture_output=True, text=True)
    print(shell[0], p.returncode, (p.stdout + p.stderr).strip()[:300])
