"""Stop sch between two changes in the registry; then the ways that a person can go on. The old state must come back."""
import json, os, random, subprocess, sys, time, winreg
from pathlib import Path
sys.path.insert(0, "tests/windows")
import account
SLOW, SCH, HOME = r"C:\slow\sch.exe", r"C:\sch\sch.exe", Path(os.environ["USERPROFILE"])
MARK = HOME / ".sch-apply-pending"
account.store("NPM_CONFIG_MIN_RELEASE_AGE", winreg.REG_SZ, "1")
account.store("npm_config_allow_git", winreg.REG_SZ, "all")
account.store("PNPM_CONFIG_MINIMUM_RELEASE_AGE", winreg.REG_EXPAND_SZ, "%NUMBER_OF_PROCESSORS%")
account.store("Pnpm_Config_Minimum_Release_Age_Strict", winreg.REG_SZ, "false")
account.store("Cargo_Registry_Global_Min_Publish_Age", winreg.REG_SZ, "3 hours")
account.store("COMPOSER_POLICY_COOLDOWN_BLOCK", winreg.REG_DWORD, bytes([7, 0, 0, 0]))
start = account.stored(); random.seed(7)

def sch(*a):
    p = subprocess.run([SCH, *a], capture_output=True, text=True, encoding="utf-8", errors="replace"); return p.returncode, p.stdout + p.stderr

def killed(*a):
    p = subprocess.Popen([SLOW, *a], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); now = account.stored()
    while p.poll() is None and account.stored() == now: time.sleep(0.002)
    time.sleep(random.random() * 0.85); p.kill(); p.wait()
    after = account.stored(); return sum(1 for k in set(now) | set(after) if now.get(k) != after.get(k))

WAYS = {"remove": [], "apply, remove": [["apply"]], "apply with 4 days, remove": [["apply", "--release-age-hours", "96"]], "apply --env-layer=false": [["apply", "--env-layer=false"]], "--home-only, remove": [["apply", "--home-only"]]}
total = bad = 0
for first, kill in (([], ["apply"]), ([["apply"]], ["apply", "--release-age-hours", "96"]), ([["apply"]], ["apply", "--env-layer=false"]), ([["apply"]], ["remove"])):
    seen = []
    for way, after in WAYS.items():
        for _ in range(3):
            for a in first: sch(*a)
            seen.append(killed(*kill)); MARK.unlink(missing_ok=True)
            for a in after:
                code, out = sch(*a)
                if code: print("   exit", code, a, out[-400:])
            code, out = sch("remove"); total += 1
            if account.stored() != start:
                bad += 1; print("NOT AS BEFORE", kill, way, {k: (start.get(k), account.stored().get(k)) for k in set(start) | set(account.stored()) if start.get(k) != account.stored().get(k)}, out[-300:])
                for n in list(account.stored()):
                    if n not in start: account.delete(n)
                for n, v in start.items():
                    if account.stored().get(n) != v:
                        if n in account.stored(): account.delete(n)
                        account.store(n, *v)
    print("stopped", kill, "after", first, ": names changed at that moment", seen, flush=True)
print(total, "stops,", bad, "not as before")
