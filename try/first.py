from common import *
print(run(SCH, "apply").returncode)
own = str(HOME)[3:].replace("\\", "/")
head("HOME")
run(SCH, "remove")
for value in ("/c/" + own, r"Z:\ann", r"C:\Program Files\Common Files", r"C:\Program Files\none", "C:\\", r"C:\Users\Public"):
    for label, exe in (("earlier", EARLIER), ("now", SCH)):
        p = run(exe, "apply", HOME=value)
        lines = [l.strip() for l in (p.stdout + p.stderr).splitlines() if re.search(r"refused  |HOME names|nothing was changed|cannot be written|no permission|denied", l)]
        print(f"-- HOME={value} {label}: apply {p.returncode}", *lines[:3], sep="\n      ", flush=True)
        q = run(exe, "remove"); 
        if q.returncode: print("      remove", q.returncode, q.stdout[-200:])
print(run(SCH, "apply").returncode)
