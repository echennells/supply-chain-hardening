from common import *
print(run("fsutil", "fsinfo", "volumeinfo", "F:")[1])
for h in (r"F:\ann", r"C:\mnt\dora", r"Z:\ann"):
    os.makedirs(h, exist_ok=True)
    print("\n########## HOME", h)
    sch("apply", HOME=h, lines=30)
    for tool in ("npm config get ignore-scripts", "npm config get userconfig", "npm config get globalconfig", "npm config ls", "pnpm config get ignore-scripts", "pnpm config list", "bundle config list", "gem env"):
        print("   >", tool, run("cmd", "/c", tool, HOME=h)[1][:900])
    d, r = rows(HOME=h)
    for n in ROWS:
        if n in r:
            print("  ", r[n]["status"], n, "|", r[n]["detail"][:400])
    for c in d.get("checked", d.get("tools", [])) if d else []:
        print("  ", c)
    sch("remove", HOME=h)
