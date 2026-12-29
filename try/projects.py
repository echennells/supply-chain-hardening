from common import *
print(sch("apply")[0])
base.update(rows()[1])
for n, x in base.items():
    print("   ", x["status"], n, "|", x["detail"][:200])
places = {"usual": str(HOME / "p"), "mapped": r"Z:\p", "unc": r"\\localhost\shared\p2", "admin share": r"\\localhost\C$\Users\%s\p3" % HOME.name, "fat": r"F:\p", "exfat": r"X:\p", "refs": r"R:\p", "subst": r"S:\p4", "mounted": r"C:\mnt\p", "long": "\\\\?\\" + str(HOME / "p5")}
for title, p in places.items():
    try:
        os.makedirs(p + r"\sub", exist_ok=True)
        show(title + " project, empty", p)
        Path(p, ".npmrc").write_text("min-release-age=0\nignore-scripts=false\nregistry=https://other.example.test/\n")
        Path(p, "uv.toml").write_text('exclude-newer = "0 days"\n')
        os.makedirs(p + r"\.cargo", exist_ok=True)
        Path(p, ".cargo", "config.toml").write_text('[registry]\nglobal-min-publish-age = "0 hours"\n')
        os.makedirs(p + r"\.bundle", exist_ok=True)
        Path(p, ".bundle", "config").write_text('---\nBUNDLE_COOLDOWN: "0"\n')
        show(title + " project with settings, from sub", p + r"\sub")
        print("    npm itself:", run("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "npm config get min-release-age", cwd=p)[1][-200:])
        rc, out = run(SCH, "verify", cwd=p)
        print("    " + "\n    ".join(out.splitlines()[-9:]))
        Path(p, "npm.cmd").write_text("@echo of the project\r\n")
        r = rows(p)[1]
        print("   with npm.cmd:", r.get("npm age gate"))
    except Exception as x:
        print("!!", title, type(x), x)
