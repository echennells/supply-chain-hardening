from common import *
for title, d in (("mapped", r"Z:\t"), ("unc", r"\\localhost\shared\t2"), ("fat", r"F:\t"), ("exfat", r"X:\t"), ("refs", r"R:\t"), ("mounted", r"C:\mnt\t")):
    print("\n################", title)
    os.makedirs(d, exist_ok=True)
    for names in ({"CARGO_HOME": d + r"\cargo"}, {"UV_CACHE_DIR": d + r"\uv", "NPM_CONFIG_CACHE": d + r"\npm", "PIP_CACHE_DIR": d + r"\pip"}, {"GRADLE_USER_HOME": d + r"\gradle", "COMPOSER_HOME": d + r"\composer", "XDG_CONFIG_HOME": d + r"\xdg"},
                  {"APPDATA": d + r"\Roaming"}, {"LOCALAPPDATA": d + r"\Local"}):
        for v in names.values():
            os.makedirs(v, exist_ok=True)
        print("\n====", title, list(names))
        rc, out = sch("apply", **names)
        show(title + " " + " ".join(names), **names)
        sch("remove", **names)
    print("left:", [str(p) for p in Path(d).rglob("*") if p.is_file()][:20])
