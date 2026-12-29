from lib import *
import hashlib, stat

installs(HOME / "tools", "npm=12.2.3 pnpm=12.29.0 bun=1.4.5 pip=26.3.1 uv=0.13.15 bundler=4.1.2")
P = {"npm": HOME / ".npmrc", "gem": HOME / ".gemrc", "go": ROAMING / "go/env", "pip": ROAMING / "pip/pip.ini", "nuget": ROAMING / "NuGet/NuGet.Config",
     "cargo": HOME / ".cargo/config.toml", "poetry": ROAMING / "pypoetry/config.toml", "composer": ROAMING / "Composer/config.json", "bundler": HOME / ".bundle/config"}
BOM = b"\xef\xbb\xbf"


def put(files):
    for k, data in files.items():
        P[k].parent.mkdir(parents=True, exist_ok=True)
        P[k].write_bytes(data)


def clear():
    for p in P.values():
        if p.exists():
            os.chmod(p, stat.S_IWRITE)
            p.unlink()


def state():
    out = {}
    for k, p in P.items():
        out[k] = p.read_bytes() if p.exists() else None
        d = p.parent
        if d.exists():
            for c in d.iterdir():
                if c.name.startswith(p.name) and c != p:
                    out[k + ":" + c.name] = b"left"
    return out


def shape(name, files, *flags, tools=()):
    title(name)
    clear(); put(files)
    before = state()
    code, out = run([SCH, "apply", *flags], show=False)
    print(f"apply exit {code}")
    for l in out.splitlines():
        if any(str(P[k]) in l for k in files) or "refused" in l or l.startswith("sch:"):
            print("   ", l[:700])
    for t in tools:
        run(t, shell=True, n=700)
    r = rows()
    show(r, only="npm|go |pip native|nuget|cargo|poetry|bundler|composer config", n=260)
    for k in files:
        if k in ("npm", "gem", "go"):
            print("   file now:", P[k].read_bytes()[:900])
    code, out = run([SCH, "remove"], show=False)
    print(f"remove exit {code}")
    for l in out.splitlines():
        if "refused" in l or l.startswith("sch:"):
            print("   ", l[:500])
    after = state()
    for k in sorted(before.keys() | after.keys()):
        if before.get(k) != after.get(k):
            print("  NOT AS BEFORE", k, before.get(k), "->", after.get(k))
    if before == after:
        print("  every file as before")


tok = b"//registry.example.test/:_authToken=synthetic-value\r\n@corp:registry=https://registry.example.test/\r\n; a comment\r\nfund=false"
shape("npmrc, gemrc, go env: CRLF, no line end at the last line", {"npm": tok, "gem": b"# mine\r\n:sources:\r\n- https://rubygems.org/\r\ngem: --no-document", "go": b"GOPRIVATE=example.test/x\r\nGOPROXY=https://proxy.golang.org,direct"},
      tools=["npm config get fund", "npm config get min-release-age", "npm config get @corp:registry", "go env GOPRIVATE GOPROXY GOSUMDB GOTOOLCHAIN", 'ruby -e "p Gem.configuration[:cooldown], Gem.configuration[%q(gem)], Gem.sources.to_a"'])
shape("the same with a byte order mark", {"npm": BOM + tok + b"\r\n", "gem": BOM + b":sources:\r\n- https://rubygems.org/\r\n", "go": BOM + b"GOPRIVATE=example.test/x\r\n"},
      tools=["npm config get fund", "npm config get min-release-age", "npm config get @corp:registry", "go env GOPRIVATE GOPROXY GOSUMDB GOTOOLCHAIN", 'ruby -e "p Gem.configuration[:cooldown], Gem.sources.to_a"'])
shape("UTF-16 npmrc, as echo of Windows PowerShell writes it", {"npm": "registry=https://registry.npmjs.org/\r\n".encode("utf-16")})
shape("UTF-16 npmrc, skip refused", {"npm": "registry=https://registry.npmjs.org/\r\n".encode("utf-16")}, "--skip-refused")
shape("UTF-16 go env and gemrc", {"go": "GOPRIVATE=example.test\r\n".encode("utf-16"), "gem": ":verbose: true\r\n".encode("utf-16")}, "--skip-refused",
      tools=["go env GOPRIVATE GOSUMDB"])
nuget = b'\xef\xbb\xbf<?xml version="1.0" encoding="utf-8"?>\r\n<configuration>\r\n  <packageSources>\r\n    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />\r\n    <add key="Corp" value="https://nuget.example.test/v3/index.json" />\r\n  </packageSources>\r\n  <packageSourceCredentials>\r\n    <Corp>\r\n      <add key="Username" value="ann" />\r\n      <add key="ClearTextPassword" value="synthetic" />\r\n    </Corp>\r\n  </packageSourceCredentials>\r\n</configuration>'
own = {"nuget": nuget, "pip": b"[global]\r\nindex-url = https://pypi.example.test/simple\r\nextra = 1", "cargo": b"[net]\r\ngit-fetch-with-cli = true\r\n", "poetry": b"[virtualenvs]\r\nin-project = true\r\n",
       "composer": b'{"config": {"github-protocols": ["https"]}}', "bundler": b"---\r\nBUNDLE_PATH: \"vendor\"\r\n"}
shape("own files of other tools", own)
shape("own files of other tools, skip refused", own, "--skip-refused")
shape("own files of other tools, accept overwrite", own, "--accept-user-overwrite", tools=["pip config list", "dotnet nuget list source"])
title("a npmrc with the read-only attribute, a hidden one")
clear(); put({"npm": b"fund=false\r\n", "gem": b":verbose: true\r\n"})
run(["attrib", "+R", str(P["npm"])]); run(["attrib", "+H", str(P["gem"])])
code, out = run([SCH, "apply"], show=False); print(code, "\n".join(l for l in out.splitlines() if "npmrc" in l or "gemrc" in l or l.startswith("sch:"))[:1500])
run(["attrib", str(P["npm"])]); run(["attrib", str(P["gem"])])
code, out = run([SCH, "remove"], show=False); print(code, "\n".join(l for l in out.splitlines() if "npmrc" in l or "gemrc" in l or l.startswith("sch:"))[:1500])
run(["attrib", str(P["npm"])]); run(["attrib", str(P["gem"])]); print(P["npm"].read_bytes(), P["gem"].read_bytes())
clear()

title("APPDATA on another drive, on another machine")
Path(r"D:\roam").mkdir(exist_ok=True)
for v in (r"D:\roam", r"\\localhost\c$\roam", r"C:\roam", "C:\\Users\\runneradmin\\AppData\\Roaming\\"):
    if v.startswith("\\\\"):
        Path(r"C:\roam").mkdir(exist_ok=True)
    e = dict(env, APPDATA=v)
    print("==== APPDATA =", v)
    code, out = run([SCH, "apply"], e, show=False)
    print(f"apply exit {code}")
    print("\n".join("    " + l[:300] for l in out.splitlines() if re.search(r"(?i)roam|refused|^sch:|^note: .*(skip|folder)", l)))
    for t in ("uv --version", "npm config get min-release-age", "npm config get globalconfig", "go env GOENV", "pip config list", "composer config --global --list", "dotnet nuget list source", "dotnet nuget config paths"):
        run(t, e, shell=True, n=300)
    run("uv pip compile - --no-header -v < nul 2>&1 | findstr /i toml", e, shell=True, n=500)
    show(rows(e), only="uv age|npm age|go |pip native|composer config|nuget|env ", n=420)
    code, out = run([SCH, "remove"], e, show=False); print(f"remove exit {code}", out.splitlines()[-1][:300])
for d in (r"D:\roam", r"C:\roam"):
    print(d, [str(p) for p in Path(d).rglob("*")][:20])

title("XDG_CONFIG_HOME set, and set only later")
x = dict(env, XDG_CONFIG_HOME=str(HOME / ".config"))
run([SCH, "apply"], x, n=5000)
a, b = rows(x), rows()
show(a, only="pnpm|bun|bundler|uv|pip|poetry|composer|go |env ", n=300); print("  -- without it"); show(b, base=a, n=300)
run("pnpm config get minimumReleaseAge", x, shell=True); run("pnpm config get minimumReleaseAge", shell=True)
run([SCH, "remove"], x, n=600)
run([SCH, "apply"], n=100)
show(rows(x), base=b, n=300)
run("pnpm config get minimumReleaseAge", x, shell=True)
run([SCH, "remove"], n=100)
for p in (HOME / ".config", ROAMING / "pip", LOCAL / "pnpm"):
    print(p, p.exists(), [str(q) for q in p.rglob("*")] if p.exists() else "")
