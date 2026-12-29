import os, sys, subprocess, json
sys.path.insert(0, os.path.dirname(__file__))
from lib import *


def cmd(*a):
    p = subprocess.run([str(x) for x in a], capture_output=True, text=True, errors="replace")
    if p.returncode:
        print("    !", " ".join(map(str, a))[:200], "->", p.returncode, (p.stdout + p.stderr).strip()[-300:])
    return (p.stdout + p.stderr).strip()


def ps(text):
    env = {n: v for n, v in os.environ.items() if n.upper() != "PSMODULEPATH"}
    p = subprocess.run(["powershell", "-NoProfile", "-Command", text], capture_output=True, text=True, errors="replace", env=env)
    return (p.stdout + p.stderr).strip()


ME = ps("[Security.Principal.WindowsIdentity]::GetCurrent().User.Value")


def sddl(paths):
    q = ",".join("'%s'" % p for p in paths)
    out = ps("foreach ($p in %s) { if (Test-Path -LiteralPath $p) { (Get-Acl -LiteralPath $p).Sddl } else { 'absent' } }" % q)
    return [re.sub(r"^O:.*?(?=D:)", "", l).replace(ME, "ME") for l in out.splitlines()]


title("W4 lists of files that are replaced: folders where Users may read; files with an entry of their own")
h, env = home("w4")
FOLDER = ["AppData/Roaming/go/env", "AppData/Roaming/NuGet/NuGet.Config", "AppData/Roaming/pip/pip.ini",
          "AppData/Roaming/uv/uv.toml"]
TEXT = {"AppData/Roaming/go/env": "GOTELEMETRY=off\n", "AppData/Roaming/NuGet/NuGet.Config": "<configuration />\n",
        "AppData/Roaming/pip/pip.ini": "[global]\ntimeout = 30\n", "AppData/Roaming/uv/uv.toml": "native-tls = true\n",
        ".npmrc": "fund=false\n", ".gemrc": "---\n:verbose: false\n", ".yarnrc.yml": "enableTelemetry: false\n"}
for n in FOLDER:
    d = (h / n).parent
    d.mkdir(parents=True, exist_ok=True)
    cmd("icacls", d, "/grant", "*S-1-5-32-545:(OI)(CI)RX")
for n, t in TEXT.items():
    put(h / n, t)
for n in (".npmrc", ".gemrc", ".yarnrc.yml"):
    cmd("icacls", h / n, "/grant", "*S-1-5-19:R")
names = list(TEXT)
before = sddl([h / n for n in names])
run(env, "apply", limit=4)
during = sddl([h / n for n in names])
run(env, "remove", limit=4)
after = sddl([h / n for n in names])
for n, a, b, c in zip(names, before, during, after):
    print(f"  {n}  back as before: {a == c}\n      before  {a}\n      applied {b}\n      removed {c}")

title("W5 .npmrc that was encrypted with EFS")
h, env = home("w5")
rc = put(h / ".npmrc", "//registry.example.com/:_authToken=abc\n")
print("   ", cmd("cipher", "/e", rc).splitlines()[-1:])


def enc(p):
    a = k.GetFileAttributesW(str(p))
    return "%s encrypted=%s" % (hex(a), bool(a & 0x4000))


print("    before  ", enc(rc))
run(env, "preflight", keep=r"npmrc|^\S*\d+ files", limit=4)
run(env, "apply", keep=r"npmrc|encrypt|^\S*\d+ files", limit=5)
print("    applied ", enc(rc), [(p.name, enc(p)) for p in h.glob(".npmrc.*~")])
run(env, "remove", keep=r"npmrc|encrypt|^\S*\d+ files", limit=5)
print("    removed ", enc(rc), rc.read_bytes()[:12])

title("W12 other properties of replaced files, after apply and remove")
h, env = home("w12")
rc = put(h / ".npmrc", "fund=false\n")
with open(str(rc) + ":extra", "w") as f:
    f.write("second stream")
os.link(rc, h / "second-name")
ps(f"(Get-Item -Force -LiteralPath '{rc}').CreationTime = [datetime]'2020-01-01'")
cmd("compact", "/c", rc)
gem = put(h / ".gemrc", "---\n:verbose: false\n")
cmd("icacls", gem, "/setintegritylevel", "H")
nug = put(h / "AppData/Roaming/NuGet/nuget.config", "<configuration />\n")


def facts():
    s = os.stat(rc)
    return {"second stream": os.path.exists(str(rc) + ":extra"), "names of .npmrc": s.st_nlink,
            "made": time.strftime("%Y", time.gmtime(s.st_ctime)), "attributes": hex(k.GetFileAttributesW(str(rc))),
            ".gemrc label": " ".join(l.split("\\")[-1] for l in cmd("icacls", gem).splitlines() if "Label" in l),
            "NuGet name": os.listdir(nug.parent)[0]}


print("    before ", facts())
run(env, "apply", keep=r"npmrc|gemrc|NuGet|^\S*\d+ files", limit=6)
print("    applied", facts(), "other name still holds the same file:", (h / "second-name").read_bytes() == rc.read_bytes())
run(env, "remove", keep=r"npmrc|gemrc|NuGet|^\S*\d+ files", limit=6)
print("    removed", facts(), "bytes as before:", rc.read_bytes() == b"fund=false\n")
