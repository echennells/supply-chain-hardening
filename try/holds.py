"""files that another program holds open"""
import mmap, threading, ctypes
from common import *
record = HOME / ".config/supply-chain-hardening/record.json"
npmrc = HOME / ".npmrc"
yarn = HOME / ".yarnrc.yml"
def show(what, code, out):
    print(f"{what}: exit {code}, {run.took:.1f} s")
    print(lines(out, "refused", "sch:", "nothing was"))
def state():
    print("   npmrc:", npmrc.exists(), "yarnrc:", yarn.exists(), "record:", record.exists(), "pending:", (HOME / ".sch-apply-pending").exists(), "left:", [p.name for p in HOME.glob(".sch-tmp*")])
npmrc.write_text("//registry.npmjs.org/:_authToken=abc\n")
run("attrib", "+h", "+r", npmrc)
with open(npmrc):
    show("apply while .npmrc is held", *run(SCH, "apply")); state()
show("apply again", *run(SCH, "apply")); state()
print("   marks:", run("attrib", npmrc)[1].strip())
with open(yarn):
    show("remove while .yarnrc.yml is held", *run(SCH, "remove")); state()
show("remove again", *run(SCH, "remove")); state()
print("   marks:", run("attrib", npmrc)[1].strip(), npmrc.read_text())
show("apply", *run(SCH, "apply"))
f = open(record); threading.Timer(1.0, f.close).start()
show("apply while the record is held for a second", *run(SCH, "apply", "--release-age-hours", "72")); state()
f = open(record); threading.Timer(1.0, f.close).start()
show("remove while the record is held for a second", *run(SCH, "remove")); state()
show("apply", *run(SCH, "apply"))
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = ctypes.c_void_p
k.CreateFileMappingW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]; k.CreateFileMappingW.restype = ctypes.c_void_p
k.MapViewOfFile.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_size_t]; k.MapViewOfFile.restype = ctypes.c_void_p
k.UnmapViewOfFile.argtypes = [ctypes.c_void_p]; k.CloseHandle.argtypes = [ctypes.c_void_p]
h = k.CreateFileW(str(record), 0x80000000, 7, None, 3, 0, None)
m = k.CreateFileMappingW(h, None, 2, 0, 0, None); v = k.MapViewOfFile(m, 4, 0, 0, 0); k.CloseHandle(h)
show("apply while the record is mapped (shares all)", *run(SCH, "apply", "--release-age-hours", "96")); state()
show("remove while the record is mapped (shares all)", *run(SCH, "remove")); state()
k.UnmapViewOfFile(v); k.CloseHandle(m)
show("remove", *run(SCH, "remove")); state()
# the folder of the record is the working folder of another program
show("apply", *run(SCH, "apply"))
p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], cwd=record.parent)
time.sleep(1)
show("remove while a program works in the record's folder", *run(SCH, "remove")); state()
p.kill(); p.wait()
show("apply after that", *run(SCH, "apply")); show("remove", *run(SCH, "remove")); state()
# a program that opens each new file for a moment, sharing no deletion
stop = threading.Event(); opened = [0]
def scan():
    while not stop.is_set():
        for d in (HOME, record.parent, HOME / ".cargo", HOME / "AppData/Roaming/pip"):
            try:
                for n in os.listdir(d):
                    if n.startswith((".sch", ".npmrc", ".yarnrc", "record", "config", "pip.ini", "cooldown")):
                        try:
                            with open(os.path.join(d, n), "rb") as g:
                                g.read(100); opened[0] += 1
                        except OSError:
                            pass
            except OSError:
                pass
t = threading.Thread(target=scan); t.start()
bad = 0
for i in range(12):
    for do in (["apply", "--release-age-hours", str(48 + i * 24)], ["remove"] if i % 3 == 2 else ["apply", "--release-age-hours", str(60 + i * 24)]):
        code, out = run(SCH, *do)
        if code:
            bad += 1; show(str(do), code, out)
stop.set(); t.join()
print("a scanner that opens files all the time:", opened[0], "opened,", bad, "of 24 runs refused something")
show("remove", *run(SCH, "remove")); state()
