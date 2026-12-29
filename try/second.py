"""another ordinary account: opens whatever it can below a folder, again and again"""
import ctypes, os, sys, time
from ctypes import wintypes as w
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = w.HANDLE
k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
k.ReadFile.argtypes = [w.HANDLE, w.LPVOID, w.DWORD, ctypes.POINTER(w.DWORD), w.LPVOID]
k.CloseHandle.argtypes = [w.HANDLE]
BAD = w.HANDLE(-1).value
RIGHTS = {"read": 0x80000000, "write": 0x40000000, "append": 4, "delete": 0x10000, "list": 0x40000, "owner": 0x80000, "attributes": 0x100}
def opened(p, access, share=7):
    h = k.CreateFileW(p, access, share, None, 3, 0x02000000, None)
    return None if h == BAD else h
if sys.argv[1] == "read":
    for p in sys.argv[2:]:
        try:
            print("  can read", p, repr(open(p, encoding="utf-8").read()[:120]))
        except OSError as e:
            print("  cannot read", p, "-", e.strerror)
elif sys.argv[1] == "hold":
    h = open(sys.argv[2])
    open(r"C:\t\holding", "w").close()
    time.sleep(float(sys.argv[3]))
else:
    top, end = sys.argv[2], time.time() + float(sys.argv[3])
    seen, tries, tmps, kept = {}, 0, set(), {}
    dirs = [top] + [os.path.join(top, d) for d in ("home", "cargo", r"home\.bundle")]
    while time.time() < end:
        for d in dirs:
            try:
                names = os.listdir(d)
            except OSError:
                continue
            for n in names:
                p = os.path.join(d, n)
                tmp = ".sch-tmp" in n
                if tmp:
                    tmps.add(n)
                for r, a in RIGHTS.items():
                    if r == "read" and not (tmp or n.endswith("~")):
                        continue
                    tries += 1
                    h = opened(p, a)
                    if h:
                        kind = "sch-tmp" if tmp else "copy" if n.endswith("~") else os.path.relpath(p, top)
                        if r == "read":
                            kept[p] = h
                            seen.setdefault((kind, r), 0)
                            seen[kind, r] += 1
                        else:
                            k.CloseHandle(h)
                            seen[kind, r] = seen.get((kind, r), 0) + 1
    print(f"{tries} tries, {len(tmps)} temporary files seen by name")
    for key, n in sorted(seen.items()):
        print("  opened", key, n, "times")
    for p, h in kept.items():
        buf, n = ctypes.create_string_buffer(400), w.DWORD()
        k.ReadFile(h, buf, 400, ctypes.byref(n), None)
        if b"TOKEN123" in buf.raw:
            print("  TOKEN READ through", p, buf.raw[:n.value])
