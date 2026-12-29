"""another ordinary account: opens whatever it can below a folder, again and again"""
import ctypes, os, sys, time
from ctypes import wintypes as w
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = w.HANDLE
k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
k.ReadFile.argtypes = k.WriteFile.argtypes = [w.HANDLE, w.LPVOID, w.DWORD, ctypes.POINTER(w.DWORD), w.LPVOID]
k.CloseHandle.argtypes = [w.HANDLE]
k.GetFinalPathNameByHandleW.argtypes = [w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD]
BAD = w.HANDLE(-1).value
if sys.argv[1] == "read":
    for p in sys.argv[2:]:
        try:
            print("  can read", p, open(p, encoding="utf-8").read().replace("@", " at ")[:160].splitlines())
        except OSError as e:
            print("  cannot read", p, "-", e.strerror)
elif sys.argv[1] == "hold":
    h = open(sys.argv[2]); open(r"C:\t\holding", "w").close(); time.sleep(float(sys.argv[3]))
else:
    d, access, end = sys.argv[2], int(sys.argv[3], 16), time.time() + float(sys.argv[4])
    kept, names, tries, stop = {}, set(), 0, r"C:\t\share\stop"
    while time.time() < end:
        for n in os.listdir(d):
            if n.startswith(".sch-tmp"):
                p = d + "\\" + n
                names.add(n)
                for _ in range(400):
                    if p in kept:
                        break
                    tries += 1
                    h = k.CreateFileW(p, access, 7, None, 3, 0, None)
                    if h != BAD:
                        kept[p] = h
                    elif ctypes.get_last_error() == 2:
                        break
        if len(kept) > 5:
            break
    print(f"{d}: {len(names)} new files seen, {tries} tries, {len(kept)} opened with {access:x}")
    while not os.path.exists(stop) and time.time() < end + 30:
        time.sleep(0.2)
    for p, h in kept.items():
        buf, n = ctypes.create_string_buffer(400), w.DWORD()
        where = ctypes.create_unicode_buffer(500); k.GetFinalPathNameByHandleW(h, where, 500, 0)
        if access & 0x80000000:
            k.ReadFile(h, buf, 400, ctypes.byref(n), None)
        print("  ", os.path.basename(p), "is now", where.value, "TOKEN READ" if b"TOKEN123" in buf.raw else "", "WRITTEN" if access & 0x40000000 and k.WriteFile(h, b"#other", 6, ctypes.byref(n), None) else "")
