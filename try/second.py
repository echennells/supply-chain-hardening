"""another ordinary account: keeps each new file that it can open"""
import ctypes, os, sys, time
from ctypes import wintypes as w
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = w.HANDLE
k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
k.ReadFile.argtypes = k.WriteFile.argtypes = [w.HANDLE, w.LPVOID, w.DWORD, ctypes.POINTER(w.DWORD), w.LPVOID]
k.GetFinalPathNameByHandleW.argtypes = [w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD]
BAD = w.HANDLE(-1).value
d, share, access = r"C:\t\share\home", r"C:\t\share", int(sys.argv[1], 16)
kept, seen = {}, set()
end = time.time() + 90
while time.time() < end and not os.path.exists(share + r"\stop"):
    for n in os.listdir(d):
        if n.startswith(".sch-tmp"):
            seen.add(n); p = d + "\\" + n
            for _ in range(400):
                if p in kept:
                    break
                h = k.CreateFileW(p, access, 7, None, 3, 0, None)
                if h != BAD:
                    kept[p] = h
                elif ctypes.get_last_error() == 2:
                    break
    if os.path.exists(share + r"\applied") and kept:
        for p, h in kept.items():
            where = ctypes.create_unicode_buffer(500); k.GetFinalPathNameByHandleW(h, where, 500, 0)
            buf, n = ctypes.create_string_buffer(20000), w.DWORD(); k.ReadFile(h, buf, 20000, ctypes.byref(n), None)
            at = buf.raw.find(b"_authToken")
            print(os.path.basename(p), "is now", where.value, "-", n.value, "bytes read,", buf.raw[at:at + 19] if at >= 0 else "no token")
            if access & 0x40000000 and where.value.endswith(".npmrc"):
                print("  written:", k.WriteFile(h, b"\n# from the other account\n", 26, ctypes.byref(n), None))
            k.CloseHandle(w.HANDLE(h))
        kept.clear()
        open(share + r"\out" + "\\tried", "w").close()
print(len(seen), "new files seen")
