"""setrp.py FOLDER TARGET ACCESS: makes FOLDER a junction to TARGET, through a handle opened with ACCESS (hex)."""
import ctypes
import struct
import sys
from ctypes import wintypes as w

k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = w.HANDLE
k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
k.DeviceIoControl.argtypes = [w.HANDLE, w.DWORD, ctypes.c_char_p, w.DWORD, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.c_void_p]
link, target, access = sys.argv[1], sys.argv[2], int(sys.argv[3], 16)
h = k.CreateFileW(link, access, 7, None, 3, 0x02000000 | 0x00200000, None)
if h == w.HANDLE(-1).value:
    sys.exit("open failed %d" % ctypes.get_last_error())
sub, shown = ("\\??\\" + target).encode("utf-16-le"), target.encode("utf-16-le")
paths = sub + b"\0\0" + shown + b"\0\0"
data = struct.pack("<IHHHHHH", 0xA0000003, 8 + len(paths), 0, 0, len(sub), len(sub) + 2, len(shown)) + paths
n = w.DWORD()
ok = k.DeviceIoControl(h, 0x000900A4, data, len(data), None, 0, ctypes.byref(n), None)
print("junction set" if ok else "failed %d" % ctypes.get_last_error())
