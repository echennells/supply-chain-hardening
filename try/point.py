"""point.py LINK TARGET ACCESS: makes the folder or junction LINK lead to TARGET, through a handle with ACCESS (hex)."""
import ctypes
import struct
import sys

k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = ctypes.c_void_p
k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
k.DeviceIoControl.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
link, target, access = sys.argv[1], sys.argv[2], int(sys.argv[3], 16)
OPEN_EXISTING, BACKUP_SEMANTICS, OPEN_REPARSE_POINT, SET_REPARSE_POINT = 3, 0x02000000, 0x00200000, 0x000900A4
h = k.CreateFileW(link, access, 7, None, OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT, None)
if h == ctypes.c_void_p(-1).value:
    sys.exit("      other account: open %s: refused (%d)" % (link, ctypes.get_last_error()))
real, shown = ("\\??\\" + target).encode("utf-16-le"), target.encode("utf-16-le")
names = real + b"\0\0" + shown + b"\0\0"
data = struct.pack("<IHHHHHH", 0xA0000003, 8 + len(names), 0, 0, len(real), len(real) + 2, len(shown)) + names
n = ctypes.c_uint32()
ok = k.DeviceIoControl(h, SET_REPARSE_POINT, data, len(data), None, 0, ctypes.byref(n), None)
print("      other account: %s -> %s: %s" % (link, target, "done" if ok else "refused (%d)" % ctypes.get_last_error()))
