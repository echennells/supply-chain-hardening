"""Counts the file calls of a program as its debugger."""
import collections, ctypes as c, sys, time
from ctypes import wintypes as w
k = c.WinDLL("kernel32", use_last_error=True)
nt = c.WinDLL("ntdll")
k.GetProcAddress.restype = c.c_void_p
k.GetProcAddress.argtypes = [w.HMODULE, c.c_char_p]
for n in ("NtCreateFile", "NtOpenFile", "NtSetInformationFile", "NtWriteFile", "NtFlushBuffersFile", "NtSetSecurityObject"):
    a = k.GetProcAddress(nt._handle, n.encode())
    print(n, hex(a), c.string_at(a, 24).hex())
