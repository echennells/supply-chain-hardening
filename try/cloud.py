"""cloud.py ROOT: a folder of a cloud drive with files that are not on the disk yet.

Files are named on standard input, one per line: NAME<TAB>TEXT. Their text comes
when a program reads them. Runs until C:\\t\\cloud-end exists.
"""
import ctypes as C
import os
import sys
import time

cf = C.WinDLL("cldapi")
root = sys.argv[1]
texts = {}
for line in sys.stdin.read().splitlines():
    if "\t" in line:
        n, t = line.split("\t", 1)
        texts[n] = t.encode().decode("unicode_escape").encode()
os.makedirs(root, exist_ok=True)


class Guid(C.Structure):
    _fields_ = [("b", C.c_ubyte * 16)]


class Reg(C.Structure):
    _fields_ = [("size", C.c_uint32), ("name", C.c_wchar_p), ("version", C.c_wchar_p), ("ident", C.c_void_p), ("identlen", C.c_uint32),
                ("fident", C.c_void_p), ("fidentlen", C.c_uint32), ("id", Guid)]


class Pol(C.Structure):
    _fields_ = [("size", C.c_uint32), ("hyd", C.c_uint16), ("hydmod", C.c_uint16), ("pop", C.c_uint16), ("popmod", C.c_uint16),
                ("insync", C.c_uint32), ("hard", C.c_uint32), ("manage", C.c_uint32)]


class Create(C.Structure):
    _fields_ = [("name", C.c_wchar_p), ("times", C.c_int64 * 4), ("attributes", C.c_uint32), ("pad", C.c_uint32), ("size", C.c_int64),
                ("ident", C.c_void_p), ("identlen", C.c_uint32), ("flags", C.c_uint32), ("result", C.c_int32), ("usn", C.c_int64)]


CB = C.WINFUNCTYPE(None, C.c_void_p, C.c_void_p)


class Entry(C.Structure):
    _fields_ = [("type", C.c_uint32), ("cb", CB)]


class Op(C.Structure):
    _fields_ = [("size", C.c_uint32), ("type", C.c_uint32), ("conn", C.c_int64), ("transfer", C.c_int64), ("vector", C.c_void_p),
                ("status", C.c_void_p), ("request", C.c_int64)]


class Par(C.Structure):
    _fields_ = [("size", C.c_uint32), ("pad", C.c_uint32), ("flags", C.c_uint32), ("completion", C.c_int32), ("buffer", C.c_void_p),
                ("offset", C.c_int64), ("length", C.c_int64)]


def fetch(info, params):
    conn = C.c_int64.from_address(info + 8).value
    path = C.wstring_at(C.c_void_p.from_address(info + 104).value)
    transfer = C.c_int64.from_address(info + 112).value
    request = C.c_int64.from_address(info + 144).value
    ident = C.string_at(C.c_void_p.from_address(info + 88).value, C.c_uint32.from_address(info + 96).value).decode()
    text = texts[ident]
    buf = C.create_string_buffer(text, len(text))
    op = Op(C.sizeof(Op), 0, conn, transfer, None, None, request)
    par = Par(C.sizeof(Par), 0, 0, 0, C.cast(buf, C.c_void_p), 0, len(text))
    r = cf.CfExecute(C.byref(op), C.byref(par))
    print(f"fetched {path} {r & 0xffffffff:#x}", flush=True)


reg = Reg(C.sizeof(Reg), "Trial", "1", None, 0, None, 0, Guid((C.c_ubyte * 16)(*range(1, 17))))
pol = Pol(C.sizeof(Pol), 2, 0, 3, 0, 0, 0, 0)
r = cf.CfRegisterSyncRoot(C.c_wchar_p(root), C.byref(reg), C.byref(pol), 2)
print(f"register {r & 0xffffffff:#x}", flush=True)
table = (Entry * 2)()
keep = CB(fetch)
table[0].type, table[0].cb = 0, keep
table[1].type = 0xffffffff
key = C.c_int64()
r = cf.CfConnectSyncRoot(C.c_wchar_p(root), table, None, 0, C.byref(key))
print(f"connect {r & 0xffffffff:#x}", flush=True)
for n, t in texts.items():
    folder, base = os.path.split(os.path.join(root, n))
    os.makedirs(folder, exist_ok=True)
    ident = C.create_string_buffer(n.encode(), len(n.encode()))
    c = Create()
    c.name, c.size, c.attributes, c.flags = base, len(t), 0x80, 2
    now = int((time.time() + 11644473600) * 10**7)
    for i in range(4):
        c.times[i] = now
    c.ident, c.identlen = C.cast(ident, C.c_void_p), len(n.encode())
    done = C.c_uint32()
    r = cf.CfCreatePlaceholders(C.c_wchar_p(folder), C.byref(c), 1, 0, C.byref(done))
    print(f"placeholder {n} {r & 0xffffffff:#x} {c.result & 0xffffffff:#x}", flush=True)
open(r"C:\t\cloud-ready", "w").close()
while not os.path.exists(r"C:\t\cloud-end"):
    time.sleep(0.2)
cf.CfDisconnectSyncRoot(key)
cf.CfUnregisterSyncRoot(C.c_wchar_p(root))
