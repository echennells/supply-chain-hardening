"""attack.py SCH swaps|interrupts: another account at work while sch runs, and a sch that is ended part way.

For a machine that is thrown away.
"""
import _winapi
import ctypes as c
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

SCH = str(Path(sys.argv[1]).resolve())
failures = []


def check(ok, what, found=None):
    if not ok:
        failures.append(what)
        print("FAILED  " + what + (f"\n    {found}" if found else ""), flush=True)
    return ok


# ---- Windows

kernel, security, nt = (c.WinDLL(n, use_last_error=True) for n in ("kernel32", "advapi32", "ntdll"))
P, D = c.c_void_p, c.c_uint32
for f, args, result in (
        (kernel.CreateFileW, (c.c_wchar_p, D, D, P, D, D, P), P), (kernel.CloseHandle, (P,), D), (kernel.LocalFree, (P,), P),
        (kernel.WaitForDebugEvent, (P, D), D), (kernel.ContinueDebugEvent, (D, D, D), D), (kernel.TerminateProcess, (P, D), D),
        (kernel.GetThreadContext, (P, P), D), (kernel.SetThreadContext, (P, P), D), (kernel.SuspendThread, (P,), D), (kernel.ResumeThread, (P,), D),
        (kernel.ReadProcessMemory, (P, P, P, c.c_size_t, P), D), (kernel.WriteProcessMemory, (P, P, P, c.c_size_t, P), D),
        (kernel.FlushInstructionCache, (P, P, c.c_size_t), D), (kernel.GetProcAddress, (P, c.c_char_p), P),
        (kernel.DuplicateHandle, (P, P, P, P, D, D, D), D), (kernel.GetFinalPathNameByHandleW, (P, P, D, D), D),
        (security.GetSecurityInfo, (P, D, D, P, P, P, P, P), D),
        (security.ConvertSecurityDescriptorToStringSecurityDescriptorW, (P, D, D, P, P), D)):
    f.argtypes, f.restype = args, result
NO_HANDLE = P(-1).value
SELF = P(-1)


def open_as_is(path, access, share=7):
    """A handle on a file, folder or link itself."""
    h = kernel.CreateFileW("\\\\?\\" + str(path), access, share, None, 3, 0x02200000, None)
    if h == NO_HANDLE:
        raise c.WinError(c.get_last_error())
    return h


def rights(path):
    """Owner and access list in the text form of Windows."""
    h = open_as_is(path, 0x20000)
    sd, text = P(), c.c_wchar_p()
    try:
        if error := security.GetSecurityInfo(h, 1, 5, None, None, None, None, c.byref(sd)):
            raise c.WinError(error)
        security.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 5, c.byref(text), None)
        out = text.value
        kernel.LocalFree(text)
        kernel.LocalFree(sd)
        return out
    finally:
        kernel.CloseHandle(h)


# ---- sch under a debugger

HOOKS = {}
if sys.maxsize > 2**32 and os.environ.get("PROCESSOR_ARCHITECTURE") == "AMD64":
    for name in ("NtCreateFile", "NtOpenFile", "NtSetInformationFile", "NtWriteFile", "NtSetSecurityObject"):
        at = kernel.GetProcAddress(nt._handle, name.encode())
        if c.string_at(at, 3) != b"\x4c\x8b\xd1":  # mov r10, rcx
            sys.exit(f"{name} does not start as expected")
        HOOKS[at] = name
CLASSES = {4: "marks", 10: "rename", 11: "link", 13: "delete", 19: "size", 20: "size", 64: "delete", 65: "rename"}


class Call:
    """One call to the file system, not made yet."""

    def __init__(self, what, path, changes, to=None):
        self.what, self.path, self.changes, self.to = what, path, changes, to

    def __str__(self):
        text = self.what + " " + self.path + (" -> " + self.to if self.to else "")
        return re.sub(r"\.\d+\.\d{4}-\d\d-\d\d@[\d-]+~", ".COPY~", re.sub(r"\.sch-tmp-\w+", ".sch-tmp-X", text))


class Program:
    """sch, held just before each call that opens or changes a file, wherever it
    comes from in the program. It needs no part in sch for that."""

    def __init__(self, *args, **more):
        self.log = tempfile.TemporaryFile(dir=os.environ["TEMP"])
        self.args = args
        self.p = subprocess.Popen([SCH, *args], stdin=subprocess.DEVNULL, stdout=self.log, stderr=subprocess.STDOUT, creationflags=2 | more.pop("flags", 0), **more)
        self.threads, self.process, self.ended = {}, None, False

    def run(self, act):
        """act(program, call) runs while the whole program stands still. The result
        is what sch ends with and says."""
        event = c.create_string_buffer(176)
        armed, deadline = False, time.time() + 120
        while True:
            if not kernel.WaitForDebugEvent(event, 1000):
                if time.time() > deadline:
                    sys.exit(f"sch {self.args} does not end")
                continue
            code, pid, tid = struct.unpack_from("<III", event)
            go = 0x10002
            if code == 3:
                file, self.process, self.threads[tid] = struct.unpack_from("<QQQ", event, 16)
                kernel.CloseHandle(file)
            elif code == 2:
                self.threads[tid], = struct.unpack_from("<Q", event, 16)
            elif code == 6:
                kernel.CloseHandle(struct.unpack_from("<Q", event, 16)[0])
            elif code == 1:
                number, where = struct.unpack_from("<I", event, 16)[0], struct.unpack_from("<Q", event, 32)[0]
                if number == 0x80000003 and not armed:
                    armed = True
                    for at in HOOKS:
                        if not kernel.WriteProcessMemory(self.process, at, b"\xcc", 1, None):
                            raise c.WinError(c.get_last_error())
                        kernel.FlushInstructionCache(self.process, at, 1)
                elif number == 0x80000003 and where in HOOKS:
                    self.hit(tid, where, act)
                elif number != 0xC0000008:  # a close of what is no handle, which only a debugger hears of
                    go = 0x80010001
            kernel.ContinueDebugEvent(pid, tid, go)
            if code == 5:
                break
        self.p.wait()
        self.log.seek(0)
        return self.p.returncode, self.log.read().decode("utf-8", "replace")

    def read(self, at, n):
        buf = c.create_string_buffer(n)
        if not kernel.ReadProcessMemory(self.process, at, buf, n, None):
            raise c.WinError(c.get_last_error())
        return buf.raw

    def hit(self, tid, where, act):
        buf = c.create_string_buffer(1232 + 16)
        ctx = c.addressof(buf) + 15 & ~15
        off = ctx - c.addressof(buf)
        struct.pack_into("<I", buf, off + 0x30, 0x100003)
        thread = self.threads[tid]
        if not kernel.GetThreadContext(thread, ctx):
            raise c.WinError(c.get_last_error())
        reg = lambda at: struct.unpack_from("<Q", buf, off + at)[0]
        rcx, rdx, rsp, r8, r9 = (reg(a) for a in (0x80, 0x88, 0x98, 0xB8, 0xC0))
        # What the breakpoint stands on: mov r10, rcx.
        struct.pack_into("<Q", buf, off + 0xC8, rcx)
        struct.pack_into("<Q", buf, off + 0xF8, where + 3)
        if not kernel.SetThreadContext(thread, ctx):
            raise c.WinError(c.get_last_error())
        if self.ended:
            return
        call = self.describe(HOOKS[where], rcx, rdx, r8, r9, struct.unpack("<6Q", self.read(rsp + 0x28, 48)))
        if call:
            act(self, call)

    def end(self):
        kernel.TerminateProcess(self.process, 9)
        self.ended = True

    def name(self, handle):
        """Where the entry behind a handle of sch lies now."""
        own = P()
        if not kernel.DuplicateHandle(self.process, handle, SELF, c.byref(own), 0, 0, 2):
            return None
        buf = c.create_unicode_buffer(1024)
        n = kernel.GetFinalPathNameByHandleW(own, buf, 1024, 0)
        kernel.CloseHandle(own)
        return buf.value.removeprefix("\\\\?\\") if n else None

    def describe(self, name, rcx, rdx, r8, r9, more):
        if name in ("NtCreateFile", "NtOpenFile"):
            _, root, text = struct.unpack("<QQQ", self.read(r8, 24))
            size, _, _, at = struct.unpack("<HHIQ", self.read(text, 16))
            path = self.read(at, size).decode("utf-16-le", "replace") if size else ""
            if root:
                path = (self.name(root) or "?").rstrip("\\") + ("\\" + path if path else "")
            path = path.removeprefix("\\??\\")
            if not re.match(r"[A-Za-z]:\\", path):
                return None
            new = name == "NtCreateFile" and more[3] & 0xffffffff != 1
            folder = name == "NtCreateFile" and more[4] & 1
            return Call(("make folder" if folder else "make") if new else "open", path, new)
        path = self.name(rcx)
        if not path or path.startswith(os.environ["TEMP"]):
            return None
        if name == "NtSetInformationFile":
            kind, to = CLASSES.get(more[0] & 0xffffffff), None
            if not kind:
                return None
            if kind == "rename":
                size, = struct.unpack("<I", self.read(r8 + 16, 4))
                to = self.read(r8 + 20, size).decode("utf-16-le", "replace")
            return Call(kind, path, True, to)
        return Call({"NtWriteFile": "write", "NtSetSecurityObject": "rights"}[name], path, True)


# ---- the settings of an account

HOME = Path(os.environ["USERPROFILE"])
PLACES = [".cargo", ".gradle", ".m2", ".bundle", ".config", "AppData/Local/pnpm", *(f"AppData/Roaming/{d}" for d in ("pip", "uv", "pypoetry", "Composer", "go", "NuGet", "npm"))]


def snapshot(places=None):
    found = {}

    def add(p):
        s = os.lstat(p)
        if stat.S_ISDIR(s.st_mode) and not s.st_file_attributes & 0x400:
            data = None
            for child in sorted(os.listdir(p)):
                add(p / child)
        else:
            data = p.read_bytes()
        found[str(p.relative_to(HOME)).replace("\\", "/")] = (data, rights(p), s.st_file_attributes & 0x27)

    for p in places or [q for q in HOME.iterdir() if q.name.startswith(".") and q.is_file()] + [HOME / p for p in PLACES]:
        if os.path.lexists(p):
            add(p)
    return found


def clean():
    for p in [q for q in HOME.iterdir() if q.name.startswith(".") and q.is_file()] + [HOME / p for p in PLACES]:
        if p.is_dir():
            shutil.rmtree(p, onexc=lambda f, q, e: (os.chmod(q, stat.S_IWRITE), f(q)))
        elif p.exists():
            os.chmod(p, stat.S_IWRITE)
            p.unlink()


SECRET = b"synthetic-secret-of-the-test"
OWN = {
    ".npmrc": b"; mine\r\n//registry.example.test/:_authToken=" + SECRET + b"\r\nfund=false\r\nignore-scripts=false\r\n",
    ".yarnrc.yml": b"nodeLinker: node-modules\r\nnpmAuthToken: " + SECRET + b"\r\n",
    ".gemrc": b"---\r\n:verbose: true\r\n",
    ".cargo/config.toml": b"[build]\njobs = 2\n",
    "AppData/Roaming/pip/pip.ini": b"[global]\r\ntimeout = 20\r\n",
    "AppData/Roaming/uv/uv.toml": b"concurrent-downloads = 3\r\n",
    "AppData/Roaming/go/env": b"GOPRIVATE=example.test\r\n",
}


def build():
    """The settings that the account had before: some with marks or a list of their own."""
    clean()
    for name, data in OWN.items():
        (HOME / name).parent.mkdir(parents=True, exist_ok=True)
        (HOME / name).write_bytes(data)
    for args in ([".yarnrc.yml", "/grant", "*S-1-5-19:R"], [".cargo/config.toml", "/inheritance:d"]):
        subprocess.run(["icacls", str(HOME / args[0]), *args[1:]], capture_output=True, check=True)
    for name, marks in (("AppData/Roaming/pip/pip.ini", 0x22), ("AppData/Roaming/uv/uv.toml", 0x21)):
        kernel.SetFileAttributesW(str(HOME / name), marks)


def sch(*args, **more):
    p = subprocess.run([SCH, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, **more)
    return p.returncode, p.stdout + p.stderr


def differences(a, b):
    return [f"{k}: {a.get(k)} -> {b.get(k)}"[:400] for k in sorted(a.keys() | b.keys()) if a.get(k) != b.get(k)]


def facts():
    build()
    t = time.time()
    s0 = snapshot()
    print("snapshot", time.time() - t)
    for args in (("apply", "--accept-user-overwrite"), ("apply", "--accept-user-overwrite", "--release-age-hours", "72"), ("remove",)):
        calls, all_calls = [], [0]
        def act(_, call):
            all_calls[0] += 1
            if call.changes:
                calls.append(str(call))
        t = time.time()
        code, out = Program(*args).run(act)
        print(f"== sch {args}: exit {code}, {all_calls[0]} calls, {len(calls)} changes, {time.time() - t:.2f} s")
        print(out[-3000:])
        print(*calls, sep="\n")
    print(differences(s0, snapshot()))
    build()
    t = time.time()
    print(sch("apply", "--accept-user-overwrite")[0], time.time() - t)
    t = time.time()
    print(sch("remove")[0], time.time() - t)
    print(differences(s0, snapshot()))


facts()
