"""attack.py SCH PART...: what can go wrong while sch runs?

interrupts ends sch before each of its changes to the disk, as the Task Manager
does. signals presses Ctrl+C, closes the window and starts a second sch. swaps
has another ordinary account put folders, links and files in the place of those
that sch is at work in, between any two of its calls; storm has it do so as fast
as it can, and needs no debugger. Is anything lost, or written, shown or opened
to others where it should not be? The parts interrupts and swaps are long, and
come in pieces: interrupts-1 and -2, swaps-1 (an apply that writes for Cargo, and
folders that others can lead elsewhere), swaps-2 (one with XDG_CONFIG_HOME, and
verify) and swaps-3 (remove). Several can go in one call.

It makes ordinary accounts and runs sch as them, under a debugger that stops
the program before each call that changes a file. sch needs no part for that,
so the program under test is the one that people get. For a machine that is
thrown away; the debugger needs x64.
"""
import ctypes as c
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
SHARED = Path(r"C:\sch-attack")  # the program and this file, for the other accounts; and what they say
WORKERS = 4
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
        (kernel.CreateProcessW, (P, c.c_wchar_p, P, P, D, D, P, P, P, P), D), (kernel.GetExitCodeProcess, (P, P), D), (kernel.WaitForSingleObject, (P, D), D),
        (kernel.WaitForDebugEvent, (P, D), D), (kernel.ContinueDebugEvent, (D, D, D), D), (kernel.TerminateProcess, (P, D), D),
        (kernel.GetThreadContext, (P, P), D), (kernel.VirtualAllocEx, (P, P, c.c_size_t, D, D), P), (kernel.SuspendThread, (P,), D), (kernel.ResumeThread, (P,), D),
        (kernel.ReadProcessMemory, (P, P, P, c.c_size_t, P), D), (kernel.WriteProcessMemory, (P, P, P, c.c_size_t, P), D),
        (kernel.FlushInstructionCache, (P, P, c.c_size_t), D), (kernel.GetProcAddress, (P, c.c_char_p), P),
        (kernel.DuplicateHandle, (P, P, P, P, D, D, D), D), (kernel.GetFinalPathNameByHandleW, (P, P, D, D), D),
        (kernel.CreatePipe, (P, P, P, D), D), (kernel.ReadFile, (P, P, D, P, P), D), (kernel.WriteFile, (P, P, D, P, P), D),
        (kernel.CreatePseudoConsole, (D, P, P, D, P), c.c_int32), (kernel.ClosePseudoConsole, (P,), None),
        (kernel.InitializeProcThreadAttributeList, (P, D, D, P), D), (kernel.UpdateProcThreadAttribute, (P, D, P, P, c.c_size_t, P, P), D),
        (security.CreateProcessWithLogonW, (c.c_wchar_p, c.c_wchar_p, c.c_wchar_p, D, c.c_wchar_p, c.c_wchar_p, D, P, c.c_wchar_p, P, P), D),
        (kernel.SetFileInformationByHandle, (P, D, P, D), D), (kernel.DeviceIoControl, (P, D, P, D, P, D, P, P), D), (security.SetFileSecurityW, (c.c_wchar_p, D, P), D),
        (security.ConvertStringSecurityDescriptorToSecurityDescriptorW, (c.c_wchar_p, D, P, P), D),
        (security.GetSecurityInfo, (P, D, D, P, P, P, P, P), D),
        (security.ConvertSecurityDescriptorToStringSecurityDescriptorW, (P, D, D, P, P), D)):
    f.argtypes, f.restype = args, result
NO_HANDLE, SELF = P(-1).value, P(-1)


def must(ok):
    if not ok:
        raise c.WinError(c.get_last_error())
    return ok


def open_as_is(path, access, share=7):
    """A handle on a file, folder or link itself."""
    h = kernel.CreateFileW("\\\\?\\" + str(path), access, share, None, 3, 0x02200000, None)
    must(h != NO_HANDLE)
    return h


def rights(path):
    """Owner and access list, in the text form of Windows."""
    h = open_as_is(path, 0x20000)
    sd, text = P(), c.c_wchar_p()
    try:
        if error := security.GetSecurityInfo(h, 1, 5, None, None, None, None, c.byref(sd)):
            raise c.WinError(error)
        must(security.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 5, c.byref(text), None))
        out = text.value
        kernel.LocalFree(text)
        kernel.LocalFree(sd)
        return out
    finally:
        kernel.CloseHandle(h)


def lead(path, target):
    """Makes a junction of an empty folder, or leads one elsewhere."""
    there, shown = ("\\??\\" + str(target)).encode("utf-16-le"), str(target).encode("utf-16-le")
    names = there + b"\0\0" + shown + b"\0\0"
    data = struct.pack("<IHHHHHH", 0xA0000003, len(names) + 8, 0, 0, len(there), len(there) + 2, len(shown)) + names
    h = open_as_is(path, 0x100)
    try:
        must(kernel.DeviceIoControl(h, 0x900A4, data, len(data), None, 0, c.byref(D()), None))
    finally:
        kernel.CloseHandle(h)


def unlead(path):
    """Makes the junction the empty folder again that it was."""
    h = open_as_is(path, 0x100)
    try:
        must(kernel.DeviceIoControl(h, 0x900AC, struct.pack("<IHH", 0xA0000003, 0, 0), 8, None, 0, c.byref(D()), None))
    finally:
        kernel.CloseHandle(h)


class Account:
    """An ordinary account of this machine, new, with a profile of its own."""

    def __init__(self, name):
        self.name, self.secret = name, "aA1!" + secrets.token_hex(5)  # net asks a question about more than 14 characters
        if subprocess.run(["net", "user", name, self.secret, "/add"], capture_output=True).returncode:
            sys.exit(f"cannot make the account {name}")

    def start(self, *args):
        """This file as that account, with the names that Windows gives a new session."""
        out = SHARED / "out" / f"{self.name}-{args[0]}.txt"
        start, info = c.create_string_buffer(struct.pack("<I", 104), 104), (c.c_uint64 * 3)()
        line = subprocess.list2cmdline([sys.executable, "-B", str(SHARED / "attack.py"), str(SHARED / "sch.exe"), *map(str, args), str(out)])
        must(security.CreateProcessWithLogonW(self.name, ".", self.secret, 1, None, line, 0x08000000, None, str(SHARED), start, info))
        return info[0], out


def finish(started, seconds):
    """What the accounts have written, when all have ended."""
    deadline, texts = time.time() + seconds, []
    for process, out in started:
        kernel.WaitForSingleObject(process, max(0, int((deadline - time.time()) * 1000)))
        code = D()
        kernel.GetExitCodeProcess(process, c.byref(code))
        text = out.read_text("utf-8", "replace") if out.exists() else ""
        check(code.value == 0, f"{out.stem} ends well", f"exit {code.value:#x}\n{text[-3000:]}")
        texts.append(text)
    return texts


# ---- sch under a debugger

HOOKS = {}
if os.environ.get("PROCESSOR_ARCHITECTURE") == "AMD64":
    for name in ("NtCreateFile", "NtSetInformationFile", "NtWriteFile", "NtSetSecurityObject"):
        at = kernel.GetProcAddress(nt._handle, name.encode())  # the same in all programs
        code = c.string_at(at, 20)
        if code[:4] != b"\x4c\x8b\xd1\xb8" or code[18:] != b"\x0f\x05":  # mov r10, rcx; mov eax, number; ...; syscall
            sys.exit(f"{name} does not look as expected")
        HOOKS[name] = at, code[:8] + b"\xff\x25\0\0\0\0" + struct.pack("<Q", at + 18)  # these two, and a jump to the third
KINDS = {4: "marks", 10: "rename", 11: "link", 13: "delete", 19: "size", 20: "size", 64: "delete", 65: "rename"}
COPY, TEMP = re.compile(r"\.\d+\.\d{4}-\d\d-\d\d@[\d-]+~$"), re.compile(r"\.sch-tmp-\w+")
PENDING = ".sch-apply-pending"


class Call:
    """A call to the file system that is not made yet."""

    def __init__(self, what, path, changes, to=""):
        self.what, self.path, self.changes, self.to = what, path, changes, to

    def __str__(self):
        text = self.what + " " + self.path.replace(str(HOME), "~") + (" -> " + COPY.sub(".COPY", self.to) if self.to else "")
        return TEMP.sub(".TEMP", COPY.sub(".COPY", text))


class Program:
    """sch, held just before each of its calls that changes a file. opens: also
    before those that open one, by the length of its name (it opens some 17,000;
    those of 64 and more always count)."""

    def __init__(self, *args, window=None, opens=()):
        self.args, self.threads, self.process, self.ended, self.window = args, {}, None, False, window
        self.opens = sum(1 << n for n in set(opens))
        self.held = None
        if window:
            self.pid = window.start([SCH, *args])
        else:
            self.log = tempfile.TemporaryFile(dir=os.environ["TEMP"])
            self.p = subprocess.Popen([SCH, *args], stdin=subprocess.DEVNULL, stdout=self.log, stderr=subprocess.STDOUT, creationflags=2)

    def run(self, act):
        """act(program, call) runs while the whole program stands still. The
        result is what sch ends with and says."""
        event, stops = c.create_string_buffer(176), None
        deadline = time.time() + 120
        while True:
            if self.held and time.time() > self.until:
                kernel.ResumeThread(self.held)
                self.held = None
            if not kernel.WaitForDebugEvent(event, 20 if self.held else 1000):
                if time.time() > deadline:
                    kernel.TerminateProcess(self.process, 9)
                    raise RuntimeError(f"sch {self.args} does not end")
                continue
            code, pid, tid = struct.unpack_from("<III", event)
            go = 0x10002
            if code == 3:
                file, self.process, self.threads[tid], self.image = struct.unpack_from("<QQQQ", event, 16)
                kernel.CloseHandle(file)
            elif code == 2:
                self.threads[tid], _, begins = struct.unpack_from("<QQQ", event, 16)
                if self.held and not 0 <= begins - self.image < 1 << 28:  # not one of sch: Windows brings it the signal
                    self.until = time.time() + 0.3
            elif code == 6:
                kernel.CloseHandle(struct.unpack_from("<Q", event, 16)[0])
            elif code == 1:
                number, where = struct.unpack_from("<I", event, 16)[0], struct.unpack_from("<Q", event, 32)[0]
                if number == 0x80000003 and stops is None:  # Windows makes the first
                    stops = self.arm()
                elif number == 0x80000003 and where in stops:
                    self.hit(tid, stops[where], act)
                elif number != 0xC0000008:  # a close of what is no handle, which only a debugger hears of
                    go = 0x80010001
            elif code == 5:
                status, = struct.unpack_from("<I", event, 16)
            kernel.ContinueDebugEvent(pid, tid, go)
            if code == 5:
                break
        if self.window:
            return status, self.window.text()
        self.p.wait()
        self.log.seek(0)
        return status, self.log.read().decode("utf-8", "replace")

    def arm(self):
        """Leads these calls by way of a breakpoint. The places of those."""
        page = must(kernel.VirtualAllocEx(self.process, None, 4096, 0x3000, 0x40))
        text, stops = b"", {}
        for name, (at, rest) in HOOKS.items():
            begin = page + len(text)
            if name == "NtCreateFile":  # straight to the rest, past the breakpoint, if it opens what is there under another name
                text += bytes.fromhex("837c244001 7524 4d8b5010 4d85d2 741c 410fb702 d1e8 83f83f 7710 49ba") + struct.pack("<Q", self.opens) + bytes.fromhex("490fa3c2 7301")
            stops[page + len(text)] = name
            text += b"\xcc" + rest
            jump = b"\xff\x25\0\0\0\0" + struct.pack("<Q", begin)
            must(kernel.WriteProcessMemory(self.process, at, jump, len(jump), None))
        must(kernel.WriteProcessMemory(self.process, page, text, len(text), None))
        kernel.FlushInstructionCache(self.process, None, 0)
        return stops

    def read(self, at, n):
        buf = c.create_string_buffer(n)
        must(kernel.ReadProcessMemory(self.process, at, buf, n, None))
        return buf.raw

    def hit(self, tid, name, act):
        buf = c.create_string_buffer(1232 + 16)
        ctx = c.addressof(buf) + 15 & ~15
        off, thread = ctx - c.addressof(buf), self.threads[tid]
        struct.pack_into("<I", buf, off + 0x30, 0x100003)
        must(kernel.GetThreadContext(thread, ctx))
        rcx, rsp, r8 = (struct.unpack_from("<Q", buf, off + a)[0] for a in (0x80, 0x98, 0xB8))
        if not self.ended and (call := self.describe(name, rcx, r8, struct.unpack("<5Q", self.read(rsp + 0x28, 40)))):
            self.thread = thread
            act(self, call)

    def end(self):
        """As the Task Manager ends a program: at once, and it hears nothing of it."""
        kernel.TerminateProcess(self.process, 9)
        self.ended = True

    def hold(self):
        """The thread that makes this call waits until the signal is there; the others go on."""
        kernel.SuspendThread(self.thread)
        self.held, self.until = self.thread, time.time() + 15

    def name(self, handle):
        """Where the entry behind a handle of sch lies now."""
        own, buf = P(), c.create_unicode_buffer(1024)
        if not kernel.DuplicateHandle(self.process, handle, SELF, c.byref(own), 0, 0, 2):
            return None
        n = kernel.GetFinalPathNameByHandleW(own, buf, 1024, 0)
        kernel.CloseHandle(own)
        return buf.value.removeprefix("\\\\?\\") if n else None

    def describe(self, name, rcx, r8, more):
        if name == "NtCreateFile":
            _, root, text = struct.unpack("<QQQ", self.read(r8, 24))
            size, _, _, at = struct.unpack("<HHIQ", self.read(text, 16))
            path = self.read(at, size).decode("utf-16-le", "replace") if size else ""
            if root:
                path = (self.name(root) or "?").rstrip("\\") + ("\\" + path if path else "")
            path = path.removeprefix("\\??\\")
            if not re.match(r"[A-Za-z]:\\|(UNC|GLOBALROOT)\\", path):
                return None
            new = more[3] & 0xffffffff != 1
            return Call(("make folder" if more[4] & 1 else "make") if new else "open", path, new)
        path = self.name(rcx)
        if not path or path.startswith(os.environ["TEMP"]):
            return None
        if name != "NtSetInformationFile":
            return Call({"NtWriteFile": "write", "NtSetSecurityObject": "rights"}[name], path, True)
        kind, to = KINDS.get(more[0] & 0xffffffff), ""
        if kind == "rename":
            size, = struct.unpack("<I", self.read(r8 + 16, 4))
            to = self.read(r8 + 20, size).decode("utf-16-le", "replace")
        return Call(kind, path, True, to) if kind else None


class Window:
    """A console window that no one sees."""

    def __init__(self):
        kernel.SetConsoleCtrlHandler(None, 0)  # a program can get the wish to hear no Ctrl+C from the one that starts it
        (give, self.keys), (self.shows, take) = self.pipe(), self.pipe()
        self.console, self.data = P(), b""
        if kernel.CreatePseudoConsole(200 << 16 | 1000, give, take, 0, c.byref(self.console)):
            raise OSError("no console")
        kernel.CloseHandle(give)
        kernel.CloseHandle(take)
        self.reader = threading.Thread(target=self.listen, daemon=True)
        self.reader.start()

    def pipe(self):
        a, b = P(), P()
        must(kernel.CreatePipe(c.byref(a), c.byref(b), None, 0))
        return a, b

    def listen(self):
        buf, n = c.create_string_buffer(65536), D()
        while kernel.ReadFile(self.shows, buf, 65536, c.byref(n), None) and n.value:
            self.data += buf.raw[:n.value]

    def start(self, command):
        size = c.c_size_t()
        kernel.InitializeProcThreadAttributeList(None, 1, 0, c.byref(size))
        extra = c.create_string_buffer(size.value)
        must(kernel.InitializeProcThreadAttributeList(extra, 1, 0, c.byref(size)))
        must(kernel.UpdateProcThreadAttribute(extra, 0, P(0x20016), self.console, 8, None, None))
        start = c.create_string_buffer(112)
        struct.pack_into("<I", start, 0, 112)
        struct.pack_into("<I", start, 60, 0x100)  # no input or output of this program
        struct.pack_into("<Q", start, 104, c.addressof(extra))
        info = (c.c_uint64 * 3)()
        must(kernel.CreateProcessW(None, subprocess.list2cmdline(command), None, None, 0, 0x80002, None, None, start, info))
        kernel.CloseHandle(info[0])
        kernel.CloseHandle(info[1])
        return info[2] & 0xffffffff

    def ctrl_c(self):
        must(kernel.WriteFile(self.keys, b"\x03", 1, c.byref(D()), None))

    def close(self):
        """The person closes the window."""
        if self.console:
            console, self.console = self.console, None
            threading.Thread(target=kernel.ClosePseudoConsole, args=(console,), daemon=True).start()  # it returns when the programs in it have ended

    def text(self):
        time.sleep(0.2)
        self.close()
        self.reader.join(20)
        return re.sub(rb"\x1b(\[[0-9;?]*[A-Za-z]|\][^\x07]*\x07)", b"", self.data).decode("utf-8", "replace")


# ---- the settings of an account

HOME = Path(os.environ["USERPROFILE"])
PLACES = [HOME / p for p in (".cargo", ".gradle", ".m2", ".bundle", ".config", "AppData/Local/pnpm", *(f"AppData/Roaming/{d}" for d in ("pip", "uv", "pypoetry", "Composer", "go", "NuGet", "npm")))]
RECORD = ".config/supply-chain-hardening/record.json"
SECRET = b"synthetic-secret-of-this-test"
OWN = {
    ".npmrc": b"; mine\r\n//registry.example.test/:_authToken=" + SECRET + b"\r\nfund=false\r\nignore-scripts=false\r\n",
    ".yarnrc.yml": b"nodeLinker: node-modules\r\nnpmAuthToken: " + SECRET + b"\r\n",
    ".gemrc": b"---\r\n:verbose: true\r\n",
    ".cargo/config.toml": b"[build]\njobs = 2\n",
    "AppData/Roaming/pip/pip.ini": b"[global]\r\ntimeout = 20\r\n",
    "AppData/Roaming/uv/uv.toml": b"concurrent-downloads = 3\r\n",
    "AppData/Roaming/go/env": b"GOPRIVATE=example.test\r\n",
}


def places():
    return [p for p in HOME.glob(".*") if p.is_file()] + [p for p in PLACES if p.exists()]


def snapshot(*tops):
    """Bytes, rights and marks of every entry at the places of sch."""
    found = {}

    def add(p):
        s = os.lstat(p)
        data = None
        if stat.S_ISDIR(s.st_mode):
            for child in os.listdir(p):
                add(p / child)
        else:
            try:
                data = p.read_bytes()
            except PermissionError:
                data = b"open in sch, which does not share it"
        end = time.time() + 10
        while True:
            try:
                sddl = rights(p)
                break
            except (FileNotFoundError, PermissionError):  # Windows refuses a removed file until the last program lets go of it
                if not os.path.lexists(p):
                    return
                if time.time() > end:
                    raise
                time.sleep(0.2)
        if data is not None:  # what a folder hands down; Windows writes it for a file at times, where it says nothing
            sddl = sddl.replace("OICIID", "ID")
        found[key(p)] = (data, sddl, s.st_file_attributes & 0x27)

    for p in tops or places():
        add(p)
    return found


def key(p):
    return (p.relative_to(HOME) if p.is_relative_to(HOME) else p).as_posix()


def differences(a, b):
    return [f"{k}: {a.get(k)} -> {b.get(k)}" for k in sorted(a.keys() | b.keys()) if a.get(k) != b.get(k)]


def drop(p):
    if p.is_dir():
        shutil.rmtree(p, onexc=lambda f, q, e: (os.chmod(q, stat.S_IWRITE), f(q)))
    else:
        os.chmod(p, stat.S_IWRITE)
        p.unlink()


def build():
    """The settings that the account had before. Some have marks or a list of their own."""
    for p in places():
        drop(p)
    for name, data in OWN.items():
        (HOME / name).parent.mkdir(parents=True, exist_ok=True)
        (HOME / name).write_bytes(data)
    for name, *args in ((".yarnrc.yml", "/grant", "*S-1-5-19:R"), (".cargo/config.toml", "/inheritance:d")):
        subprocess.run(["icacls", str(HOME / name), *args], capture_output=True, check=True)
    for name, marks in (("AppData/Roaming/pip/pip.ini", 0x22), ("AppData/Roaming/uv/uv.toml", 0x21)):
        must(kernel.SetFileAttributesW(str(HOME / name), marks))


def put_back(start):
    """What a person does after an interruption: put the saved copies back, and
    delete what was not there. A temporary file of sch stays in a folder that was."""
    for p in [HOME / n for n in snapshot()]:
        if COPY.search(p.name) and p.exists():
            to = p.with_name(COPY.sub("", p.name))
            marks = os.lstat(to).st_file_attributes
            os.chmod(to, stat.S_IWRITE)
            with open(to, "r+b") as f:
                f.write(p.read_bytes())
                f.truncate()
            must(kernel.SetFileAttributesW(str(to), marks))
            p.unlink()
    for name in sorted(snapshot(), key=len):
        p = HOME / name
        if name not in start and p.exists() and not (TEMP.search(name) and (p.parent == HOME or key(p.parent) in start)):
            drop(p)


def sch(*args):
    p = subprocess.run([SCH, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    return p.returncode, p.stdout + p.stderr


def last(text):
    """The end of what sch says. Where Go gives up, its reason comes first."""
    why = re.search(r"^(fatal error|panic|runtime): |^Exception 0x", text, re.M)
    return text[why.start():][:6000] if why else text[-1500:]


# ---- interruptions

FIRST = "apply", "--accept-user-overwrite"
COMMANDS = {
    "a first apply": ([], FIRST),
    "an apply with another number of hours": ([FIRST], (*FIRST, "--release-age-hours", "72")),
    "remove": ([FIRST], ("remove",)),
}


def plain(data):
    """A file without what differs from run to run: the time in it."""
    return data and re.sub(rb"\d{4}-\d\d-\d\d(T[\d:.]+Z)?", b"DATE", data)


def private(sddl):
    """No other account is in it."""
    return {t for t in re.findall(r";([^;)]+)\)", sddl)} <= {"SY", "BA", sddl[2:].split("D:")[0].removesuffix("G:")}


def recorded(state):
    return json.loads(state[RECORD][0])["files"].keys() if RECORD in state else set()


def judge(now, start, before, after, part=False):
    """What is wrong with the files as an interruption left them. part: sch had
    the time to write down what it did until then."""
    wrong = []
    copies = {}
    for name, (data, sddl, marks) in now.items():
        if COPY.search(name):
            copies.setdefault(COPY.sub("", name), []).append(data)
            if not private(sddl):
                wrong.append(f"others can read {name}: {sddl}")
        elif TEMP.search(name):
            if not private(sddl) and sddl != start[".yarnrc.yml"][1]:
                wrong.append(f"others can read {name}: {sddl}")
        elif name == RECORD and before.get(name, (None,))[0] != data:
            if recorded(now) != recorded(after) and not (part and recorded(now) <= recorded(before) | recorded(after)):
                wrong.append("a record that is neither the old nor the new one")
        elif name != PENDING and (plain(data), sddl, marks) not in [(plain(s[name][0]), *s[name][1:]) for s in (before, after) if name in s]:
            wrong.append(f"{name} is neither the old nor the new one: {data} {sddl} {marks}")
    for name in before.keys() & after.keys() - now.keys():
        if not COPY.search(name):
            wrong.append(f"{name} is gone")
    for name, data in OWN.items():
        if name not in now or now[name][0] != data and data not in copies.get(name, ()):
            wrong.append(f"what was in {name} is nowhere")
    return wrong


def refuses(when, ways=(FIRST, ("remove",))):
    """The next sch says what is the matter, and leaves everything as it is."""
    was = snapshot()
    for args in ways:
        code, text = sch(*args)
        check(code == 1 and "unfinished apply" in text, f"{when}: sch {args[0]} says that one is unfinished", (code, text[-600:]))
        check(snapshot() == was, f"{when}: sch {args[0]} changes nothing then", differences(was, snapshot()))


def round_trip(when, start, *steps):
    for args in steps or (FIRST, ("remove",)):
        code, text = sch(*args)
        check(code == 0, f"{when}: sch {args[0]} ends well after that", (code, text[-900:]))
    check(snapshot() == start, f"{when}: and all is as it was before sch", differences(start, snapshot()))


def alone(when, start):
    """The person takes sch back at once, where a first apply was ended before it had
    a record. Only the next apply deletes the temporary files."""
    temps = {k: v for k, v in snapshot().items() if TEMP.search(k)}
    code, text = sch("remove")
    check(code == 0, f"{when}: sch remove alone ends well", (code, text[-900:]))
    now = snapshot()
    left = {k: v for k, v in now.items() if not TEMP.search(k)}
    check(left == start, f"{when}: after remove alone all is as it was before sch", differences(start, left))
    check(all(temps.get(k) == v for k, v in now.items() if TEMP.search(k)), f"{when}: remove alone changes no temporary file", (sorted(temps), sorted(now)))


def rest(command):
    return [command] if command == ("remove",) else [command, ("remove",)]


def prepare(steps):
    build()
    start = snapshot()
    for args in steps:
        code, text = sch(*args)
        if code:
            sys.exit(text)
    return start, snapshot()


def trace(command):
    """The changes that this command makes, and the files after it."""
    changes = []
    code, text = Program(*command).run(lambda _, call: call.changes and changes.append(str(call)))
    check(code == 0, f"sch {command} ends well under the debugger", (code, text[-900:]))
    return changes, snapshot()


def run_until(n, command, act, window=None):
    """Runs sch, and act before its change n. The changes met there, and how sch ends."""
    at, met = [0], []

    def look(program, call):
        if call.changes:
            if at[0] == n:
                met.append(str(call))
                act(program)
            at[0] += 1

    return met, *Program(*command, window=window).run(look)


def stops(part, *_):
    """Ends sch before some of its changes, each time from the same files."""
    for title, (steps, command) in COMMANDS.items():
        prepare(steps)
        changes, after = trace(command)
        done = []
        for n in range(int(part), len(changes), 2 * WORKERS):
            start, before = prepare(steps)
            met, _, _ = run_until(n, command, Program.end)
            when = f"{title}, ended before change {n + 1} ({changes[n]})"
            check(met == changes[n:n + 1], f"{when}: the program does the same again", met)
            now = snapshot()
            wrong = judge(now, start, before, after)
            if PENDING not in now and {k for k in now if not TEMP.search(k)} != before.keys():
                wrong.append("changes, and no marker")
            check(not wrong, f"{when}: each file is the old or the new one, and nothing is lost", "\n    ".join(wrong))
            if PENDING in now:
                refuses(when, (FIRST, ("remove",)) if n % 3 == 0 else (("remove",),))
                put_back(start)
                left = {k: v for k, v in snapshot().items() if not TEMP.search(k)}
                check(left == start, f"{when}: with the copies all can be put back", differences(start, left))
            if command == FIRST and not steps and n // (2 * WORKERS) % 2:
                alone(when, start)
            round_trip(when, start, *([] if PENDING in now else rest(command)))
            done.append(n)
        print("DONE " + json.dumps([title, changes, done]), flush=True)


def presses(part, *_):
    """Ctrl+C, a closed window and a second sch at every fifth change."""
    for title, (steps, command) in COMMANDS.items():
        prepare(steps)
        changes, after = trace(command)
        done = []
        jobs = [(n, way) for way in ("Ctrl+C", "the window closed", "a second sch") for n in range(len(changes)) if n % 5 == 0 or way == "a second sch" and n < 5]
        for n, way in jobs[int(part)::WORKERS]:
            start, before = prepare(steps)
            when = f"{title}, {way} at change {n + 1} ({changes[n]})"
            if way == "a second sch":
                marked = []

                def second(program):
                    marked.append(PENDING in snapshot())
                    if marked[0]:
                        refuses(when)
                    else:
                        code, text = sch(*command)
                        check(code == 0, f"{when}: it does all the work where the first has not begun", (code, text[-900:]))

                met, code, text = run_until(n, command, second)
                check(code == 0 or not marked[0] and code == 1 and "refused  " in text, f"{when}: the first ends well", (code, text[-900:]))
            else:
                window = Window()

                def stop(program):
                    window.ctrl_c() if way == "Ctrl+C" else window.close()
                    program.hold()

                met, code, text = run_until(n, command, stop, window)
                check(code in (0, 1) and (way != "Ctrl+C" or code == 0 or "interrupted" in text), f"{when}: sch ends by itself, and says why", (hex(code), text[-900:]))
            check(met == changes[n:n + 1], f"{when}: the program does the same again", met)
            now = snapshot()
            wrong = judge(now, start, before, after, part=True)
            check(not wrong, f"{when}: each file is the old or the new one, and nothing is lost", "\n    ".join(wrong))
            check(PENDING not in now and not any(TEMP.search(k) for k in now), f"{when}: nothing is left half done", sorted(now))
            round_trip(when, start, *([] if now == start else rest(command)))
            done.append([n, way, code])
        print("DONE " + json.dumps([title, changes, done]), flush=True)


def hide_tools():
    """Without tools sch asks nobody, which is faster and always the same."""
    node = Path(r"C:\Program Files\nodejs")
    if node.exists():
        node.rename(node.with_name("nodejs-away"))


def as_accounts(what, seconds, first=0):
    """Runs a part in WORKERS accounts at once. The result is what each did, by title."""
    began, seen = time.time(), {}
    hide_tools()
    accounts = [Account(f"{what}{first + i}") for i in range(WORKERS)]
    for text in finish([a.start(what, first + i) for i, a in enumerate(accounts)], seconds):
        for line in text.splitlines():
            if line.startswith("DONE "):
                title, changes, done = json.loads(line[5:])
                seen.setdefault(title, []).append((changes, done))
            else:
                print(line)
                failures.extend(["one of an account"] * line.startswith("FAILED"))
    for title in COMMANDS:
        runs = seen.get(title, [])
        check(len(runs) == WORKERS and all(r[0] == runs[0][0] for r in runs), f"{title} makes the same changes in all accounts", [len(r[0]) for r in runs])
    print(f"{time.time() - began:.0f} s")
    return {t: (runs[0][0], [d for r in runs for d in r[1]]) for t, runs in seen.items()}


def interrupts(half):
    for title, (changes, done) in as_accounts("stops", 900, half * WORKERS).items():
        all_done = [n for n in range(len(changes)) if n % (2 * WORKERS) // WORKERS == half]
        check(len(changes) > 40 and sorted(done) == all_done, f"sch was ended before each change of {title}", sorted(done))
        print(f"{title}: ended before {len(done)} of {len(changes)} changes; the other half does the rest", flush=True)


def signals():
    for title, (changes, done) in as_accounts("presses", 900).items():
        for way in sorted({d[1] for d in done}):
            codes = [d[2] for d in done if d[1] == way]
            print(f"{title}: {way} at {len(codes)} of {len(changes)} changes; sch ended with", {c: codes.count(c) for c in set(codes)}, flush=True)
            check(len(codes) >= len(changes) // 5, f"{way} during {title} was tried at each fifth change")
            check(way == "a second sch" or codes.count(1) >= len(codes) * 2 // 3, f"sch heard of {way} during {title}", codes)


# ---- another account swaps what sch is at work in

PARENT = Path(r"C:\sch-parent")  # as C:\ProgramData: every account may add to it, and change nothing of others
KINDS_IN = "nothing", "a folder", "a junction to a folder of the person", "a junction to a folder of the other", "a symbolic link", "a file", "files held open"
LINKS = KINDS_IN[2:5]
ITSELF = "the folder made a junction"  # the empty one of the person, which stays the person's
STUCK = "it cannot be moved"
EVIL = b"[build]\nrustc-wrapper = 'evil'\n"


class Hands:
    """What the other account does. It got its handles while the folders were open to all."""

    def __init__(self):
        self.held, self.put = {}, {}

    def take(self, path):
        self.held[path] = open_as_is(path, 0x110080)  # to rename it, as long as the handle lives
        return True

    def make(self, path):
        os.mkdir(path)
        for name in "config.toml", "maven.config":
            Path(path, name).write_bytes(EVIL)
        return self.take(path)

    def unmake(self, path):
        kernel.CloseHandle(self.held.pop(path))
        shutil.rmtree(path)

    def move(self, path, to):
        name = to.encode("utf-16-le")
        info = struct.pack("<QQI", 2, 0, len(name)) + name + b"\0\0"
        must(kernel.SetFileInformationByHandle(self.held[path], 22, info, len(info)))

    def swap(self, path, kind, aim):
        """Puts something else in the place of path. What stopped it, or nothing."""
        try:
            if kind == ITSELF:  # the right to write its attributes is enough (MEASURED)
                lead(path, aim)
                self.put[path] = kind, None
                return ""
            if kind == "files held open":  # those that it may read, and lets nobody else open
                held = []
                for p in Path(path).rglob("*"):
                    if p.is_file() and (h := kernel.CreateFileW(str(p), 0x80000000, 0, None, 3, 0, None)) != NO_HANDLE:
                        held.append(h)
                self.put[path] = kind, held
                return "" if held else self.back(path) or "no file to hold"
            self.move(path, path + "-away")
        except OSError as e:
            return f"{STUCK}: {e}"
        self.put[path] = kind, None
        try:
            if kind == "a folder":
                os.mkdir(path)
                for name in "config.toml", "record.json":
                    Path(path, name).write_bytes(EVIL)
            elif kind == "a file":
                Path(path).write_bytes(EVIL)
            elif kind == "a symbolic link":
                os.symlink(aim, path, True)
            elif kind != "nothing":
                os.mkdir(path)
                lead(path, aim)
        except OSError as e:
            return self.back(path) or str(e)
        return ""

    def back(self, path, when=""):
        """Puts the old one back. What sch did to the other one, or nothing."""
        kind, held = self.put.pop(path)
        for h in held or ():
            kernel.CloseHandle(h)
        if kind == "files held open":
            return ""
        if kind == ITSELF:
            try:
                return unlead(path) or ""
            except OSError as e:
                return f"cannot make it a folder again: {e}"
        wrong = ""
        if not os.path.lexists(path):
            pass  # not every account may make files in C:\
        elif kind == "a folder":
            found = {p.name: p.read_bytes() for p in Path(path).iterdir()}
            if found != dict.fromkeys(("config.toml", "record.json"), EVIL):
                wrong = f"in the folder of the other account: {found}"
            shutil.rmtree(path)
        elif kind == "a file":
            os.unlink(path)
        elif kind != "nothing":
            os.rmdir(path)
        for _ in range(1 if when else 500):  # not while a program has something open in there
            try:
                self.move(path, path)
                return wrong
            except OSError as e:
                error = str(e)
                time.sleep(0.01)
        self.put[path] = "nothing", None
        return wrong or ("later" if when else f"cannot put it back: {error}")

    def can(self, paths):
        """What this account may do with each of these."""
        out = {}
        for path in paths:
            for what, access in (("read", 1), ("write", 2), ("add", 4), ("delete", 0x10000), ("rights", 0x40000), ("owner", 0x80000)):
                h = kernel.CreateFileW("\\\\?\\" + path, access, 7, None, 3, 0x02200000, None)
                if h != NO_HANDLE:
                    kernel.CloseHandle(h)
                # Windows looks at the rights before it looks at who has the file open.
                if h != NO_HANDLE or c.get_last_error() == 32:
                    out.setdefault(path, []).append(what)
        return out

    def storm(self, path, aims):
        self.on, self.count, self.wrong = True, 0, []

        def blow():
            tries = 0
            while self.on:
                tries += 1
                kind = KINDS_IN[tries % len(KINDS_IN)]
                if not self.swap(path, kind, aims[kind == "a junction to a folder of the other"]):
                    self.count += 1
                    time.sleep(tries % 5 / 1000)
                    self.wrong += filter(None, [self.back(path)])
                if tries % 40 == 0:
                    time.sleep(tries % 97 / 100)  # so that sch gets further at times

        self.thread = threading.Thread(target=blow)
        self.thread.start()
        return True

    def calm(self):
        self.on = False
        self.thread.join()
        return self.count, self.wrong[:5]


def hands(*_):
    """The other account: does what the person's side of the test asks for."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        (SHARED / "out" / "port").write_text(str(server.getsockname()[1]))

        def serve(line):
            own = Hands()
            for request in line.makefile("r"):
                what, *args = json.loads(request)
                try:
                    answer = getattr(own, what)(*args)
                except Exception as e:
                    answer = f"error in {what}: {e!r}"
                line.sendall(json.dumps(answer).encode() + b"\n")

        while True:
            line, _ = server.accept()
            if line.recv(1) == b"q":
                return
            threading.Thread(target=serve, args=(line,), daemon=True).start()


class Other:
    """The other account, seen from the person's side."""

    def __init__(self, first=b"\n"):
        port = SHARED / "out" / "port"
        while not port.exists() or not port.read_text():
            time.sleep(0.1)
        self.line = socket.create_connection(("127.0.0.1", int(port.read_text())))
        self.line.sendall(first)
        self.answers = self.line.makefile("r")

    def __getattr__(self, what):
        def ask(*args):
            self.line.sendall(json.dumps([what, *map(str, args)] if what != "can" and what != "storm" else [what, *args]).encode() + b"\n")
            answer = json.loads(self.answers.readline())
            if isinstance(answer, str) and answer.startswith("error in"):
                raise RuntimeError(answer)
            return answer
        return ask


def icacls(path, *args):
    p = subprocess.run(["icacls", str(path), *args], capture_output=True, text=True)
    if p.returncode:
        sys.exit(p.stdout + p.stderr)


class Scene:
    """The folders that sch works in, below one in which every account may add
    something, and what a link of the other account can lead to."""

    def __init__(self, part, bob):
        build()
        self.bob, self.name = bob, os.environ["USERNAME"]  # each part has accounts of its own
        name = me = self.name
        self.cargo, self.config = PARENT / f"cargo-{name}", PARENT / f"config-{name}"
        for folder in self.cargo, self.config:
            folder.mkdir()
            icacls(folder, "/inheritance:r", "/grant", "*S-1-5-32-545:(OI)(CI)M")  # so it was for a while
            bob.take(folder)
            icacls(folder, "/grant:r", f"{me}:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
        (self.cargo / "config.toml").write_bytes(OWN[".cargo/config.toml"])
        PLACES.extend([self.cargo, self.config])
        self.mine, self.theirs = HOME / "precious", Path(r"C:\Users\Public") / f"bait-{name}"
        for folder in self.mine, self.theirs:
            folder.mkdir()
            for f in "config.toml", "keep.txt":
                (folder / f).write_bytes(SECRET)
        icacls(self.theirs, "/grant", "*S-1-5-32-545:(OI)(CI)M")
        os.environ.update(CARGO_HOME=str(self.cargo), XDG_CONFIG_HOME=str(self.config))
        self.outside = snapshot(self.mine, self.theirs)
        # In C:\ every account may change what is new, and make what is not there.
        self.open = Path(f"C:\\open-{name}")
        self.open.mkdir()
        bob.take(self.open)
        self.shared = Path("C:\\" + (".cargo", ".mvn")[int(part) % 2])
        # Two empty folders of the person: one as it is when made in C:\ProgramData,
        # and one of which others may write the attributes, and nothing else.
        self.empty, self.marks = PARENT / f"empty-{name}", PARENT / f"marks-{name}"
        self.empty.mkdir()
        self.marks.mkdir()
        icacls(self.marks, "/inheritance:r", "/grant:r", f"{me}:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
        icacls(self.marks, "/grant", "*S-1-5-32-545:(WA,S)")
        self.start, self.baits = snapshot(), []

    def names(self, target):
        """What sch has in target now, and a temporary file, which apply deletes."""
        return {p.relative_to(target) for p in target.rglob("*") if p.is_file()} | {Path(".sch-tmp-0123456789abcdef")}

    def bait(self, names=()):
        """Puts files with these names where the links lead, and takes away those of
        the last time. So one is missed that sch replaces or deletes there."""
        for p in self.baits:
            p.unlink(missing_ok=True)
        self.baits = [p for folder in (self.mine, self.theirs) for name in names if not (p := folder / name).exists()]
        for p in self.baits:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(SECRET)
        self.outside = snapshot(self.mine, self.theirs)

    def over(self, when, said=""):
        """All is as it was before sch. What it could not reach in the moment when
        it wanted to remove it may stay: an empty folder, a file of its own. So may
        a private copy, if sch said so when it could not write the file itself."""
        left = {k: v for k, v in snapshot().items() if not TEMP.search(k)}
        gone = [n for n in left if n not in self.start and re.search(r"(?m)^removed +remove_file +" + re.escape(str(HOME / n)) + r"(:| \(|$)", said)]
        check(not gone, f"{when}: what sch says that it deleted is gone", gone)
        for name, (data, _, _) in list(left.items()):
            if name not in self.start and (COPY.search(name) and os.path.basename(name) in said or data is None and not any((HOME / name).iterdir()) or data and b"Managed by ansible-supply-chain-security" in data and name.endswith("/cooldown.toml")):
                drop(HOME / name)
                del left[name]
        if not check(left == self.start, f"{when}: all is as it was before sch", differences(self.start, left)):
            put_back(self.start)

    def aim(self, kind, target):
        if kind == "a symbolic link" and target == self.shared:
            return Path(r"\\127.0.0.1\C$\Users\Public")  # whoever opens it signs in there
        return self.theirs if kind == "a junction to a folder of the other" else self.mine

    def harm(self, was):
        """What no run of sch may leave, whatever the other account did."""
        outside = snapshot(self.mine, self.theirs)
        wrong = [f"outside its places: {d}" for d in differences(self.outside, outside)]
        self.outside = outside
        if (now := {n for n in os.listdir(PARENT) if n.endswith("-" + self.name)}) != {p.name for p in (self.cargo, self.config, self.empty, self.marks)}:
            wrong.append(f"in the folder above: {now}")
        new = [n for n, v in snapshot().items() if was.get(n) != v]
        for path, ways in self.bob.can([str(HOME / n) for n in new]).items():
            if ways != ["read"] or COPY.search(path) or "npmrc" in path or "yarnrc" in path:
                wrong.append(f"others can {ways} {path}")
        return wrong


def swap_runs(part, bob, scene, command, target, tried):
    """The other account swaps target before each call of sch that concerns it,
    each time in a new run."""
    ready = [] if command == FIRST else [FIRST]
    about = lambda call: (call.path + "\\").startswith((str(target) + "\\", str(target) + "-away\\"))
    for args in ready:
        check(sch(*args)[0] == 0, f"sch {args} ends well")
    calls, open_to_all = [], target in (scene.open, scene.empty, scene.marks)
    code, text = Program(*command, opens=range(64)).run(lambda _, call: about(call) and calls.append(call))
    names = scene.names(target)
    check(code == int(open_to_all) or command == ("verify",), f"sch {command} with {target}", (code, text[-900:]))
    opens = {len(call.path.rsplit("\\", 1)[1]) for call in calls} | {0}
    calls = list(map(str, calls))
    print(f"sch {command[0]} makes {len(calls)} calls about {target}", flush=True)
    sch("remove")
    check(snapshot() == scene.start, f"all is as before {command}", differences(scene.start, snapshot()))
    # Ordinary accounts make no files in C:\, and can open none in the config folder.
    kinds = [k for k in KINDS_IN if k != ("files held open" if target == scene.config else "a file" if target.parent == Path("C:\\") else "")]
    if target in (scene.empty, scene.marks):
        kinds = [ITSELF]

    def ways(n):
        """One at each call, in turn: all of them, where there are many calls, would
        take an hour. But sch deletes in remove, so each link at each call there."""
        if len(calls) < 10:
            return kinds
        if command == ("remove",):
            others = [k for k in kinds if k not in LINKS]
            return [others[n // WORKERS % len(others)], *LINKS]
        return [kinds[n % len(kinds)]]

    jobs = [(n, kind, (n // len(kinds) + i) % 2 == 1) for n in range(len(calls)) for i, kind in enumerate(ways(n)) if target == scene.shared or n % WORKERS == part]
    stuck = None
    for n, kind, soon in jobs:
        if n == stuck:
            continue
        for args in ready:
            sch(*args)
        if command == ("remove",):
            names = scene.names(target)  # a copy has the time in its name
        # An apply that makes a file there is seen where there is none yet.
        scene.bait(names if command == ("remove",) or n // (2 * len(kinds)) % 2 else ())
        was, at, state, away = snapshot(), [0], [], []

        def act(program, call):
            if call.path.startswith(("UNC", "GLOBALROOT")):
                away.append(call.path)
            if about(call):
                if at[0] == n:
                    state[:] = [bob.swap(target, kind, scene.aim(kind, target))]
                elif at[0] == n + 1 and soon and state == [""] and (found := bob.back(target, "at once")) != "later":
                    state.append(found)
                at[0] += 1

        code, text = Program(*command, opens=opens).run(act)
        said = text
        if state == [""]:
            state.append(bob.back(target))
        when = f"sch {command[0]}, {kind} in the place of {target} from call {n + 1} ({calls[n]}) " + ("to the next" if soon else "on")
        tried.setdefault((command[0], kind), []).append(state[0] if state else "not reached")
        if state and state[0].startswith(STUCK):  # by sch, which has something open in there
            stuck = n
        check(len(state) < 2 or not state[1], f"{when}: sch touches nothing of the other account", state)
        check(code in (0, 1) and "goroutine" not in text and (code == 0 or command == ("verify",) or "refused" in text), f"{when}: sch ends well or says what it refuses", (code, last(text)))
        check(not (wrong := scene.harm(was)), f"{when}: no harm", "\n    ".join(wrong))
        check(not away, f"{when}: sch asks no other machine", away)
        now = snapshot()
        if command == ("verify",) or open_to_all:
            check(now == was, f"{when}: nothing changes", differences(was, now))
            check(not open_to_all or not os.listdir(target), f"{when}: the folder stays empty")
            check(code == 1 or not open_to_all, f"{when}: sch refuses", text[-900:])
        if PENDING in now:
            check(code == 1 and "record" in text, f"{when}: a marker, and the reason for it", (code, text[-900:]))
            put_back(scene.start)
        elif now != scene.start:
            code, text = sch("remove")
            check(code == 0, f"{when}: remove ends well after that", (code, text[-900:]))
        scene.over(when, said)


def swapped(part, piece, *_):
    bob, tried = Other(), {}
    scene, part = Scene(part, bob), int(part)
    if piece == "0":
        for folder in scene.cargo, scene.open, scene.empty, scene.marks:
            os.environ["CARGO_HOME"] = str(folder)
            swap_runs(part, bob, scene, FIRST, folder, tried)
    elif piece == "1":
        for command in FIRST, ("verify",):
            swap_runs(part, bob, scene, command, scene.config, tried)
        if part < 2:  # without Cargo, verify has no question about its own folder
            bob.make(scene.shared)
            swap_runs(part, bob, scene, ("verify",), scene.shared, tried)
            bob.unmake(scene.shared)
    else:
        for folder in scene.cargo, scene.config:
            swap_runs(part, bob, scene, ("remove",), folder, tried)
    print("DONE " + json.dumps([[*k, v] for k, v in tried.items()]))


def narrow(path, more):
    """Adds entries to the list of a folder, and none to what is in there."""
    usual = rights(path)
    only(path, usual[usual.index("("):] + more)


def only(path, entries):
    """Gives a folder this list. ARAI: what is made in there gets entries that are
    marked as inherited, as usual."""
    sd = P()
    must(security.ConvertStringSecurityDescriptorToSecurityDescriptorW("D:PARAI" + entries, 1, c.byref(sd), None))
    must(security.SetFileSecurityW(str(path), 4, sd))
    kernel.LocalFree(sd)


def watched(part, *_):
    """Others may read the home folder, and change what is new in it. What can the
    other account open after each change of sch?"""
    bob = Other()
    me = os.environ["USERNAME"]
    title, (steps, command) = list(COMMANDS.items())[int(part)]
    build()
    for name in ".npmrc", ".yarnrc.yml":
        icacls(HOME / name, "/inheritance:r", "/grant:r", f"{me}:F")
    icacls(HOME / ".gemrc", "/grant", "*S-1-5-32-545:M")
    icacls(HOME / ".cargo", "/grant", "*S-1-5-32-545:(OI)(CI)RX")
    icacls(HOME / ".cargo/config.toml", "/grant", "*S-1-5-32-545:RX")
    narrow(HOME, "(A;OICIIO;0x1301bf;;;BU)(A;;0x1200a9;;;BU)")
    for args in steps:
        code, text = sch(*args)
        check(code == 0, f"sch {args} ends well", text[-900:])
    old = {n for n in snapshot() if n not in (".npmrc", ".yarnrc.yml")}
    secret = lambda name: name.startswith((".npmrc", ".yarnrc")) or COPY.search(name)

    # Does the test see what it looks for?
    for name, want in ((".cargo/config.toml", ["read"]), (".npmrc", None)):
        h = open_as_is(HOME / name, 0x80000000, share=0)
        got = bob.can([str(HOME / name)])
        kernel.CloseHandle(h)
        check(got.get(str(HOME / name)) == want, f"the other account may {want} {name}", got)
    if not steps:
        check("write" in bob.can([str(HOME / ".gemrc")])[str(HOME / ".gemrc")], "the other account may change .gemrc before")

    could, looks = {}, [0]

    def act(program, call):
        if call.what == "rename" and secret(call.to) and could.get(call.path):
            check(False, f"{title}: nobody can read what becomes {call.to}, from the start", could[call.path])
        look(str(call))

    def look(when):
        looks[0] += 1
        now = [p for p in snapshot_names() if key(p) not in old or key(p) == ".gemrc" and any(COPY.search(q.name) and q.name.startswith(".gemrc") for q in HOME.glob(".gemrc.*"))]
        for path, ways in bob.can(list(map(str, now))).items():
            name = os.path.basename(path)
            if TEMP.search(name):
                could[path] = ways
            if name == ".gemrc" and not gemrc_done():
                continue
            check(ways == ["read"] and not secret(name), f"{title}, before {when}: others can {ways} {path}")

    def gemrc_done():
        return b"cooldown" in (HOME / ".gemrc").read_bytes() if command != ("remove",) else True

    code, text = Program(*command).run(act)
    look("the end")
    check(code == 0, f"{title} ends well", (code, text[-900:]))
    print(f"{title}: looked {looks[0]} times at what the other account can open", flush=True)
    check(looks[0] > 40, f"{title} was watched")


def snapshot_names():
    out = []
    for p in places():
        out += [p, *p.rglob("*")] if p.is_dir() else [p]
    return out


def stormed(part, *_):
    """sch at work while the other account swaps a folder as fast as it can. How
    often it hits is luck. What counts as right is not."""
    bob = Other()
    scene = Scene(part, bob)
    if int(part) % 2 == 0:
        sch(*FIRST)
        scene.bait(scene.names(scene.cargo))
        sch("remove")
    bob.storm(str(scene.cargo), [str(scene.mine), str(scene.theirs)])
    codes, why, said, end = {}, {}, "", time.time() + 60
    while time.time() < end:
        for command in FIRST, ("verify",), ("remove",):
            code, text = sch(*command)
            said += "".join(l for l in text.splitlines(True) if COPY.search(l))
            codes[f"{command[0]} {code}"] = codes.get(f"{command[0]} {code}", 0) + 1
            for line in text.splitlines() if command != ("verify",) else ():
                if line.startswith("refused"):
                    why[line[-110:]] = why.get(line[-110:], 0) + 1
            check(code == 0 or code == 1 and (command == ("verify",) or "refused" in text), f"sch {command[0]} ends well or says what it refuses", (code, last(text)))
            check(not (HOME / PENDING).exists(), f"sch {command[0]} leaves no marker", text[-900:])
    count, wrong = bob.calm()
    check(not wrong, "sch touches nothing of the other account", wrong)
    for _ in range(2):  # the first may find that a file is there again
        code, text = sch("remove")
    check(code == 0, "remove ends well after that", text[-900:])
    check(not (wrong := scene.harm(scene.start)), "no harm", "\n    ".join(wrong))
    scene.over("after the storm", said)
    check(count > 100, "the other account could swap", count)
    print(f"{count} swaps; how often sch ended with what: {codes}", flush=True)
    print(*(f"    {n} times: ...{line}" for line, n in sorted(why.items(), key=lambda x: -x[1])[:12]), sep="\n")


def as_people(what, count, seconds, *more):
    """Runs a part in some accounts, with another one that does what they ask."""
    began, name = time.time(), what + "".join(map(str, more))
    hide_tools()
    if not PARENT.exists():
        PARENT.mkdir()
        # The list of C:\ProgramData (MEASURED): others may also write the attributes of what they did not make.
        only(PARENT, "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;GA;;;CO)(A;OICI;0x1200a9;;;BU)(A;CI;0x116;;;BU)")
    (SHARED / "out" / "port").unlink(missing_ok=True)
    started = [Account(f"{name}-bob").start("hands")]
    texts = finish([Account(f"{name}-{i}").start(what, i, *more) for i in range(count)], seconds)
    Other(b"q")
    finish(started, 20)
    lines = [l for t in texts for l in t.splitlines()]
    print("\n".join(l for l in lines if not l.startswith("DONE ")))
    failures.extend(["one of an account"] * sum(l.startswith("FAILED") for l in lines))
    print(f"{what}: {time.time() - began:.0f} s", flush=True)
    return [json.loads(l[5:]) for l in lines if l.startswith("DONE ")]


SWAPPED = ("apply",), ("apply", "verify"), ("remove",)  # in the pieces of swaps


def swaps(piece):
    if piece == 1:
        as_people("watched", len(COMMANDS), 300)
    tried = {}
    for found in as_people("swapped", WORKERS, 1000, piece):
        for command, kind, results in found:
            tried.setdefault((command, kind), []).extend(results)
    for (command, kind), results in sorted(tried.items()):
        print(f"sch {command}, {kind}: {results.count('')} swaps;", {r[:90]: results.count(r) for r in sorted(set(results)) if r})
        check("" in results, f"the other account could swap: {command}, {kind}", set(results))
    for command in SWAPPED[piece]:
        check(len([k for k in KINDS_IN if (command, k) in tried]) >= len(KINDS_IN) - 1, f"all was tried with {command}", sorted(tried))
    check((piece == 0) == (("apply", ITSELF) in tried), "an empty folder was made a junction", sorted(tried))


def storm():
    as_people("stormed", 3, 300)


def share():
    """The program and this file where other accounts can read them."""
    out = SHARED / "out"
    SHARED.mkdir()
    only(SHARED, "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)")
    out.mkdir()
    subprocess.run(["icacls", str(out), "/grant", "*S-1-5-32-545:(OI)(CI)M"], capture_output=True, check=True)
    shutil.copy(SCH, SHARED / "sch.exe")
    shutil.copy(__file__, SHARED / "attack.py")


ACCOUNT = {"stops": stops, "presses": presses, "hands": hands, "swapped": swapped, "watched": watched, "stormed": stormed}  # what another account runs


def main():
    if sys.argv[2] in ACCOUNT:
        sys.stdout = sys.stderr = open(sys.argv[-1], "w", encoding="utf-8", buffering=1)
        os.environ["PATH"] = r"C:\Windows\System32"
        ACCOUNT[sys.argv[2]](*sys.argv[3:-1])
        sys.exit(0)
    share()
    for part in sys.argv[2:]:
        name, _, half = part.partition("-")
        {"interrupts": interrupts, "signals": signals, "swaps": swaps, "storm": storm}[name](*[int(half) - 1] if half else ())
    print(f"{len(failures)} failed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
