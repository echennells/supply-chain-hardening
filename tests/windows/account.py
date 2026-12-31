"""The variables of the account on Windows: as they are stored, and as a new session gets them."""
import ctypes
import re
import subprocess
import winreg
from ctypes import wintypes as W

# The ones that a new window has on any machine, not those of this machine's image.
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|DriverData|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
OF_SCH = {"NPM_CONFIG_MIN_RELEASE_AGE", "NPM_CONFIG_ALLOW_GIT", "NPM_CONFIG_IGNORE_EXTENSION", "pnpm_config_minimum_release_age", "pnpm_config_minimum_release_age_exclude",
          "pnpm_config_minimum_release_age_strict", "POETRY_SOLVER_MIN_RELEASE_AGE", "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE",
          "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE", "COMPOSER_POLICY_COOLDOWN_PERIOD", "COMPOSER_POLICY_COOLDOWN_BLOCK"}
advapi32, kernel32, userenv = (ctypes.WinDLL(n, use_last_error=True) for n in ("advapi32", "kernel32", "userenv"))


ALL = winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
administrator = bool(ctypes.windll.shell32.IsUserAnAdmin())  # who can change the variables for all accounts


def key(access=winreg.KEY_READ):
    return winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, access)


def for_all(name, value):
    """Sets the variable for all accounts, or deletes it with None."""
    with winreg.OpenKey(*ALL, 0, winreg.KEY_ALL_ACCESS) as k:
        if value is None:
            winreg.DeleteValue(k, name)
        else:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)


def stored():
    """{name: (type, bytes)}, with the names as they are written."""
    found = {}
    with key() as k:
        while True:
            name, size = ctypes.create_unicode_buffer(16384), W.DWORD(16384)
            kind, data, length = W.DWORD(), ctypes.create_string_buffer(65536), W.DWORD(65536)
            code = advapi32.RegEnumValueW(W.HKEY(k.handle), len(found), name, ctypes.byref(size), None, ctypes.byref(kind), data, ctypes.byref(length))
            if code == 259:  # no more
                return found
            if code:
                raise ctypes.WinError(code)
            found[name.value] = kind.value, data.raw[:length.value]


def store(name, kind, data):
    if isinstance(data, str):
        data = (data + "\0").encode("utf-16-le")
    with key(winreg.KEY_ALL_ACCESS) as k:
        code = advapi32.RegSetValueExW(W.HKEY(k.handle), name, 0, kind, data, len(data))
        if code:
            raise ctypes.WinError(code)


def delete(name):
    with key(winreg.KEY_ALL_ACCESS) as k:
        winreg.DeleteValue(k, name)


def new_session():
    """What Windows gives a program that somebody starts now."""
    kernel32.GetCurrentProcess.restype = W.HANDLE
    token, block = W.HANDLE(), ctypes.c_void_p()
    if not advapi32.OpenProcessToken(W.HANDLE(kernel32.GetCurrentProcess()), 0xF01FF, ctypes.byref(token)) or \
            not userenv.CreateEnvironmentBlock(ctypes.byref(block), token, False):
        raise ctypes.WinError(ctypes.get_last_error())
    found, at = {}, block.value
    while text := ctypes.wstring_at(at):
        name, _, value = text[1:].partition("=")
        found[text[0] + name] = value
        at += 2 * (len(text) + 1)
    userenv.DestroyEnvironmentBlock(block)
    kernel32.CloseHandle(token)
    return {k: v for k, v in found.items() if not k.startswith("=")}


def clean(env):
    return {k: v for k, v in env.items() if re.fullmatch(KEEP, k)}


def of_sch(env):
    return {k: v for k, v in env.items() if k in OF_SCH}


def complete(env):
    """The session has all that sch sets here. npm 11 warns about the name that only npm 12 knows, so sch leaves that one out."""
    npm = subprocess.run("npm --version", shell=True, capture_output=True, text=True).stdout
    return of_sch(env).keys() == OF_SCH - ({"NPM_CONFIG_IGNORE_EXTENSION"} if npm.startswith("11.") else set())
