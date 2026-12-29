"""Which folder does each shell take a tool from, by the way its entry of PATH is written?"""
import os, subprocess, sys, tempfile
from pathlib import Path
top = Path(tempfile.mkdtemp()).resolve()
for n in "a", "b", "s;t", "u v":
    (top / n).mkdir(); (top / n / "tool.cmd").write_text(f"@echo {n}\n")
T, W = str(top), os.environ["SystemRoot"]
SYS = f"{W}\\System32;{W};{W}\\System32\\WindowsPowerShell\\v1.0"
A, B = T + r"\a", T + r"\b"
shells = {"cmd": ["cmd", "/d", "/c", "tool"], "ps5": ["powershell", "-NoProfile", "-Command", "tool"], "where": ["where", "tool"], "py": [sys.executable, "-c", "import shutil;print(shutil.which('tool'))"]}
if subprocess.run("where pwsh", capture_output=True).returncode == 0: shells["ps7"] = ["pwsh", "-NoProfile", "-Command", "tool"]
cases = {
    "plain": A, "quotes": f'"{A}"', "quotes, slash after": f'"{A}"\\', "quotes around a part": f'"{T}"\\a', "quotes in the middle": f'{T}\\"a"', "one quote in front": f'"{A}', "one quote behind": f'{A}"',
    "stray quote before": f'C:\\none";{A}', "stray quote alone before": f'";{A}', "two stray": f'C:\\none";C:\\x";{A}', "in one pair with another": f'"C:\\none;{A}"', "pair closes before": f'"C:\\none;C:\\x";{A}',
    "folder with ;": f'{T}\\s;t', "folder with ; in quotes": f'"{T}\\s;t"', "folder with ; quoted part": f'{T}\\"s;t"',
    "space in front": " " + A, "space behind": A + " ", "backslash and space behind": A + "\\ ", "tab in front": "\t" + A, "tab behind": A + "\t", "nbsp in front": "\u00a0" + A, "nbsp behind": A + "\u00a0", "vt in front": "\v" + A, "zero width in front": "\u200b" + A, "bom in front": "\ufeff" + A,
    "newline in front": "\n" + A, "newline behind": A + "\n", "quotes and space inside": f'" {A}"', "quotes and space behind inside": f'"{A} "', "space, quotes": f' "{A}"', "space between": f'{T}\\ \\..\\a',
    "\\\\?\\": "\\\\?\\" + A, "\\\\.\\": "\\\\.\\" + A, "//?/": "//?/" + A.replace("\\", "/"), "\\??\\": "\\??\\" + A,
    "slashes": A.replace("\\", "/"), "double backslash": A.replace("\\", "\\\\"), "backslash behind": A + "\\", "two behind": A + "\\\\", "dot": A + "\\.", "dots": T + "\\b\\..\\a", "dot at the end": A + ".", "dots at the end": A + "...", "dot and space": A + ". ", "small letters": A.lower(), "8.3 or not": A,
    "file:": "file:///" + A.replace("\\", "/"), "drive relative": A[:2] + os.path.relpath(A, os.getcwd()) if A[:2] == os.getcwd()[:2] else A, "provider": "FileSystem::" + A, "provider, full": "Microsoft.PowerShell.Core\\FileSystem::" + A, "star": T + "\\[a]", "star 2": T + "\\a*", "variable": "%AA%", "ps variable": "$env:AA", "tilde": "~\\pathm-a", "comma": f"{A},{B}", "caret": A[:3] + "^" + A[3:], "backtick": A[:3] + "`" + A[3:], "stream": A + "::$INDEX_ALLOCATION",
}
home = Path.home() / "pathm-a"; home.mkdir(exist_ok=True); (home / "tool.cmd").write_text("@echo home\n")
print(sys.getwindowsversion()[:3], "a tool in the entry says a; b is a plain folder behind it")
for name, entry in cases.items():
    env = {**os.environ, "PATH": f"{entry};{B};{SYS}", "AA": A}; env.pop("Path", None)
    said = {}
    for s, c in shells.items():
        full = {"cmd": f"{W}\\System32\\cmd.exe", "powershell": f"{W}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "where": f"{W}\\System32\\where.exe"}.get(c[0], c[0])
        p = subprocess.run([full] + c[1:], env=env, capture_output=True, text=True, errors="replace", cwd=os.getcwd())
        out = (p.stdout.strip().splitlines() or ["-"])[0]
        said[s] = out.replace(T, "").replace("\\tool.cmd", "").replace("\\tool.CMD", "") or "?"
    print(f"{name:32} {said}")
