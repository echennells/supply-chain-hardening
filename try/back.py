"""Each repair taken back for a moment: the tests must say so."""
import re, subprocess
CASES = [
    ("nothing", "internal/verify/onwindows.go", ', "GRADLE_USER_HOME": {"gradle HTTPS-only repos"}', ', "GRADLE_USER_HOME": {"gradle HTTPS-only repos"}', "./internal/verify ./internal/sys", "TestToolFolderOnShare|List|Account"),
    ("short entries of a list", "internal/sys/sys_windows.go", "case kind == allow && names, kind == allowCallback && names:", "case kind == allow, kind == allowCallback, kind == allow && names:", "./internal/sys", "."),
    ("short entries of a list, no rights", "internal/sys/sys_windows.go", "case size < rights:", "case false:", "./internal/sys", "."),
    ("GRADLE_USER_HOME on a share", "internal/verify/onwindows.go", ', "GRADLE_USER_HOME": {"gradle HTTPS-only repos"}', "", "./internal/verify", "TestToolFolderOnShare"),
]
for name, file, new, old, packages, tests in CASES:
    text = open(file, encoding="utf-8", newline="").read()
    if text.count(new) != 1:
        print("NOT FOUND", name, text.count(new))
        continue
    open(file, "w", encoding="utf-8", newline="").write(text.replace(new, old))
    p = subprocess.run(["go", "test", "-count=1", "-run", tests, *packages.split()], capture_output=True, text=True, encoding="utf-8", errors="replace")
    open(file, "w", encoding="utf-8", newline="").write(text)
    out = p.stdout + p.stderr
    failed = re.findall(r"(?m)^\s*--- FAIL: (\S+)", out)
    print(f"{'found   ' if p.returncode else 'NOT SEEN'} {name}: {failed[:5] or out[-300:] if p.returncode else ''}", flush=True)
