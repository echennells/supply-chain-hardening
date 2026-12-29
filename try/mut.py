import subprocess
f = "internal/sys/sys_windows.go"
good = open(f, encoding="utf-8").read()
for a, b in (("|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES)", "|windows.WRITE_DAC)"),
             ("Mode: S_IFLNK | 0o755", "Mode: S_IFLNK | JunctionBit | 0o755"),
             ('";FA;;;" + who + ")"\n\t}\n', '";FA;;;" + who + ")"\n\t}\n\tif !dir {\n\t\ttext += "(A;;FRFX;;;BU)"\n\t}\n')):
    assert good.count(a) == 1, a
    open(f, "w", encoding="utf-8", newline="\n").write(good.replace(a, b))
    print("== changed to:", b.strip()[:70], flush=True)
    p = subprocess.run(["go", "test", "-count=1", "./internal/sys", "./internal/trust"], capture_output=True, text=True)
    print("\n".join([l[:230] for l in (p.stdout + p.stderr).splitlines() if l.startswith(("ok", "FAIL")) or "_test.go" in l][:7]), flush=True)
