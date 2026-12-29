import subprocess, sys
# Which test notices when one check is taken out? Each change is undone after it.
PROBE, SYS, TRUST = "internal/probe/probe.go", "internal/sys/sys_windows.go", "internal/trust/trust.go"
def run(name, p, a, b, pkgs):
    old = open(p, encoding="utf-8", newline="").read()
    s = old.replace("\r\n", "\n")
    if s.count(a) != 1:
        print("===", name, "NOT FOUND", s.count(a)); return
    open(p, "w", encoding="utf-8", newline="").write(s.replace(a, b))
    r = subprocess.run(["go", "test", *pkgs], capture_output=True, text=True, encoding="utf-8")
    print("===", name, "exit", r.returncode)
    print("\n".join(l for l in (r.stdout + r.stderr).splitlines() if "FAIL" in l or "_test.go" in l or ".go:" in l)[:1500], flush=True)
    open(p, "w", encoding="utf-8", newline="").write(old)
ALL = ["./internal/sys", "./internal/safefs", "./internal/probe"]
run("apart", SYS, "apart := own || beyond(below, 0o644)", "_ = below\n\tapart := own", ALL)
run("private stays", SYS, "if acl == nil || !own && permissions(mask, false)&0o044 == 0 {", "_ = mask\n\tif acl == nil || !own {", ALL)
