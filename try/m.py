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
run("nothing", PROBE, "\tif onWindows {\n\t\tfor _, dir := range", "\tif onWindows {\n\t\tfor _, dir := range", ALL)
run("folder of a program", PROBE, "\tif onWindows {\n\t\tfor _, dir := range", "\tif false && onWindows {\n\t\tfor _, dir := range", ALL)
run("folder of the target only", PROBE, "[]string{filepath.Dir(p), filepath.Dir(target)}", "[]string{filepath.Dir(p)}", ALL)
run("folder of the name only", PROBE, "[]string{filepath.Dir(p), filepath.Dir(target)}", "[]string{filepath.Dir(target)}", ALL)
run("links others can change", TRUST, "if linksHaveRights && linfo.Mode&0o022 != 0", "if false && linfo.Mode&0o022 != 0", ALL)
run("marks of a link", SYS, "rights(h, dir && st.Mode != S_IFLNK)", "rights(h, dir)", ALL)
run("no change for others", SYS, "ace.Mask = windows.ACCESS_MASK(m &^ changesFile)", "_ = m", ALL)
run("apart", SYS, "apart := own || beyond(below, 0o644)", "apart := own", ALL)
run("private stays", SYS, "if acl == nil || !own && permissions(mask, false)&0o044 == 0 {", "if acl == nil || !own {", ALL)
run("inherited mark", SYS, "ace.Header.AceFlags &^= windows.INHERITED_ACE", "_ = apart", ALL)
