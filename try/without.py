"""Takes one part of the code away at a time: which test notices?"""
import subprocess, os, sys, re
W = "internal/probe/platform_windows.go"
V = "internal/verify/onwindows.go"
P = "internal/verify/shellpath.go"
cases = [
 ("none", None, None, None, "./internal/probe ./internal/trust ./internal/sys ./internal/verify ./cmd/sch"),
 ("parts of a starter are not looked at", W, 'if e := strings.ToLower(filepath.Ext(p)); e != ".cmd" && e != ".bat" {', 'if true {', "./internal/probe"),
 ("the form %dp0%", W, '(?:~dp0|dp0%)', '(?:~dp0)', "./internal/probe"),
 ("full paths", W, '|\\b([a-z]:[\\\\/][^"%;*?<>|\\r\\n]+)', '|(\\x00)', "./internal/probe"),
 ("the end of a name without quotes", W, 'i%2 == 0 && end >= 0', 'false && end >= 0', "./internal/probe"),
 ("names between quotes are cut too", W, 'i%2 == 0 && end >= 0', 'end >= 0', "./internal/probe"),
 ("a folder as a part", W, '\t\th, err = search.r.OpenDir(path, search.pol)\n', '', "./internal/probe"),
 ("the package.json of the global npm", W, '\t\tdir = global\n', '', "./internal/probe"),
 ("the other npm says where the settings are", W, '\t\tout, ok = ask(args...)\n\t\treturn out, ok, true', '\t\treturn "", false, true', "./internal/probe"),
 ("onlyOurs of the global folder", W, 'case search.onlyOurs(global + "/" + program):', 'case true:', "./internal/probe"),
 ("Unseen: only links to other machines, as earlier", W, '\tcase errors.Is(err, unix.EACCES):\n\t\tname, err', '\tcase !errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.EINVAL):\n\t\treturn false\n\tcase errors.Is(err, unix.EACCES):\n\t\tname, err', "./internal/probe ./internal/verify ./cmd/sch"),
 ("Unseen: every folder that is closed", W, '\t\treturn err == nil\n\t}\n\treturn true\n', '\t\treturn true\n\t}\n\treturn true\n', "./internal/probe ./internal/verify ./cmd/sch"),
 ("Unseen: no exception for WindowsApps", W, ' || within(strings.ToLower(path), strings.ToLower(programFolder())+"/windowsapps")', '', "./internal/probe ./internal/verify ./cmd/sch"),
 ("the long name of a volume behind a letter", "internal/sys/sys_windows.go", '[]string{target, `\\\\?\\` + target}', '[]string{target}', "./internal/sys ./internal/trust ./internal/probe"),
 ("a letter for something else", "internal/sys/sys_windows.go", '\treturn target\n}', '\treturn ""\n}', "./internal/sys ./internal/trust ./internal/probe"),
 ("the links in awayDrive", "cmd/sch/remove.go", 'for p := path; filepath.Dir(p) != "/"; p = filepath.Dir(p) {', 'for p := path; false; p = filepath.Dir(p) {', "./cmd/sch"),
 ("awayDrive: the link is there, whatever it leads to", "cmd/sch/remove.go", '.IsLink() || !away(p) {', '.IsLink() {', "./cmd/sch"),
 ("the text for a drive that is not there", "internal/plan/exec.go", 'if dir == "/" && unix.Native(s.Dest) != s.Dest {', 'if false {', "./internal/plan ./cmd/sch"),
 ("besideOwnFiles: the first npmrc only", "cmd/sch/variables.go", 'case s.Op == plan.MergeNpmrc:\n', 'case s.Op == plan.MergeNpmrc && i == 0:\n', "./cmd/sch"),
 ("unreadWaits is not called", "cmd/sch/variables.go", '\t\tnotes = append(notes, unreadWaits(pr.Places, vs.record)...)\n', '', "./cmd/sch"),
 ("the hint without the look at its letters", "internal/trust/trust_windows.go", '!notInShell.MatchString(p)', '(true || notInShell.MatchString(p))', "./internal/trust"),
 ("the hint without quotes", "internal/trust/trust_windows.go", 'icacls "` + p + `"`', 'icacls ` + p', "./internal/trust"),
 ("reconfigure", "internal/verify/python_startup.go", ' and hasattr(sys.stdout, "reconfigure")', '', "./internal/verify"),
 ("SettingsFiles: only what sch sees", "internal/probe/projectfiles.go", 'err != nil && !Unseen(path, err)', 'err != nil', "./internal/probe ./internal/verify ./cmd/sch"),
 ("startable: only what sch sees", V, ' || !c.farHere && probe.Unseen(p, err)', '', "./internal/verify"),
 ("a program on PATH that sch does not see", P, '\t\t\tif probe.Unseen(p, err) {', '\t\t\tif false {', "./internal/verify"),
 ("a folder on PATH that sch does not see", P, 'c.cwdPath = c.cwdPath || probe.Unseen(cl, err)', '_ = err', "./internal/verify"),
 ("a working folder that sch does not see", P, 'c.farHere = probe.Unseen(wd, err)', '_ = err', "./internal/verify"),
]
import time
skip = ['none', 'parts of a starter', 'the form', 'full paths', 'a folder as a part', 'the package.json', 'the other npm says', 'onlyOurs of', 'Unseen', 'reconfigure', 'SettingsFiles', 'startable', 'a program on PATH', 'a folder on PATH', 'a working folder']
cases = [c for c in cases if not c[0].startswith(tuple(skip))]
cases = [(t, f, o, "false && i%2 == 0 && end >= 0" if t.startswith("the end of a name") else "i >= 0 && end >= 0" if t.startswith("names between") else n, p) for t, f, o, n, p in cases]
begin = time.time()
for title, file, old, new, packages in cases:
    if time.time() - begin > 850:
        print('no time for', title); continue
    if file:
        text = open(file, encoding="utf-8", newline="").read()
        if text.count(old) != 1:
            print("NOT ONCE", title, text.count(old)); continue
        open(file, "w", encoding="utf-8", newline="").write(text.replace(old, new))
    p = subprocess.run(["go", "test", "-count=1", *packages.split()], capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    failed = sorted(set(re.findall(r"^\s*--- FAIL: (\S+)", out, re.M)))
    print(f"WITHOUT {title}: {'the tests pass' if p.returncode == 0 else 'noticed by ' + ', '.join(failed) if failed else 'does not build: ' + out[-600:]}", flush=True)
    if file:
        open(file, "w", encoding="utf-8", newline="").write(text)
