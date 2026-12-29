"""Takes one check at a time out of a copy of the source, to see that a test fails without it."""
import re
import subprocess
import sys

SYS, TRUST, EXEC = "internal/sys/sys_windows.go", "internal/trust/trust.go", "internal/plan/exec.go"
VERIFY = "internal/verify/"
NARROW = """	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return asUnix(err)
		}
		if uidOf((*windows.SID)(unsafe.Pointer(&ace.SidStart))) == Other {
			ace.Mask &^= changesFile
		}
	}
	return setList(fd, acl, protected)
}

// Fchown"""
CASES = [
    ("nothing", [], "./internal/sys ./internal/probe", "TestOwners|TestAccounts|TestKeepRights|TestProgramBesideFilesOfOthers"),
    ("NETWORK SERVICE may own any folder", [(SYS, " && onVolume(h) == `\\` {", " {")], "./internal/sys", "TestOwners"),
    ("NETWORK SERVICE may own a file", [(SYS, "	return uid, permissions(mask, dir), nil\n", "	if !dir && formattedBy(owner) {\n		uid = 0\n	}\n	return uid, permissions(mask, dir), nil\n")], "./internal/sys", "TestOwners"),
    ("everybody formats drives", [(SYS, 'return sid.String() == "S-1-5-20" }', "return true }")], "./internal/sys", "TestAccounts"),
    ("the owner's entry and those of packaged apps count as others", [(SYS, "return uidOf(sid) == Other && !nobody(sid) })", "return uidOf(sid) == Other })")], "./internal/sys", "TestKeepRights"),
    ("the owner's entry and those of packaged apps are cut to reading", [(SYS, "	return setList(fd, acl, protected)\n}\n\n// Fchown", NARROW)], "./internal/sys", "TestKeepRights"),
    ("the folder of a link to a program is not looked at", [(TRUST, "if last && inProgramsFolder(c) {", "if false && last && inProgramsFolder(c) {")], "./internal/probe", "TestProgramBesideFilesOfOthers"),
    ("the folder of a program behind a link is not looked at", [(TRUST, "			if inProgramsFolder(c) {", "			if links == 0 && inProgramsFolder(c) {")], "./internal/probe", "TestProgramBesideFilesOfOthers"),
    ("yarnPath above the folder itself", [(VERIFY + "versionpin.go", "c.projects.SearchFrom", "c.projects.WorkDir")], "./internal/verify", "TestPinBehindLink|TestTopOfDrive"),
    ("packageManager above the folder itself", [(VERIFY + "pnpmpin.go", "c.projects.SearchFrom", "c.projects.WorkDir")], "./internal/verify", "TestPinBehindLink|TestTopOfDrive"),
    ("the drive of the folder itself", [(VERIFY + "onwindows.go", "places = append(places, c.projects.SearchFrom)", "places = append(places, c.projects.WorkDir)")], "./internal/verify", "TestPinBehindLink|TestTopOfDrive"),
    ("a drive that may not be looked at counts as away", [(VERIFY + "onwindows.go", "return err != nil && !errors.Is(err, fs.ErrPermission)", "return err != nil && !errors.Is(err, fs.ErrInvalid)")], "./internal/verify", "TestHomeDrive"),
    ("a file of the person's own is replaced without asking", [(EXEC, "	default:\n		if !e.AcceptForeign {", "	default:\n		if false {")], "./cmd/sch", "TestOwnFileReplaced"),
    ("the refusal shows what is in the file", [(EXEC, '"is not ours (foreign)")', '"is not ours (foreign): "+string(existing))')], "./cmd/sch", "TestOwnFileReplaced"),
    ("the record does not name the copy", [(EXEC, 'detail = "after a 0600 copy (--accept-user-overwrite)"\n		} else {\n			cp, reused, err := e.copyBeside(h, name, s.Dest)\n			if err != nil {\n				return "", "", StepRecord{}, err\n			}\n			sr.Prior = "backup"\n			sr.Backup = filepath.Base(cp)\n			sr.BackupSHA256 = existHex\n', 'detail = "after a 0600 copy (--accept-user-overwrite)"\n		} else {\n			cp, reused, err := e.copyBeside(h, name, s.Dest)\n			if err != nil {\n				return "", "", StepRecord{}, err\n			}\n			sr.Prior = "absent"\n')], "./cmd/sch", "TestOwnFileReplaced"),
]
bad = 0
for name, edits, packages, tests in CASES:
    old = {}
    for file, a, b in edits:
        text = open(file, encoding="utf-8", newline="").read()
        old[file] = text
        text = text.replace("\r\n", "\n")
        if a not in text:
            sys.exit(f"not found in {file}: {a}")
        open(file, "w", encoding="utf-8", newline="").write(text.replace(a, b))
    p = subprocess.run(["go", "test", "-count=1", "-run", f"^({tests})", *packages.split()], capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    print(f"== {name}: exit {p.returncode}", *[l[:420] for l in out.splitlines() if re.search(r"^--- FAIL|_test\.go:\d+:|^ok|\.go:\d+:\d+:|^panic", l)][:9], sep="\n    ", flush=True)
    for file, text in old.items():
        open(file, "w", encoding="utf-8", newline="").write(text)
    bad += ("--- FAIL" in out) != bool(edits) or "build failed" in out
print(f"{bad} not as expected")
