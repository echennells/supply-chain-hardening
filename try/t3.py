from common import *
USERS, SIGNED_IN = "*S-1-5-32-545", "*S-1-5-11"
me = os.environ["USERDOMAIN"] + "\\" + os.environ["USERNAME"]
ic = lambda *a: run("icacls", *a).stdout.strip()
def private(p):
    p.mkdir(parents=True, exist_ok=True)
    ic(p, "/inheritance:r", "/grant:r", me + ":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"); return p
say("== access lists of a file that is replaced")
d = private(HOME / "ch"); shared = private(HOME / "ch-shared"); ic(shared, "/grant", USERS + ":(OI)(CI)RX")
def case(what, dir, *steps, content="[net]\nretry = 3\n", raw=None):
    f = dir / "config.toml"
    for x in dir.glob("*"): x.unlink()
    f.write_text(content)
    for s in steps: r = run("icacls", f, *s)
    if raw: say(raw(f))
    before = ic(f).split("\n\n")[0]
    for exe in (SCH, BASE):
        p = run(exe, "apply", "--accept-user-overwrite", CARGO_HOME=dir)
        after = ic(f).split("\n\n")[0]; copies = [ic(c).split("\n\n")[0] for c in dir.glob("config.toml.*")]
        q = run(exe, "remove", CARGO_HOME=dir)
        end = ic(f).split("\n\n")[0]
        strip = lambda t: [x.strip().replace(str(f), "").strip() for x in t.splitlines()]
        say(what, "new" if exe == SCH else "old", p.returncode, q.returncode, p.stderr[-200:] if p.returncode else "", "\n   before", strip(before), "\n   after ", strip(after), "\n   copy  ", [strip(c)[0:8] for c in copies], "\n   end   ", strip(end))
        if exe == SCH:
            for x in dir.glob("*"): x.unlink()
            f.write_text(content)
            for s in steps: run("icacls", f, *s)
            if raw: raw(f)
case("plain", d)
case("one other may write", d, ("/grant", "*S-1-5-19:M"))
case("one other may read", d, ("/grant", "*S-1-5-19:R"))
case("a deny entry", d, ("/deny", "*S-1-5-19:R"))
case("protected, others may read", d, ("/inheritance:d",), ("/grant", USERS + ":R"))
case("shared folder", shared)
case("shared folder, closed file", shared, ("/inheritance:r", "/grant:r", me + ":F"))
def nulldacl(f):
    return run("powershell", "-NoProfile", "-Command", f"$s = New-Object Security.AccessControl.FileSecurity; $s.SetSecurityDescriptorSddlForm('D:NO_ACCESS_CONTROL'); [IO.File]::SetAccessControl('{f}', $s); (Get-Acl '{f}').Sddl", PSMODULEPATH="").stdout.strip()
case("no list at all", d, raw=nulldacl)
f = HOME / ".npmrc"
f.write_text("//registry.npmjs.org/:_authToken=0123\n"); ic(f, "/grant", USERS + ":R")
p = run(SCH, "apply"); say(".npmrc others may read:", p.returncode, ic(f)); say(run(SCH, "remove").returncode, ic(f)); f.unlink()

say("== a second drive")
part = HOME / "disk.txt"
part.write_text(f"create vdisk file={HOME}\\disk.vhdx maximum=200 type=expandable\nselect vdisk file={HOME}\\disk.vhdx\nattach vdisk\ncreate partition primary\nformat fs=ntfs quick label=second\nassign letter=V\n")
say(run("diskpart", "/s", part).stdout[-200:])
say("diskpart's list:", ic("V:\\"))
run("powershell", "-NoProfile", "-Command", "Format-Volume -DriveLetter V -FileSystem NTFS -Force -Confirm:$false", PSMODULEPATH="")
say("Format-Volume's list:", ic("V:\\"))
if "Authenticated Users" not in ic("V:\\"):
    ic("V:\\", "/grant", SIGNED_IN + ":M", SIGNED_IN + ":(OI)(CI)(IO)M")
say("V: is now", ic("V:\\"))
say("== what a refusal says")
for name in ("open", "J\u00f6rg", "two words", "R&D"):
    x = Path("V:/") / name / "cargo-home"; x.mkdir(parents=True)
    p = run(SCH, "apply", CARGO_HOME=x)
    lines = [l for l in (p.stdout + p.stderr).splitlines() if "icacls" in l]
    say(name, p.returncode, lines[:2])
    m = re.search(r"icacls (.*?)\)?(?::|$|\))", lines[0]) if lines else None
    if lines:
        c = lines[0][lines[0].index("icacls "):]; c = c[:c.index(")")] if ")" in c else c
        q = subprocess.run(["cmd", "/d", "/c", c], capture_output=True, text=True, errors="replace"); say("   pasted:", c, "->", q.returncode, (q.stdout + q.stderr)[:200])
        q = run("powershell", "-NoProfile", "-Command", c); say("   in PowerShell ->", q.returncode, (q.stdout + q.stderr)[:200])
for var in ("APPDATA", "LOCALAPPDATA", "HOME", "USERPROFILE"):
    x = Path("V:/open") / var; x.mkdir()
    p = run(SCH, "apply", **{var: str(x)}); say(var, "in an open folder: apply", p.returncode, [l[:400] for l in (p.stdout + p.stderr).splitlines() if "V:" in l or "refus" in l][:3])
    say("   remove", run(SCH, "remove", **{var: str(x)}).returncode)
