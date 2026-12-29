"""what the first ordinary account does"""
from common import *
what = sys.argv[1]
pip = HOME / "AppData/Roaming/pip/pip.ini"
yarn = HOME / ".yarnrc.yml"
cargo = HOME / ".cargo/config.toml"
gemrc = HOME / ".gemrc"
FILES = (pip, yarn, cargo, gemrc)
if what == "make":
    for f, text in ((pip, "[global]\nindex-url = https://user:SECRET1@example.com/simple\n"), (yarn, "npmAuthToken: SECRET2\n"), (cargo, "[http]\nproxy = 'http://user:SECRET3@example.com'\n"), (gemrc, ":sources:\n- https://user:SECRET4@example.com/\n")):
        f.parent.mkdir(parents=True, exist_ok=True)
        f.unlink(missing_ok=True)
        f.write_text(text)
        run("icacls", f, "/grant", sys.argv[2] + (":RX" if f == yarn else ":M"))
        print(acl(f))
elif what in ("apply", "remove"):
    code, out = run(SCH, what, *(["--accept-user-overwrite"] if what == "apply" else []))
    print(what, "exit", code, f"{run.took:.1f} s", out.strip().splitlines()[-1:])
    print(lines(out, "refused", "FAILED"))
    for f in FILES:
        print(acl(f) if f.exists() else f"{f} is not there")
        for c in f.parent.glob(f.name + ".*~"):
            print("  copy:", acl(c))
elif what == "loop":
    share = Path(r"C:\t\share")
    home, cargo_home = share / "home", share / "cargo"
    n = bad = 0
    end = time.time() + float(sys.argv[2])
    worst = 0
    while time.time() < end:
        n += 1
        npmrc = home / ".npmrc"
        npmrc.unlink(missing_ok=True)
        npmrc.write_text("//registry.npmjs.org/:_authToken=TOKEN123\n")
        (cargo_home / "config.toml").write_text("[net]\nretry = 3\n")
        (home / ".bundle").mkdir(exist_ok=True)
        (home / ".bundle/config").write_text('---\nBUNDLE_GEMS__EXAMPLE__COM: "user:TOKEN123"\n')
        for do in (["apply", "--accept-user-overwrite"], ["remove"]):
            code, out = run(SCH, *do, HOME=str(home), CARGO_HOME=str(cargo_home))
            worst = max(worst, run.took)
            if code:
                bad += 1
                print(do, code, lines(out, "refused", "sch:"))
        if "TOKEN123" not in npmrc.read_text() or "retry" not in (cargo_home / "config.toml").read_text():
            print("LOST", npmrc.read_text())
    print(f"{n} rounds, {bad} with a refusal, longest {worst:.1f} s")
    print("left:", [str(p) for p in share.rglob("*")])
elif what == "holder":
    code, out = run(SCH, "apply", "--accept-user-overwrite", HOME=r"C:\t\share\home", CARGO_HOME=r"C:\t\share\cargo")
    print("apply while the other account holds config.toml: exit", code, f"{run.took:.1f} s")
    print(lines(out, "refused", "sch:", "cargo"))
    code, out = run(SCH, "remove", HOME=r"C:\t\share\home", CARGO_HOME=r"C:\t\share\cargo")
    print("remove: exit", code, f"{run.took:.1f} s")
    print(lines(out, "refused", "sch:", "cargo"))
