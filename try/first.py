"""what the first ordinary account does"""
from common import *
what = sys.argv[1]
share = Path(r"C:\t\share"); home, cargo = share / "home", share / "cargo"
more = dict(HOME=str(home), CARGO_HOME=str(cargo))
npmrc, config = home / ".npmrc", cargo / "config.toml"
pip, gemrc = HOME / "AppData/Roaming/pip/pip.ini", HOME / ".gemrc"
def tell(name, code, out):
    print(f"{name}: exit {code}, {run.took:.1f} s"); print(lines(out, "refused"))
def fresh():
    npmrc.unlink(missing_ok=True); npmrc.write_text("//registry.npmjs.org/:_authToken=TOKEN123\n")
    config.unlink(missing_ok=True); config.write_text("[http]\nproxy = 'http://user:TOKEN123@example.com'\n")
if what == "loop":
    n, end = 0, time.time() + float(sys.argv[2])
    while time.time() < end:
        n += 1
        fresh()
        if n == 1:
            print("before:", acl(npmrc))
        for do in (["apply", "--accept-user-overwrite"], ["remove"]):
            code, out = run(SCH, *do, **more)
            if code:
                tell(str(do), code, out)
    print(n, "rounds; after:", acl(npmrc)); print(acl(config))
    (share / "stop").write_text("")
elif what == "once":
    fresh(); print("before:", acl(npmrc)); print(acl(config))
    for do in (["apply", "--accept-user-overwrite"], ["remove"]):
        tell(do[0], *run(SCH, *do, **more))
        for f in (npmrc, config):
            try:
                print("  the account reads", f, len(f.read_text()), "letters")
            except OSError as e:
                print("  THE ACCOUNT CANNOT READ", f, e)
            print(acl(f))
elif what == "make":
    for f, text in ((pip, "[global]\nindex-url = https://user:TOKEN-A@example.com/simple\n"), (gemrc, ":sources:\n- https://user:TOKEN-B@example.com/\n")):
        f.parent.mkdir(parents=True, exist_ok=True); f.unlink(missing_ok=True); f.write_text(text)
        run("icacls", f, "/grant", "second:M"); print(acl(f))
elif what == "do":
    tell(sys.argv[2], *run(SCH, *sys.argv[2:])); print(acl(pip)); print(acl(gemrc))
