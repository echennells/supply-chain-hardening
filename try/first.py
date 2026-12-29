"""the first account: apply once per round, then look at its own file"""
from common import *
share = Path(r"C:\t\share"); home = share / "home"; npmrc = home / ".npmrc"
flag, done = share / "applied", share / "out/tried"
for i in range(6):
    npmrc.unlink(missing_ok=True); npmrc.write_text("//registry.npmjs.org/:_authToken=TOKEN123\n")
    if not i:
        print("before:", acl(npmrc))
    code, out = run(SCH, "apply", HOME=str(home))
    now = npmrc.read_bytes()
    flag.write_text("")
    for _ in range(100):
        if done.exists():
            break
        time.sleep(0.1)
    after = npmrc.read_bytes()
    print(f"round {i}: apply exit {code}; .npmrc", "HAS BEEN CHANGED BY THE OTHER ACCOUNT: " + repr(after[:60]) if after != now else "is as sch wrote it")
    if after != now:
        print(acl(npmrc)); break
    if i == 0 and sys.argv[1] == "read":
        break
    npmrc.write_bytes(now); run(SCH, "remove", HOME=str(home))
    flag.unlink(missing_ok=True); done.unlink(missing_ok=True); time.sleep(0.5)
(share / "stop").write_text("")
