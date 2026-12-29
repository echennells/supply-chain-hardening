from common import *
run(SCH, "apply")
c = HOME / "chain"; c.mkdir(); (c / "l0").write_text("@echo of the project\r\n")
for i in range(1, 46): os.symlink(f"l{i-1}", c / f"l{i}")
os.symlink("l45", c / "npm.cmd")
w = "\u6f22" * 100; d = HOME / "long"; (d / w).mkdir(parents=True); (d / "end.cmd").write_text("@echo of the project\r\n"); os.symlink((w + "\\..\\") * 15 + "end.cmd", d / "npm.cmd")
for x in (c, d):
    say(x.name, "cmd runs:", run(env["COMSPEC"], "/d", "/c", "npm --version", cwd=x).stdout.strip(), "| new", rows(x)[NPM]["status"], "| old", rows(x, exe=BASE)[NPM]["status"])
shutil.rmtree(c); shutil.rmtree(d); run(SCH, "remove")
