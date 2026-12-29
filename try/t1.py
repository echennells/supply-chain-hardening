from lib import *

title("machine")
for k in ("HOME", "HOMEDRIVE", "HOMEPATH", "USERPROFILE", "APPDATA", "TEMP", "XDG_CONFIG_HOME"):
    print(" ", k, "=", os.environ.get(k))
run(["py", "-0p"])
installs(HOME / "tools", "npm=12.2.3 pnpm=12.29.0 yarn=4.19.0 bun=1.4.5 deno=2.9.9 pip=26.3.1 uv=0.13.15 poetry=2.5.3 bundler=4.1.2")
for t in ("npm", "node", "python", "pip", "uv", "ruby", "gem", "bundle", "cargo", "composer", "php", "mvn", "gradle", "dotnet", "java"):
    print(f"  {t:9} {shutil.which(t, path=env['PATH'])}")
run("ruby --version", shell=True); run("gem --version", shell=True); run("cargo --version", shell=True); run("dotnet --version", shell=True)
run([SCH, "apply"], n=6000)
base = rows()
show(base, n=900)

title("HOMEDRIVE and HOMEPATH name another folder, HOME is not set")
other = Path(r"C:\share\ann"); other.mkdir(parents=True)
e = dict(env, HOMEDRIVE="C:", HOMEPATH=r"\share\ann")
run('ruby -e "puts Dir.home; puts ENV[%q(HOME)]; puts Gem.user_home"', e, shell=True)
run("bundle config get cooldown", e, shell=True)
run("bundle config get cooldown", env, shell=True)
run('ruby -e "puts Gem.configuration.config_file_name; p Gem.configuration[:cooldown]; p Gem.configuration.cooldown rescue p $!"', e, shell=True)
run("git config --global --list --show-origin", e, shell=True)
r = rows(e); show(r, base=base, n=900)
run([SCH, "apply"], e, n=3000)

title("Git Bash")
bash = r"C:\Program Files\Git\bin\bash.exe"
p = subprocess.run([bash, "-lc", "env | cut -c1-200; which npm python pip uv; /c/sch/sch.exe verify --json > /c/t1-bash.json; echo exit $?"], cwd=HOME, env=env, capture_output=True, text=True, errors="replace")
print(p.stdout[-5000:], p.stderr[-800:])
try:
    b = {r["protection"]: r for r in json.loads(Path(r"C:\t1-bash.json").read_text(encoding="utf-8"))["rows"]}
    show(b, base=base, n=900)
except Exception as x:
    print("no rows", x)

title("cmd.exe, a project with a program named as a tool")
proj = HOME / "proj"; proj.mkdir()
(proj / "package.json").write_text('{"name":"x","version":"1.0.0"}')
(proj / "npm.cmd").write_text("@echo this is the npm.cmd of the project\r\n")
run(["cmd", "/c", "npm --version"], cwd=proj)
show(rows(cwd=proj), base=base)
run([SCH, "verify"], cwd=proj, n=6000)
(proj / "npm.cmd").unlink()

title("py launcher")
run(["py", "-m", "pip", "--version"]); run(["python", "-m", "pip", "--version"]); run(["pip", "--version"])
run(["py", "-m", "pip", "config", "list"])
run([SCH, "remove"], n=6000)
