from lib import *
import tempfile, time, urllib.request
from datetime import datetime, timezone

installs(HOME / "tools", "npm=12.2.3 pnpm=12.29.0 yarn=4.19.0 bun=1.4.5 deno=2.9.9 pip=26.3.1 uv=0.13.15 poetry=2.5.3 bundler=4.1.2")
W = HOME / "work"; W.mkdir()
bash = r"C:\Program Files\Git\bin\bash.exe"


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "install-test"}), timeout=60) as r:
        return json.load(r)


def age(t):
    return (datetime.now(timezone.utc) - datetime.fromisoformat(t.replace("Z", "+00:00"))).total_seconds() / 3600


def fresh_npm():
    for name in ("next", "typescript", "react", "electron-nightly", "@types/node", "vite", "wrangler", "prisma", "@angular/cli", "svelte", "openai"):
        d = get("https://registry.npmjs.org/" + name.replace("/", "%2f"))
        for tag, v in d["dist-tags"].items():
            if v in d["time"] and age(d["time"][v]) < 40:
                return name, tag, v, age(d["time"][v])


def fresh_pypi():
    for name in ("boto3", "botocore", "yt-dlp", "openai", "anthropic", "litellm", "ruff", "uv", "huggingface-hub", "langchain-core", "google-genai", "types-requests", "awscli", "certifi", "posthog", "streamlit", "crewai"):
        d = get(f"https://pypi.org/pypi/{name}/json")
        v = d["info"]["version"]
        if d["urls"] and age(d["urls"][0]["upload_time_iso_8601"]) < 40:
            return name, v, age(d["urls"][0]["upload_time_iso_8601"])


def fresh_crate():
    for c in get("https://crates.io/api/v1/summary")["just_updated"]:
        if c.get("max_stable_version") and c["downloads"] > 5000 or c["max_version"] != "0.1.0":
            n = get("https://crates.io/api/v1/crates/" + c["id"])
            if len(n["versions"]) > 3:
                return c["id"], c["max_version"], [(v["num"], round(age(v["created_at"]))) for v in n["versions"][:4]]


def fresh_gem():
    for g in get("https://rubygems.org/api/v1/activity/just_updated.json"):
        if g["platform"] == "ruby":
            vs = get(f"https://rubygems.org/api/v1/versions/{g['name']}.json")
            if len(vs) > 3 and age(vs[-1]["created_at"]) > 100:
                return g["name"], g["version"], [(v["number"], round(age(v["created_at"]))) for v in vs[:4]]


title("new releases")
npm, pypi, crate, gem = fresh_npm(), fresh_pypi(), fresh_crate(), fresh_gem()
print(npm, pypi, crate, gem, sep="\n")


def where(name):
    d = W / name; d.mkdir(); return d


def three(name, cmd, setup=None, look=None, shells=("cmd", "pwsh", "powershell", "bash")):
    for sh in shells:
        d = where(f"{name}-{sh}")
        if setup:
            setup(d)
        argv = {"cmd": ["cmd", "/c", cmd], "pwsh": ["pwsh", "-NoProfile", "-Command", cmd], "powershell": ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd], "bash": [bash, "-lc", cmd]}[sh]
        code, out = run(argv, cwd=d, show=False)
        got = look(d) if look else ""
        print(f"-- {name} in {sh}: exit {code} {got}\n   " + out[-450:].replace("\n", "\n   "), flush=True)


def pkg(d):
    (d / "package.json").write_text('{"name":"x","version":"1.0.0","private":true}')


def ver(d):
    p = d / "node_modules" / npm[0] / "package.json"
    return "installed " + json.loads(p.read_text(encoding="utf-8"))["version"] if p.exists() else "not installed"


for when in ("before", "after"):
    if when == "after":
        print(run([SCH, "apply"], show=False)[0])
        show(rows())
    title(when + " apply")
    allsh = ("cmd", "pwsh", "powershell", "bash") if when == "after" else ("cmd",)
    if npm:
        spec = f"{npm[0]}@{npm[1]}"
        three("npm-" + when, f"npm install --no-audit --no-fund {spec}", pkg, ver, allsh)
        three("npmexact-" + when, f"npm install --no-audit --no-fund {npm[0]}@{npm[2]}", pkg, ver, ("cmd",))
        three("pnpm-" + when, f"pnpm add {spec}", pkg, ver, allsh)
        three("bun-" + when, f"bun add {spec}", pkg, ver, allsh)
        def yarn(d):
            pkg(d); (d / ".yarnrc.yml").write_text("nodeLinker: node-modules\n"); (d / "yarn.lock").write_text("")
        three("yarn-" + when, f"yarn add {spec}", yarn, ver, allsh)
        three("deno-" + when, f"deno add npm:{spec}", lambda d: (d / "deno.json").write_text("{}"), lambda d: (d / "deno.lock").read_text()[:300] if (d / "deno.lock").exists() else "no lock", ("cmd", "bash"))
    if pypi:
        three("pip-" + when, f"pip install --dry-run --no-deps {pypi[0]}", None, None, allsh)
        three("uv-" + when, f"uv lock", lambda d: (d / "pyproject.toml").write_text(f'[project]\nname="x"\nversion="1"\nrequires-python=">=3.12"\ndependencies=["{pypi[0]}"]\n'),
              lambda d: re.search(r'name = "%s"\nversion = "([^"]+)"' % re.escape(pypi[0]), (d / "uv.lock").read_text()).group(1) if (d / "uv.lock").exists() else "no lock", allsh)
        three("poetry-" + when, "poetry lock", lambda d: (d / "pyproject.toml").write_text(f'[project]\nname="x"\nversion="1"\nrequires-python=">=3.12,<4"\ndependencies=["{pypi[0]}"]\n'),
              lambda d: re.search(r'name = "%s"\nversion = "([^"]+)"' % re.escape(pypi[0]), (d / "poetry.lock").read_text(encoding="utf-8")).group(1) if (d / "poetry.lock").exists() else "no lock", allsh[:1])
    if crate:
        def cr(d):
            (d / "src").mkdir(); (d / "src/lib.rs").write_text(""); (d / "Cargo.toml").write_text(f'[package]\nname="x"\nversion="0.1.0"\nedition="2021"\n[dependencies]\n{crate[0]} = "*"\n')
        three("cargo-" + when, "cargo generate-lockfile", cr, lambda d: re.search(r'name = "%s"\nversion = "([^"]+)"' % re.escape(crate[0]), (d / "Cargo.lock").read_text()).group(1) if (d / "Cargo.lock").exists() else "no lock", allsh[:1])
    if gem:
        three("bundler-" + when, "bundle lock", lambda d: (d / "Gemfile").write_text(f'source "https://rubygems.org"\ngem "{gem[0]}"\n'), lambda d: "".join(l for l in (d / "Gemfile.lock").read_text().splitlines(True) if gem[0] in l) if (d / "Gemfile.lock").exists() else "no lock", allsh)

title("ordinary projects after apply")
d = where("o-npm"); pkg(d); run("npm install --no-audit --no-fund express@4 esbuild@0.21", cwd=d, shell=True, n=900)
d = where("o-pip"); run("python -m pip install --target t requests numpy", cwd=d, shell=True, n=900)
d = where("o-uv"); run("uv init . && uv add requests && uv run python -c \"import requests; print(requests.__version__)\"", cwd=d, shell=True, n=900)
d = where("o-dotnet"); run("dotnet new console --no-restore && dotnet add package Newtonsoft.Json && dotnet build -v q && dotnet run --no-build", cwd=d, shell=True, n=2500)
d = where("o-dotnet2"); run("dotnet new xunit && dotnet build -v q", cwd=d, shell=True, n=2500)
d = where("o-cargo"); run("cargo init --name x --vcs none && cargo add serde && cargo build", cwd=d, shell=True, n=900)
d = where("o-composer"); run("composer require -n monolog/monolog", cwd=d, shell=True, n=1200)
d = where("o-gem"); run("gem install --install-dir g rake -v 13.0.6 --no-document", cwd=d, shell=True, n=900)
d = where("o-bundle"); (d / "Gemfile").write_text('source "https://rubygems.org"\ngem "rack"\n'); run("bundle lock && bundle config set --local path v && bundle install", cwd=d, shell=True, n=1200)
d = where("o-go"); (d / "main.go").write_text('package main\nimport "rsc.io/quote"\nfunc main(){println(quote.Hello())}\n'); run("go mod init x && go mod tidy && go run .", cwd=d, shell=True, n=900)
d = where("o-mvn"); (d / "src/main/java").mkdir(parents=True); (d / "src/main/java/A.java").write_text("class A {}")
(d / "pom.xml").write_text("<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>x</artifactId><version>1</version><properties><maven.compiler.source>17</maven.compiler.source><maven.compiler.target>17</maven.compiler.target></properties><dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.14.0</version></dependency></dependencies></project>")
run("mvn -q -B package", cwd=d, shell=True, n=1200, timeout=400); run("mvn -B help:effective-settings", cwd=d, shell=True, n=2500, timeout=400)
d = where("o-gradle"); (d / "settings.gradle").write_text("rootProject.name='x'\n"); (d / "build.gradle").write_text("plugins{id 'java'}\nrepositories{mavenCentral()}\ndependencies{implementation 'org.apache.commons:commons-lang3:3.14.0'}\n")
(d / "src/main/java").mkdir(parents=True); (d / "src/main/java/A.java").write_text("class A {}")
run("gradle -q build", cwd=d, shell=True, n=1200, timeout=400)
run([SCH, "remove"], n=300)
