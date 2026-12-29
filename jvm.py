"""jvm.py: do sch's settings for Maven, Gradle, NuGet and gem install work on Windows?

Every tool finds the file itself, at its usual place in the real profile. The
artifacts are made here and hold no code, and the repositories are local.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from effect import AGES, registry, stamp

HOME, ROAMING = Path(os.environ["USERPROFILE"]), Path(os.environ["APPDATA"])
WORK = Path("C:/j")
ENV = {k: v for k, v in os.environ.items() if not re.match(r"MAVEN_|GRADLE_|NUGET_|DOTNET_NUGET|GITHUB_|ACTIONS_|RUNNER_|CI$", k, re.I)}
ENV.update(DOTNET_NOLOGO="1", DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE="1")
problems = []


def run(args, cwd, **env):
    exe = shutil.which(args[0]) or sys.exit(f"no {args[0]}")
    p = subprocess.run([exe, *map(str, args[1:])], cwd=cwd, env={**ENV, **env}, stdin=subprocess.DEVNULL, capture_output=True, timeout=280)
    return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace")


def check(what, result, ok, text=None):
    rc, out = result
    good = (rc == 0) == ok and (text is None or re.search(text, out, re.I))
    print(f"{'ok      ' if good else 'DIFFERENT'} {what}", flush=True)
    if not good:
        problems.append(what)
        print("   | " + "\n   | ".join(out.splitlines()[-14:]), flush=True)


def settings(only):
    subprocess.run([os.environ["SCH_HELPER"], "apply", "--release-age-hours=71"], env={**os.environ, "SCH_ONLY": only}, check=True)


def jar(path):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("data.txt", "x")


def maven():
    file = HOME / ".m2/settings.xml"
    work = WORK / "maven"
    pom = work / "repo/org/example/parent/1.0/parent-1.0.pom"
    pom.parent.mkdir(parents=True)
    parent = "<groupId>org.example</groupId><artifactId>parent</artifactId><version>1.0</version>"
    pom.write_text(f"<project><modelVersion>4.0.0</modelVersion>{parent}<packaging>pom</packaging></project>")
    child = work / "child"
    child.mkdir()
    (child / "pom.xml").write_text(f"<project><modelVersion>4.0.0</modelVersion><parent>{parent}<relativePath/></parent>"
                                   "<artifactId>child</artifactId><packaging>pom</packaging></project>")
    settings("settings.xml")
    text = file.read_text(encoding="utf-8")
    central = "https://repo.maven.apache.org/maven2"
    assert central in text and "<checksumPolicy>fail" in text
    guarded = text.replace(central, (work / "repo").as_uri())
    sha1 = pom.with_name(pom.name + ".sha1")

    def resolve(cache, body):
        file.write_text(body, encoding="utf-8")
        return run(["mvn", "-B", "-ntp", f"-Dmaven.repo.local={work / cache}", "validate"], child)
    sha1.write_text("0" * 40)
    check("Maven, wrong checksum, only a warning in the file: installs", resolve("a", guarded.replace("<checksumPolicy>fail", "<checksumPolicy>warn")), True, "checksum")
    check("Maven, wrong checksum, sch's file: refused", resolve("b", guarded), False, "checksum validation failed")
    sha1.write_text(hashlib.sha1(pom.read_bytes()).hexdigest())
    check("Maven, right checksum, sch's file: installs", resolve("c", guarded), True)
    (child / "pom.xml").write_text("<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.example</groupId><artifactId>other"
                                   "</artifactId><version>1</version><relativePath/></parent><artifactId>child</artifactId><packaging>pom</packaging>"
                                   "<repositories><repository><id>plain</id><url>http://repo.invalid/</url></repository></repositories></project>")
    check("Maven, repository over http, sch's file: blocked by sch's rule", resolve("d", guarded), False, "central-https-only")
    file.unlink()


def gradle():
    init = HOME / ".gradle/init.d/supply-chain-security.gradle"
    repo = WORK / "gradle/repo/org/example/fixture"
    (repo / "1.0").mkdir(parents=True)
    (repo / "maven-metadata.xml").write_text(
        "<metadata><groupId>org.example</groupId><artifactId>fixture</artifactId><versioning><latest>1.0</latest><release>1.0</release>"
        "<versions><version>1.0</version></versions></versioning></metadata>")
    (repo / "1.0/fixture-1.0.pom").write_text("<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>"
                                              "<artifactId>fixture</artifactId><version>1.0</version></project>")
    jar(repo / "1.0/fixture-1.0.jar")
    base = (WORK / "gradle/repo").as_uri()
    plain = "repositories {{ maven {{ url = uri('{}://127.0.0.1:9/') }} }}\ntasks.register('lab') {{ doLast {{ println 'RESOLVED' }} }}\n"
    dep = ("repositories {{ maven {{ url = uri('" + base + "') }} }}\nconfigurations {{ labFiles }}\ndependencies {{ {} }}\n"
           "tasks.register('lab') {{ doLast {{ println 'RESOLVED ' + configurations.labFiles.singleFile.name }} }}\n")
    builds = {"http": plain.format("http"), "https": plain.format("https"),
              "dynamic": dep.format("labFiles 'org.example:fixture:1.+'"), "pinned": dep.format("labFiles 'org.example:fixture:1.0'"),
              "changing": dep.format("labFiles('org.example:fixture:1.0') { changing = true }")}
    refusal = {"http": "Insecure HTTP repository blocked", "dynamic": "disallows usage of dynamic versions",
               "changing": "disallows usage of changing versions"}

    def build(name, label):
        d = WORK / f"gradle/{name}-{label}"
        d.mkdir()
        (d / "settings.gradle").write_text("rootProject.name='lab'\n")
        (d / "build.gradle").write_text(builds[name])
        return run(["gradle", "--offline", "--no-daemon", "-Dorg.gradle.jvmargs=-Xmx256m", "--console=plain", "lab"], d)
    for label in ("without", "with"):
        if label == "with":
            settings("init.d")
        names = [n for n in builds if label == "with" or n in refusal]
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda n: build(n, label), names))
        for n, r in zip(names, results):
            refused = label == "with" and n in refusal
            check(f"Gradle, {n}, {label} sch's file: {'refused' if refused else 'works'}", r, not refused, refusal[n] if refused else "RESOLVED")
    init.unlink()


def nuget():
    file = ROAMING / "NuGet/NuGet.Config"
    held = file.read_bytes() if file.exists() else None
    work = WORK / "nuget"
    feed = work / "feed"
    feed.mkdir(parents=True)
    check("NuGet, make an unsigned package", run(["dotnet", "new", "classlib", "-n", "LabFixture", "--no-restore"], work), True)
    check("NuGet, pack it", run(["dotnet", "pack", "LabFixture", "-o", feed, "--source", feed, "-p:NuGetAudit=false"], work), True)
    run(["dotnet", "new", "classlib", "-n", "Consumer", "--no-restore"], work)
    project = work / "Consumer/Consumer.csproj"
    project.write_text(project.read_text(encoding="utf-8-sig").replace(
        "</Project>", '  <ItemGroup><PackageReference Include="LabFixture" Version="1.0.0" /></ItemGroup>\n</Project>'), encoding="utf-8")

    def restore(label):
        return run(["dotnet", "restore", "Consumer", "--no-cache", "--force", "--source", feed, "--packages", work / label, "-p:NuGetAudit=false"], work)

    def exe(label):
        return run(["nuget", "install", "LabFixture", "-Version", "1.0.0", "-Source", feed, "-OutputDirectory", work / label, "-NonInteractive", "-NoCache"], work)
    print(run(["dotnet", "nuget", "list", "source"], work)[1])
    check("dotnet, unsigned package, without sch's file: installs", restore("a"), True)
    check("nuget.exe, unsigned package, without sch's file: installs", exe("b"), True)
    settings("NuGet")
    print(run(["dotnet", "nuget", "list", "source"], work)[1])
    check("dotnet, unsigned package, with sch's file: refused", restore("c"), False, "NU3004")
    check("nuget.exe, unsigned package, with sch's file: refused", exe("d"), False, "NU3004|not signed")
    check("dotnet, a package signed by nuget.org, with sch's file: installs",
          run(["dotnet", "add", "Consumer", "package", "Newtonsoft.Json", "--version", "13.0.3", "--no-restore"], work), True)
    (work / "Consumer/obj").exists() and shutil.rmtree(work / "Consumer/obj")
    project.write_text(re.sub(r'\s*<PackageReference Include="LabFixture"[^>]*/>', "", project.read_text(encoding="utf-8-sig")), encoding="utf-8")
    check("dotnet, restore it from nuget.org, with sch's file: installs",
          run(["dotnet", "restore", "Consumer", "--no-cache", "--force", "--packages", work / "e"], work), True)
    check("nuget.exe, restore it from nuget.org, with sch's file: installs",
          run(["nuget", "install", "Newtonsoft.Json", "-Version", "13.0.3", "-OutputDirectory", work / "f", "-NonInteractive", "-NoCache"], work), True)
    file.unlink()
    if held is not None:
        file.write_bytes(held)


def gem():
    work = WORK / "gem"
    work.mkdir(parents=True)
    (work / "make.rb").write_text("""require "rubygems/package"
%s.each do |v|
  spec = Gem::Specification.new { |s| s.name = "sch-example"; s.version = v; s.authors = ["Lab"]; s.summary = "Local"; s.files = [] }
  Gem::Package.build(spec, true)
  File.binwrite("sch-example-#{v}.gemspec.rz", Gem.deflate(Marshal.dump(spec)))
end
""" % json.dumps(list(AGES)))
    check("gem, version", run(["gem", "--version"], work), True, r"^4\.1")
    check("gem, make the packages", run(["ruby", "make.rb"], work), True)
    info = "---\n" + "".join(f"{v} |checksum:{hashlib.sha256((work / f'sch-example-{v}.gem').read_bytes()).hexdigest()},created_at:{stamp(a)}\n" for v, a in AGES.items())
    data = {"/info/sch-example": info.encode(), "/names": b"---\nsch-example\n",
            "/versions": f"---\nsch-example {','.join(AGES)} {hashlib.md5(info.encode()).hexdigest()}\n".encode()}
    for v in AGES:
        data[f"/gems/sch-example-{v}.gem"] = (work / f"sch-example-{v}.gem").read_bytes()
        data[f"/quick/Marshal.4.8/sch-example-{v}.gemspec.rz"] = (work / f"sch-example-{v}.gemspec.rz").read_bytes()
    with registry(lambda path, url: ("application/octet-stream", data[path]) if path in data else None) as (url, seen):
        for label, version in (("without", "2.0.0"), ("with", "1.0.0")):
            seen.clear()
            # An empty folder: gem install prefers a package file in the current one.
            (work / f"in-{label}").mkdir()
            if label == "with":
                settings(".gemrc")
            r = run(["gem", "install", "sch-example", "--clear-sources", "--source", url + "/", "--install-dir", work / label, "--no-document"], work / f"in-{label}")
            check(f"gem install, {label} sch's file: {version}", r, True, rf"sch-example-{re.escape(version)}\b")
            check(f"gem install, {label} sch's file: it came from the server", (f"/gems/sch-example-{version}.gem" not in seen, " ".join(seen)), True)
    (HOME / ".gemrc").unlink()


if __name__ == "__main__":
    for part in (maven, gradle, nuget, gem):
        if part.__name__ in sys.argv[1:]:
            try:
                part()
            except Exception as e:
                problems.append(part.__name__)
                print("DIFFERENT", part.__name__, repr(e)[:600], flush=True)
    print("problems:", problems or "none")
    sys.exit(bool(problems))
