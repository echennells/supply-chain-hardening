#!/usr/bin/env python3
"""Compare the settings of the Action with those of sch, the host program.

They may differ, but not by accident: tests/ci/host-settings/differences.tsv names
every setting that does, with both values and the section of
docs/v3/action-and-host.md that says why. This fails for a difference that is not in
it, and for a line in it that is no longer true.

sch's side is a list that its own Go tests keep (TestHostSettingsList). The Action's
side is what harden.sh wrote just now. Maven, Gradle and NuGet files are not compared.

usage: host-differences.py HOME ENV_FILE [--write]
--write: print the table for what is there now, with "?" where a reason is missing.
"""
import json
import os
import re
import shlex
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LISTS = os.path.join(HERE, "host-settings")
TABLE = os.path.join(LISTS, "differences.tsv")
DOC = os.path.join(HERE, "..", "..", "docs", "v3", "action-and-host.md")
DATE = re.compile(r"\d{4}-\d\d-\d\dT[\d:]+Z")
# Written by the Action for itself, in a form of their own, or by .NET and Go for
# themselves (every start of a real go counts itself under telemetry/).
NOT_COMPARED = (".cache/", ".m2/", ".gradle/", ".nuget/", ".dotnet/", ".config/go/telemetry/")
WHOLE = "(whole file)"


def flat(value, path=""):
    if isinstance(value, dict) and value:
        for k, v in value.items():
            yield from flat(v, path + "." + k if path else k)
    else:
        yield path, json.dumps(value)


def settings(name, lines):
    """{setting: value} for the lines of one file."""
    lines = [l.strip() for l in lines]
    lines = [l for l in lines if l and l[0] not in "#;" and l != "---"]
    if name.endswith(".json"):
        return dict(flat(json.loads("\n".join(lines))))
    out, section = {}, ""
    for l in lines:
        if name == "env":
            words = shlex.split(l)
            if words[0] != "export" or len(words) != 2:
                sys.exit("env: a line this does not know: " + l)
            key, value = words[1].split("=", 1)
        elif re.fullmatch(r"\[[\w. -]+\]", l):
            section = l + " "
            continue
        else:
            m = re.match(r"(:?[\w.-]+(?:\[\])?)\s*[:=]\s*(.*)$", l)
            if not m:
                sys.exit("%s: a line this does not know: %s" % (name, l))
            key, value = section + m.group(1), m.group(2).strip('"')
        out[key] = DATE.sub("<date>", value)
    return out


def host():
    files = {}
    for f in ("files.txt", "env.txt"):
        with open(os.path.join(LISTS, f), encoding="utf-8") as fh:
            for l in fh:
                name, line = l.rstrip("\n").split("\t", 1)
                files.setdefault(name, []).append(line)
    return {n: settings(n, ls) for n, ls in files.items()}


def action(home, env_file):
    out = {}
    for d, _, names in os.walk(home):
        for n in names:
            path = os.path.join(d, n)
            rel = os.path.relpath(path, home)
            if not rel.startswith(NOT_COMPARED):
                with open(path, encoding="utf-8") as fh:
                    out[rel] = settings(rel, fh)
    with open(env_file, encoding="utf-8") as fh:
        out["env"] = settings("env", fh)
    for k, v in out["env"].items():
        out["env"][k] = v.replace(home, "~")
    return out


def differences(h, a):
    for name in sorted(set(h) | set(a)):
        if name not in h or name not in a:
            yield (name, WHOLE, "yes" if name in h else "-", "yes" if name in a else "-")
            continue
        for key in sorted(set(h[name]) | set(a[name])):
            x, y = h[name].get(key, "-"), a[name].get(key, "-")
            if x != y:
                yield (name, key, x or "(empty)", y or "(empty)")


def main():
    now = list(differences(host(), action(sys.argv[1], sys.argv[2])))
    known = {}
    with open(TABLE, encoding="utf-8") as fh:
        for l in fh:
            if l.strip() and not l.startswith("#"):
                *row, why = l.rstrip("\n").split("\t")
                known[tuple(row)] = why
    if "--write" in sys.argv:
        for row in now:
            print("\t".join(row + (known.get(row, "?"),)))
        return 0
    with open(DOC, encoding="utf-8") as fh:
        sections = set(re.findall(r'<a id="([\w-]+)"></a>', fh.read()))
    bad = ["not in the table: " + " | ".join(r) for r in now if r not in known]
    bad += ["in the table, but no longer so: " + " | ".join(r) for r in known if r not in now]
    bad += ["no section %r in docs/v3/action-and-host.md: %s" % (w, " | ".join(r))
            for r, w in known.items() if w not in sections]
    for b in bad:
        print(b)
    print("%d differences, %d problems" % (len(now), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
