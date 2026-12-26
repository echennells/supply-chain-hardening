"""Check that every pinned input is exercised and print one requested group."""
from pathlib import Path
import re
import sys

GROUPS = {
    "js": {"npm", "pnpm", "yarn", "bun", "deno"},
    "python": {"pip", "uv", "poetry"},
    "ruby": {"bundler"},
}
SYSTEM = {"go", "cargo", "maven", "gradle", "nuget"}


def read(path, width):
    table = {}
    for line in Path(path).read_text().splitlines():
        if line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) != width or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", fields[1]):
            raise ValueError(f"invalid entry in {path}")
        key = tuple(fields[:2])
        if key in table:
            raise ValueError(f"duplicate {key} in {path}")
        table[key] = fields[2:]
    return table


def collect(group):
    pins = read("pins.txt", 4)
    expected = read("outcomes.txt", 9)
    images = read("images.txt", 3)
    versions = set(pins) | {("deno", "2.9.8")}
    for path in Path(".").glob("poetry-*.txt"):
        version = path.stem.removeprefix("poetry-")
        if not any(line.startswith(f"poetry=={version} ") for line in path.read_text().splitlines()):
            raise ValueError(f"missing Poetry pin in {path}")
        versions.add(("poetry", version))
    if versions != set(expected) or {t for t, _ in expected} != set.union(*GROUPS.values()):
        raise ValueError(f"pins and outcomes disagree: {versions ^ set(expected)}")
    if {t for t, _ in images} != SYSTEM:
        raise ValueError("unexpected system image set")
    for (tool, version), (digest, url) in pins.items():
        if not re.fullmatch(r"[a-f0-9]{64}(?:[a-f0-9]{64})?", digest) or not url.startswith("https://"):
            raise ValueError(f"invalid pin for {tool} {version}")
    for (tool, version), (image,) in images.items():
        if not re.fullmatch(r"[a-z0-9./-]+@sha256:[0-9a-f]{64}", image):
            raise ValueError(f"unpinned image for {tool} {version}")
        if tool == group:
            yield tool, version, image
    if group == "cooldown":
        seen = set()
        for line in Path("cooldown.txt").read_text().splitlines():
            version, digest = line.split()
            if (version in seen or not re.fullmatch(r"\d+\.\d+\.\d+", version) or
                    not re.fullmatch(r"[0-9a-f]{64}", digest)):
                raise ValueError("invalid helper pin")
            seen.add(version)
            yield "cooldown", version, images["cargo", "1.100.0"][0]
    for tool, version in expected:
        if tool in GROUPS.get(group, ()):
            yield tool, version, "-"


if __name__ == "__main__":
    entries = list(collect(sys.argv[1]))
    if not entries:
        sys.exit("empty test group")
    for entry in entries:
        print(*entry)
