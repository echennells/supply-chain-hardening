"""Stage pinned tool archives. No tool execution and no project or user inputs."""
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

ENTRY = {"npm": "bin/npm-cli.js", "pnpm": "bin/pnpm.mjs", "bun": "bin/bun",
         "yarn": "bin/yarn.js", "deno": "deno"}


def stage(tool, version, expected, url):
    root = Path("/opt/tools") / f"{tool}-{version}"
    root.mkdir()
    print("Preparing", tool, version, flush=True)
    with urllib.request.urlopen(url, timeout=120) as response:
        data = response.read()
    digest = hashlib.sha512 if len(expected) == 128 else hashlib.sha256
    if digest(data).hexdigest() != expected:
        raise ValueError(f"Digest mismatch for {tool} {version}")
    if tool == "bundler":
        (root / "bundler.gem").write_bytes(data)
        return
    if tool in ("uv", "pip"):
        with zipfile.ZipFile(io.BytesIO(data)) as wheel:
            if tool == "pip":
                subprocess.run([sys.executable, "-I", "-m", "venv", "--without-pip", root], check=True)
                wheel.extractall(root / "lib/python3.13/site-packages")
            else:
                member, = [n for n in wheel.namelist() if n.endswith("/scripts/uv")]
                (root / "uv").write_bytes(wheel.read(member))
                (root / "uv").chmod(0o755)
        return

    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(root, filter="data")
    entry = "pnpm" if tool == "pnpm" and version.startswith("12.") else ENTRY[tool]
    if tool == "pnpm" and version.startswith(("9.", "10.")):
        entry = "bin/pnpm.cjs"
    target = root / "package" / entry
    target.chmod(0o755)
    (root / tool).symlink_to(target)


if __name__ == "__main__":
    for line in Path("pins.txt").read_text().splitlines():
        fields = line.split()
        if fields[0] in sys.argv[1:]:
            stage(*fields)
