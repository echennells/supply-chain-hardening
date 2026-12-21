"""Stage pinned tools in a new directory. Never execute downloads."""
import hashlib
from pathlib import Path
import platform
import re
import subprocess
import sys
import zipfile


def download(path, url, digest):
    path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--retry", "3",
                    "--max-time", "90", "--output", path, url], check=True)
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise SystemExit(f"Wrong SHA-256 for {path.name}")
    path.chmod(0o644)


def prepare(target):
    target.mkdir()
    base = "https://files.pythonhosted.org/packages/"
    wheel = target / "uv.whl"
    if sys.platform == "darwin":
        if platform.machine() != "arm64":
            raise SystemExit("Expected Apple silicon")
        download(wheel, base + "11/e6/4aa347863e6dfd61e834e529ea8b0d16e357cc798ced8af406cc13cb1f35/"
                 "uv-0.13.15-py3-none-macosx_11_0_arm64.whl",
                 "ad07db18d9b73584fdd080232756121175c8444f09a1c2198c5652f5ff28a796")
    elif sys.platform == "linux" and platform.machine() == "x86_64":
        download(wheel, base + "3c/02/3b4eb5ec9e7fa1dc7d195a09e46dbc828ba671f728d7fe257ae6ec77c7b5/"
                 "uv-0.13.15-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl",
                 "58264a947daa2a6da71cd7d63542c0cb3369e70aec905fa13d936d7c67c93b28")
    else:
        raise SystemExit("Unsupported test platform")
    with zipfile.ZipFile(wheel) as archive:
        (target / "uv").write_bytes(archive.read("uv-0.13.15.data/scripts/uv"))
    (target / "uv").chmod(0o755)

    if sys.platform == "darwin":
        return
    download(target / "pip.whl", base +
             "81/58/267b69da183283de67d6f1567dca30b7725f556a5a96451a096e426097e4/pip-26.3.1-py3-none-any.whl",
             "5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb")
    manifest = Path("internal/composer/composer.sha256").read_text()
    for line in manifest.splitlines():
        version, digest = line.split()
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
            raise SystemExit("Invalid Composer version")
        download(target / "composer" / version / "composer.phar",
                 f"https://getcomposer.org/download/{version}/composer.phar", digest)


if __name__ == "__main__":
    prepare(Path(sys.argv[1]))
