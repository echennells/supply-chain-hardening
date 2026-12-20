"""Print a candidate for review inside an isolated test image only."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile


def digest(path):
    if path.is_symlink():
        raise ValueError("unexpected symlink")
    if path.is_file():
        return hashlib.sha256(path.read_bytes()).digest()
    if not path.is_dir():
        raise ValueError("unexpected file type")
    node = hashlib.sha256()
    for child in sorted(path.iterdir(), key=lambda p: os.fsencode(p.name)):
        node.update(os.fsencode(child.name) + (b"\0d" if child.is_dir() else b"\0f"))
        node.update(digest(child))
    return node.digest()


def fingerprint():
    if not __debug__ or os.getuid() == 0 or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise SystemExit("requires an isolated unprivileged offline container")
    launcher = Path("/usr/bin/composer")
    if Path("/usr/bin/composer.phar").exists():
        layout, path = "phar", Path("/usr/bin/composer.phar")
        interpreter = launcher.read_text().split()
        interpreter = next(word for word in interpreter if word.startswith("/usr/bin/php"))
    elif Path("/usr/share/composer/src/bootstrap.php").exists():
        layout, path = "legacy", Path("/usr/share/composer/src")
        interpreter = launcher.read_text().splitlines()[0][2:].strip()
    else:
        layout, path = "split", Path("/usr/share/php/Composer")
        interpreter = launcher.read_text().splitlines()[0][2:].strip()
    with tempfile.TemporaryDirectory() as root:
        xdg = Path(root) / "desktop"
        env = dict(PATH="/usr/bin:/bin", HOME=root, XDG_CONFIG_HOME=str(xdg),
                   COMPOSER_DISABLE_NETWORK="1", LANG="C")
        dot = Path(root) / ".composer"
        dot.mkdir()
        (xdg / "composer").mkdir(parents=True)

        def read(*args):
            return subprocess.check_output([launcher, "--no-plugins", "--no-scripts", "--no-ansi", *args],
                                           cwd=root, env=env, stderr=subprocess.PIPE, text=True, timeout=25).strip()

        version = re.search(r"Composer(?: version)? ([0-9]+[.][0-9]+[.][0-9]+)", read("--version")).group(1)
        actual = Path(read("config", "--global", "home").splitlines()[-1])
        assert actual == (dot if layout == "legacy" else xdg / "composer")
    return version, layout, interpreter, digest(launcher).hex(), digest(path).hex()


if __name__ == "__main__":
    print(*fingerprint())
