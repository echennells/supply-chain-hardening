"""traps.py STEP: what another account can do to the settings of this one."""
import subprocess
import sys
from pathlib import Path

import effect


def main(step):
    if step == "before":
        for path in (effect.HOME / ".cargo/config.toml", effect.ROAMING / "pip/pip.ini"):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(effect.SETTINGS[path].encode())
    print(step, "cargo chooses", effect.cargo("cargo", ["cargo"], step))
    print(step, "pip chooses", effect.py("pip", ["python", "-m", "pip"], step))
    print(step, "pip's settings:", subprocess.run([sys.executable, "-m", "pip", "config", "list"], capture_output=True, text=True).stdout.split("\n"))


main(sys.argv[1])
