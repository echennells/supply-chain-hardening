"""Exercise failed staging without downloading or executing any wheel."""
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

stage = runpy.run_path(str(Path(__file__).with_name("prepare.py")))


class TestDownload(unittest.TestCase):
    def test_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "pip.whl"
            digest = hashlib.sha256(b"fixture").hexdigest()

            def fetch(command, check):
                Path(command[command.index("--output") + 1]).write_bytes(b"fixture")

            with patch("subprocess.run", side_effect=fetch):
                with self.assertRaises(SystemExit):
                    stage["download"](target, "unused", "0" * 64)
                self.assertFalse(target.exists())
                stage["download"](target, "unused", digest)
                self.assertEqual(target.read_bytes(), b"fixture")
                with self.assertRaises(SystemExit):
                    stage["check_digest"](target, stage["PIP_SHA256"])

    def test_interrupted(self):
        def interrupted(command, check):
            Path(command[command.index("--output") + 1]).write_bytes(b"partial")
            raise subprocess.CalledProcessError(18, "curl")

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "pip.whl"
            with patch("subprocess.run", side_effect=interrupted):
                with self.assertRaises(subprocess.CalledProcessError):
                    stage["download"](target, "unused", "0" * 64)
            self.assertEqual(list(target.parent.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
