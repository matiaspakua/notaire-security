#!/usr/bin/env python3
"""Preparation of scanners and the Trivy DB (#2611, NOTA-1)."""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from _layout import SECURITY

ENSURE = SECURITY / "tools" / "ensure_local_tools.sh"


def write_executable(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


class EnsureLocalToolsTest(unittest.TestCase):
    def test_downloads_trivy_db_into_tools_cache(self):
        work = Path(tempfile.mkdtemp(prefix="ensure-tools-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(work, True))
        bindir = work / "bin"
        bindir.mkdir()
        log = work / "calls.log"
        write_executable(
            bindir / "trivy",
            "#!/bin/sh\n"
            f"printf '%s\\n' \"trivy $*\" >> {str(log)!r}\n"
            "exit 0\n",
        )
        write_executable(
            bindir / "curl",
            "#!/bin/sh\n"
            f"printf '%s\\n' \"curl $*\" >> {str(log)!r}\n"
            "exit 0\n",
        )
        env = dict(os.environ)
        env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
        env["TMPDIR"] = str(work)
        result = subprocess.run(
            ["bash", str(ENSURE), "--db"],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            cwd=SECURITY,
        )
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        calls = log.read_text(encoding="utf-8") if log.is_file() else ""
        self.assertIn("--download-db-only", calls, calls)
        self.assertIn("--download-java-db-only", calls, calls)
        self.assertIn(".tools/trivy-cache", calls.replace("\\", "/"), calls)
        source = ENSURE.read_text(encoding="utf-8")
        self.assertIn("--db", source)
        self.assertIn("trivy-cache", source)


if __name__ == "__main__":
    unittest.main()
