#!/usr/bin/env python3
"""Tests for product-relative local tool installation and resolution.

Run with: python3 -m unittest tests/test_local_tools_paths.py
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from _layout import SECURITY


class LocalToolsPathsTest(unittest.TestCase):
    def test_ensure_local_tools_installs_under_the_product_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            product = root / "product"
            (product / "tools").mkdir(parents=True)
            shutil.copy2(
                SECURITY / "tools" / "ensure_local_tools.sh",
                product / "tools" / "ensure_local_tools.sh",
            )

            stub_bin = root / "stub-bin"
            stub_bin.mkdir()
            stub_python = stub_bin / "python3"
            stub_python.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            stub_python.chmod(stub_python.stat().st_mode | stat.S_IEXEC)

            env = dict(os.environ)
            env["PATH"] = f"{stub_bin}:{env.get('PATH', '')}"
            subprocess.run(
                ["bash", "tools/ensure_local_tools.sh", "--semgrep"],
                cwd=product,
                env=env,
                text=True,
                capture_output=True,
            )

            self.assertTrue(
                (product / ".tools" / "bin").is_dir(),
                "ensure_local_tools.sh must create .tools/bin under the product root",
            )
            self.assertFalse(
                (root / "security" / ".tools").exists(),
                "ensure_local_tools.sh must not write outside the product root",
            )


if __name__ == "__main__":
    unittest.main()
