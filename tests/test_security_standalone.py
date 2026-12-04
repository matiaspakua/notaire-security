#!/usr/bin/env python3
"""Guards that the security product is self-contained enough to verify alone."""

from __future__ import annotations

import unittest
from pathlib import Path

from _layout import ADOPTER_CHECKOUT, NOTAIRE_APP_ROOT, REPO_ROOT, SECURITY  # noqa: E402


class SecurityStandaloneTest(unittest.TestCase):
    def test_core_assets_exist(self):
        for relative in (
            "run_gates.py",
            "scan_secrets.py",
            "verify.sh",
            "policy/security-policy.yml",
            "cases/catalog.yml",
            "docs/CYBERSECURITY-PROGRAM.md",
            "docs/SECURITY-FLEET-CONTRACT.md",
            "LICENSE",
            "SECURITY.md",
            "README.md",
        ):
            path = SECURITY / relative
            self.assertTrue(path.is_file(), relative)

    def test_layout_detects_standalone_or_adopter(self):
        self.assertTrue(SECURITY.is_dir())
        if NOTAIRE_APP_ROOT is not None:
            self.assertTrue(ADOPTER_CHECKOUT)
            self.assertEqual(NOTAIRE_APP_ROOT, REPO_ROOT)
        elif not ADOPTER_CHECKOUT:
            self.assertEqual(SECURITY, REPO_ROOT)


if __name__ == "__main__":
    unittest.main()
