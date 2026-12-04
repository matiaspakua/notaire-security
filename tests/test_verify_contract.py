#!/usr/bin/env python3
"""Contract tests for verify.sh completeness (no silent skips of scripts or tests).

Run with: python3 -m unittest tests/test_verify_contract.py
"""

from __future__ import annotations

import re
import subprocess
import unittest

from _layout import SECURITY


class VerifyContractTest(unittest.TestCase):
    def test_verify_syntax_checks_every_tracked_shell_script(self):
        verify = (SECURITY / "verify.sh").read_text(encoding="utf-8")
        if (SECURITY / ".git").exists():
            tracked_sh = subprocess.run(
                ["git", "-C", str(SECURITY), "ls-files", "*.sh"],
                text=True,
                capture_output=True,
                check=True,
            ).stdout.splitlines()
        else:
            tracked_sh = sorted(
                p.relative_to(SECURITY).as_posix()
                for p in SECURITY.rglob("*.sh")
                if ".tools" not in p.parts
            )
        self.assertGreaterEqual(len(tracked_sh), 5)

        has_dynamic_sh_check = bool(
            re.search(r"find\s+\.\s+.*-name\s+['\"]\*\.sh['\"].*bash\s+-n", verify, re.DOTALL)
            or re.search(r"bash\s+-n\s+.*\*\.sh", verify)
        )
        if not has_dynamic_sh_check:
            checked = set(re.findall(r"^\s*bash\s+-n\s+([^\s]+)", verify, re.MULTILINE))
            missing = sorted(set(tracked_sh) - checked)
            self.assertEqual(
                [],
                missing,
                f"verify.sh does not syntax-check tracked shell scripts: {missing}",
            )

    def test_verify_discovers_every_test_file(self):
        verify = (SECURITY / "verify.sh").read_text(encoding="utf-8")
        hand_listed = re.findall(r"^\s*python3\s+tests/test_[^\s]+\.py", verify, re.MULTILINE)
        self.assertEqual(
            [],
            hand_listed,
            f"verify.sh must use unittest discover instead of hand-listing tests: {hand_listed}",
        )
        self.assertRegex(
            verify,
            r"python3\s+-m\s+unittest\s+discover\s+-s\s+tests\b",
            "verify.sh must run python3 -m unittest discover -s tests",
        )


if __name__ == "__main__":
    unittest.main()
