#!/usr/bin/env python3
"""Tests for the single adopter resolver seam (adopter_layout.py).

Run with: python3 -m unittest tests/test_adopter_layout.py
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from _layout import SECURITY


def _run_resolver(env_overrides: dict[str, str | None], cwd: Path = SECURITY) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    for key, val in env_overrides.items():
        if val is None:
            env.pop(key, None)
        else:
            env[key] = val
    code = (
        "import json, adopter_layout as al; "
        "print(json.dumps({'repo_root': str(al.REPO_ROOT), "
        "'security': str(al.SECURITY), "
        "'adopter': al.ADOPTER_CHECKOUT}))"
    )
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
    )


class AdopterLayoutTest(unittest.TestCase):
    def test_env_seam_selects_the_adopter(self):
        with tempfile.TemporaryDirectory() as tmp:
            adopter = Path(tmp) / "notaire-adopter"
            adopter.mkdir()
            proc = _run_resolver({"NOTAIRE_APP_ROOT": str(adopter)})
            self.assertEqual(0, proc.returncode, proc.stderr)
            import json
            data = json.loads(proc.stdout)
            self.assertTrue(data["adopter"])
            self.assertEqual(str(adopter.resolve()), data["repo_root"])

    def test_compose_marker_selects_the_parent(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "adopter"
            sec = parent / "security"
            sec.mkdir(parents=True)
            (parent / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            (sec / "adopter_layout.py").write_text(
                (SECURITY / "adopter_layout.py").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            proc = _run_resolver({"NOTAIRE_APP_ROOT": None}, cwd=sec)
            self.assertEqual(0, proc.returncode, proc.stderr)
            import json
            data = json.loads(proc.stdout)
            self.assertTrue(data["adopter"])
            self.assertEqual(str(parent.resolve()), data["repo_root"])

    def test_standalone_when_neither(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "plain-parent"
            sec = parent / "notaire-security"
            sec.mkdir(parents=True)
            (sec / "adopter_layout.py").write_text(
                (SECURITY / "adopter_layout.py").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            proc = _run_resolver({"NOTAIRE_APP_ROOT": None}, cwd=sec)
            self.assertEqual(0, proc.returncode, proc.stderr)
            import json
            data = json.loads(proc.stdout)
            self.assertFalse(data["adopter"])
            self.assertEqual(str(sec.resolve()), data["repo_root"])

    def test_missing_notaire_app_root_is_an_error_not_standalone(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            proc = _run_resolver({"NOTAIRE_APP_ROOT": str(missing)})
            self.assertNotEqual(0, proc.returncode, "expected non-zero exit when NOTAIRE_APP_ROOT is missing")
            self.assertIn("NOTAIRE_APP_ROOT", proc.stderr)

    def test_resolver_is_the_only_adopter_detection(self):
        resolver = SECURITY / "adopter_layout.py"
        self.assertTrue(resolver.is_file(), "adopter_layout.py must exist")

        if (SECURITY / ".git").exists():
            tracked = subprocess.run(
                ["git", "-C", str(SECURITY), "ls-files", "*.py"],
                text=True,
                capture_output=True,
                check=True,
            ).stdout.splitlines()
        else:
            tracked = sorted(
                p.relative_to(SECURITY).as_posix()
                for p in SECURITY.rglob("*.py")
                if ".tools" not in p.parts and "__pycache__" not in p.parts
            )

        compose_probe = re.compile(r"docker-compose(?:\.prod)?\.yml")
        for rel in tracked:
            if rel in {
                "adopter_layout.py",
                "tests/test_adopter_layout.py",
                "tests/test_image_pins_and_dependabot.py",
                "tests/test_security_gate_surface.py",
            }:
                continue
            text = (SECURITY / rel).read_text(encoding="utf-8")
            self.assertIsNone(
                compose_probe.search(text),
                f"{rel} must not probe docker-compose*.yml directly; use adopter_layout",
            )

        for consumer in ("run_gates.py", "scan_secrets.py", "tests/_layout.py"):
            text = (SECURITY / consumer).read_text(encoding="utf-8")
            self.assertIn("adopter_layout", text, f"{consumer} must import adopter_layout")

    def test_infra_dependent_checks_skip_with_named_reason_when_infra_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            adopter = Path(tmp) / "notaire-no-infra"
            adopter.mkdir()
            (adopter / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")

            env = dict(os.environ)
            env["NOTAIRE_APP_ROOT"] = str(adopter)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "unittest",
                    "-v",
                    "tests/test_image_pins_and_dependabot.py",
                    "tests/test_security_policy.py",
                    "tests/test_security_gate_surface.py",
                ],
                cwd=SECURITY,
                env=env,
                text=True,
                capture_output=True,
            )
            combined = proc.stdout + "\n" + proc.stderr
            self.assertEqual(0, proc.returncode, f"expected clean skip when infra/ is absent:\n{combined}")
            self.assertNotIn("FileNotFoundError", combined)
            self.assertIn("infra/", combined)


if __name__ == "__main__":
    unittest.main()
