#!/usr/bin/env python3
"""Fleet docs for the 2026-12-06 cycle stay present and specific (CU78)."""

from __future__ import annotations

import unittest
from pathlib import Path

DOCS = Path(__file__).resolve().parents[1] / "docs"

REQUIRED = {
    "SECURITY-PLAN.md": ("CU78", "74aff6cb64b43b329f8c816d9e62d9acbae10e8c", "architecture/likec4", "#2490", "#2011"),
    "THREAT-MODEL.md": ("STRIDE", "trust.browser", "trust.office", "trust.api", "trust.data", "SR-17", "SR-18", "JwtAuthenticationFilter"),
    "ASVS-L2.md": ("4.0.3", "2.4.4", "3.3.1", "3.3.2", "4.2.1", "14.5.3", "Gap"),
    "OWASP-TOP10.md": ("A01", "A07", "A10", "2021"),
    "FINDINGS.md": ("F-1640", "F-2490", "F-2011", "F-2006", "F-SESSION-TTL", "SLA", "Open"),
    "INCIDENT-RESPONSE.md": ("CU77", "JWT_SECRET", "revoked_tokens"),
    "SECRET-ROTATION.md": ("JWT_SECRET", "NOTAIRE_MFA_ENCRYPTION_KEY", "COOKIE_SECURE"),
    "CYBERSECURITY-PROGRAM.md": ("#1683", "#2010", "SR-17", "OPTIONAL"),
    "ASSESSMENT-2026-12-06.md": (
        "2026-12-06",
        "74aff6cb64b43b329f8c816d9e62d9acbae10e8c",
        "not a pentest",
        "components=810",
        "08765c3bbb8cd6d614021944faa80abe66890a37d4ed6d107deda337f0f3ed07",
        "Tests run: **56**",
        "DS-0026",
        "HEADERS-FRONTEND",
        "pass 10, fail 0, skip 0",
        "79 tests, 2 skipped",
    ),
}


class CycleDocsTest(unittest.TestCase):
    def test_cycle_docs_name_the_current_architecture(self):
        for name, needles in REQUIRED.items():
            text = (DOCS / name).read_text(encoding="utf-8")
            for needle in needles:
                self.assertIn(needle, text, f"{name} missing {needle}")
        program = (DOCS / "CYBERSECURITY-PROGRAM.md").read_text(encoding="utf-8")
        self.assertNotIn("no MFA", program)
        self.assertNotIn("no general API rate limit", program)

    def test_session_docs_record_the_twelve_hour_absolute_lifetime(self):
        asvs = (DOCS / "ASVS-L2.md").read_text(encoding="utf-8")
        findings = (DOCS / "FINDINGS.md").read_text(encoding="utf-8")
        owasp = (DOCS / "OWASP-TOP10.md").read_text(encoding="utf-8")
        for name, text in (("ASVS-L2.md", asvs), ("FINDINGS.md", findings)):
            self.assertIn("43200000", text, name)
            self.assertIn("43200 seconds", text, name)
            self.assertNotIn("86400", text, name)
        self.assertIn("12 hours", owasp)
        self.assertNotIn("24 hours", owasp)
        self.assertIn("No idle timeout", asvs)


if __name__ == "__main__":
    unittest.main()
