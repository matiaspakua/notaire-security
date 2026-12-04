#!/usr/bin/env python3
"""Guards the cybersecurity program and policy-as-code (issue #307, CU78).

Run with: python3 -m unittest tests/test_security_policy.py (or from adopter: python3 security/tests/test_security_policy.py)
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import textwrap
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _layout import ADOPTER_CHECKOUT, REPO_ROOT, SECURITY, requires  # noqa: E402
POLICY = SECURITY / "policy" / "security-policy.yml"
CI = REPO_ROOT / ".github" / "workflows" / "ci.yml"
VERIFY = SECURITY / "verify.sh"
DASHBOARD = (
    REPO_ROOT
    / "infra"
    / "observability"
    / "grafana"
    / "provisioning"
    / "dashboards"
    / "notaire-security.json"
)
ALERTS = REPO_ROOT / "infra" / "observability" / "prometheus" / "alert-rules.yml"
PROGRAM = SECURITY / "docs" / "CYBERSECURITY-PROGRAM.md"
THREAT = REPO_ROOT / "docs" / "200-architecture" / "206-security" / "THREAT-MODEL-SYSTEM.md"
TOOLS = SECURITY / "docs" / "SECURITY-TOOLS.md"
MONITORING = SECURITY / "docs" / "MONITORING.md"
OWASP = REPO_ROOT / "docs" / "200-architecture" / "206-security" / "OWASP-TOP10.md"
DIAGRAM = REPO_ROOT / "docs" / "200-architecture" / "206-security" / "diagrams" / "trust-boundaries.puml"
README = REPO_ROOT / "docs" / "200-architecture" / "206-security" / "README.md"
AUTH_THREAT = REPO_ROOT / "docs" / "200-architecture" / "206-security" / "THREAT-MODEL-AUTH-AUDIT.md"
SAD = REPO_ROOT / "docs" / "200-architecture" / "201-SAD" / "sad.md"
FLEET = REPO_ROOT / "docs" / "300-development" / "304-ai-sdlc-cloud" / "FLEET-ARCHITECTURE.md"
CU78 = REPO_ROOT / "docs" / "100-business" / "102-use-cases" / "CU78 – Security and Compliance.md"
SCANNER = SECURITY / "scan_secrets.py"

STALE_RBAC = "no per-role authorization yet"


def load_scanner():
    spec = importlib.util.spec_from_file_location("scan_secrets", SCANNER)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load {SCANNER}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["scan_secrets"] = module
    spec.loader.exec_module(module)
    return module


def planted_private_key() -> str:
    body = "A" * 64
    return (
        "-----BEGIN PRIVATE KEY-----\n"
        + body
        + "\n-----END PRIVATE KEY-----\n"
    )


def planted_github_token() -> str:
    return "ghp_" + ("b" * 36)


@requires(
    ".github/workflows/ci.yml",
    "docs/200-architecture/206-security/THREAT-MODEL-SYSTEM.md",
)
class PolicyDocumentTest(unittest.TestCase):
    def test_policy_declares_tools_sla_secrets_exceptions_and_review(self):
        policy = yaml.safe_load(POLICY.read_text(encoding="utf-8"))
        self.assertEqual(1, policy["version"])
        self.assertEqual("CU78", policy["use_case"])
        self.assertEqual("quarterly", policy["review_cadence"])
        tools = policy["tools"]
        for key in ("sast", "sca", "secrets", "dast", "sbom", "signing"):
            self.assertTrue(tools[key], key)
        self.assertEqual("codeql", tools["sast"])
        self.assertEqual("trivy", tools["sca"])
        self.assertIn("scan_secrets.py", tools["secrets"])
        self.assertLessEqual(policy["severity_sla"]["critical_days"], 7)
        self.assertLessEqual(policy["severity_sla"]["high_days"], 30)
        self.assertIn("ci.yml", policy["secret_scan"]["enforced_in"])
        self.assertIn("procedure", policy["exceptions"])
        self.assertIn("owner", policy["exceptions"]["procedure"].lower())

    def test_program_documents_exist_and_are_indexed(self):
        for path in (PROGRAM, THREAT, TOOLS, MONITORING, OWASP, DIAGRAM):
            self.assertTrue(path.is_file(), path)
        program = PROGRAM.read_text(encoding="utf-8")
        self.assertIn("STRIDE", program)
        self.assertIn("LINDDUN", program)
        self.assertIn("Sec by Design", program)
        self.assertIn("SAMM", program)
        self.assertIn("final_projects_specialization.md", program)
        readme = README.read_text(encoding="utf-8")
        self.assertIn("CYBERSECURITY-PROGRAM.md", readme)
        self.assertNotIn(STALE_RBAC, readme)
        self.assertIn("CYBERSECURITY-PROGRAM.md", CU78.read_text(encoding="utf-8"))
        self.assertIn("security/verify.sh", FLEET.read_text(encoding="utf-8"))

    def test_system_threat_model_records_stride_linddun_and_new_requirements(self):
        text = THREAT.read_text(encoding="utf-8")
        for marker in ("STRIDE", "LINDDUN", "SR-11", "SR-14", "Escribano"):
            self.assertIn(marker, text)
        self.assertIn("trust boundary", DIAGRAM.read_text(encoding="utf-8").lower())
        auth = AUTH_THREAT.read_text(encoding="utf-8")
        self.assertIn("Partial", auth)
        self.assertNotIn(STALE_RBAC, auth)
        sad = SAD.read_text(encoding="utf-8")
        self.assertIn("ROLE_ADMIN", sad)
        self.assertNotIn(STALE_RBAC, sad)

    def test_live_security_docs_name_english_types(self):
        retired = (
            "Persona",
            "Escritura",
            "Presupuesto",
            "Testimonio",
            "registro_auditoria",
            "Oficial de Seguridad",
            "Equipo de Desarrollo",
        )
        threat = THREAT.read_text(encoding="utf-8")
        for live in (
            "`Person`",
            "`Deed`",
            "`Testimony`",
            "`Budget`",
            "`Payment`",
            "`audit_records`",
            "Security Officer",
            "Development Team",
        ):
            self.assertIn(live, threat, live)
        for token in retired:
            self.assertIsNone(
                re.search(rf"\b{re.escape(token)}\b", threat),
                token,
            )
        program = PROGRAM.read_text(encoding="utf-8")
        monitoring = MONITORING.read_text(encoding="utf-8")
        diagram = DIAGRAM.read_text(encoding="utf-8")
        for token in ("Persona", "Escritura", "Presupuesto"):
            self.assertIsNone(re.search(rf"\b{token}\b", program), token)
            self.assertIsNone(re.search(rf"\b{token}\b", diagram), token)
        self.assertIsNone(re.search(r"\bPersona\b", monitoring))
        self.assertIn("`Person`", program)
        self.assertIn("`Person`", monitoring)
        self.assertIn("Person, Deed, Budget", diagram)


class SecretScanTest(unittest.TestCase):
    def test_scanner_flags_private_key_and_github_token(self):
        scan_secrets = load_scanner()
        policy = scan_secrets.load_policy(POLICY)
        key_findings = scan_secrets.scan_text(planted_private_key(), "tmp/key.pem", policy)
        token_findings = scan_secrets.scan_text(
            "token=" + planted_github_token() + "\n", "tmp/notes.txt", policy
        )
        self.assertIn("private-key", {item.kind for item in key_findings})
        self.assertIn("github-pat", {item.kind for item in token_findings})
        rendered = scan_secrets.format_findings(key_findings + token_findings)
        self.assertNotIn("A" * 64, rendered)
        self.assertNotIn(planted_github_token(), rendered)

    def test_scanner_accepts_placeholders(self):
        scan_secrets = load_scanner()
        policy = scan_secrets.load_policy(POLICY)
        sample = textwrap.dedent(
            """
            password=changeme
            jwt.secret=your-secret-here
            token=ghp_example
            aws=AKIAIOSFODNN7EXAMPLE
            """
        )
        self.assertEqual([], scan_secrets.scan_text(sample, ".env.example", policy))

    def test_repository_tree_has_no_high_confidence_secret(self):
        scan_secrets = load_scanner()
        policy = scan_secrets.load_policy(POLICY)
        findings = scan_secrets.scan_tree(REPO_ROOT, policy)
        self.assertEqual([], findings, scan_secrets.format_findings(findings))

    def test_ci_and_module_verify_enforce_the_scan(self):
        verify = VERIFY.read_text(encoding="utf-8")
        self.assertIn("scan_secrets.py", verify)
        self.assertTrue(
            "test_security_policy.py" in verify or "unittest discover" in verify,
            "verify.sh must run test_security_policy.py (directly or via unittest discover)",
        )
        if ADOPTER_CHECKOUT:
            if not CI.is_file():
                self.skipTest("needs notaire's .github/workflows/ci.yml (check adopter checkout or set NOTAIRE_APP_ROOT)")
            ci = CI.read_text(encoding="utf-8")
            self.assertIn("python3 security/scan_secrets.py", ci)
            lines = ci.splitlines()
            for index, line in enumerate(lines):
                if "python3 security/scan_secrets.py" in line:
                    window = "\n".join(lines[max(0, index - 3) : index + 2])
                    self.assertNotIn("continue-on-error", window)
                    break
            else:
                self.fail("secret scan step not found")
        else:
            ci = CI.read_text(encoding="utf-8")
            self.assertIn("bash verify.sh", ci)


@requires(
    "infra/observability/prometheus/alert-rules.yml",
    "infra/observability/grafana/provisioning/dashboards/notaire-security.json",
)
class SecurityMonitoringTest(unittest.TestCase):
    def test_dashboard_shows_login_failures_and_firing_alerts(self):
        dashboard = json.loads(DASHBOARD.read_text(encoding="utf-8"))
        self.assertEqual("notaire-security", dashboard["uid"])
        blob = json.dumps(dashboard)
        self.assertIn("notaire_operation_total", blob)
        self.assertIn("bad_credentials", blob)
        self.assertIn("locked", blob)
        self.assertIn("ALERTS", blob)
        self.assertIn("LoginLockoutSpike", blob)

    def test_lockout_alert_is_actionable(self):
        groups = yaml.safe_load(ALERTS.read_text(encoding="utf-8"))["groups"]
        alerts = {rule["alert"]: rule for group in groups for rule in group["rules"]}
        rule = alerts["LoginLockoutSpike"]
        self.assertIn('status="locked"', rule["expr"])
        self.assertEqual("warning", rule["labels"]["severity"])
        self.assertTrue(rule["annotations"]["summary"])
        self.assertTrue(rule["annotations"]["description"])


class PrunedWalkPropertyTest(unittest.TestCase):
    def test_pruned_walk_matches_rglob_and_skips_skip_dirs(self):
        import os
        import random
        import tempfile
        from unittest import mock

        scanner = load_scanner()
        policy = {"secret_scan": {"ignore_literals": [], "ignore_path_prefixes": []}}
        fake_key = "ghp_" + ("x" * 36)

        def reference_rglob(root: Path) -> set[tuple[str, int, str]]:
            out = set()
            for path in root.rglob("*"):
                if not path.is_file() or scanner._skipped(path):
                    continue
                if path.stat().st_size > scanner.MAX_BYTES:
                    continue
                data = path.read_bytes()
                if b"\0" in data[:1024]:
                    continue
                rel = path.relative_to(root).as_posix()
                for f in scanner.scan_text(data.decode("utf-8", errors="ignore"), rel, policy):
                    out.add((f.path, f.line, f.kind))
            return out

        skip_choices = sorted(scanner.SKIP_DIRS)
        normal_choices = ["src", "docs", "pkg", "sub"]
        for seed in range(10):
            rng = random.Random(seed)
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for _ in range(15):
                    in_skip = rng.choice([True, False])
                    parts = [rng.choice(skip_choices if in_skip else normal_choices)]
                    if rng.choice([True, False]):
                        parts.append(rng.choice(normal_choices))
                    d = root.joinpath(*parts)
                    d.mkdir(parents=True, exist_ok=True)
                    f = d / f"file_{rng.randint(0, 999)}.txt"
                    content = f"token = {fake_key}\n" if rng.choice([True, False]) else "clean\n"
                    f.write_text(content, encoding="utf-8")

                # Always ensure a secret under node_modules is never reported
                nm = root / "node_modules" / "pkg"
                nm.mkdir(parents=True, exist_ok=True)
                (nm / "leak.js").write_text(f"const k = '{fake_key}';\n", encoding="utf-8")

                expected = reference_rglob(root)
                scanned_dirs: list[str] = []
                orig_scandir = os.scandir

                def spy_scandir(path=".", *args, **kwargs):
                    scanned_dirs.append(str(path))
                    return orig_scandir(path, *args, **kwargs)

                with mock.patch("os.scandir", side_effect=spy_scandir):
                    actual = {
                        (f.path, f.line, f.kind)
                        for f in scanner.scan_tree(root, policy)
                    }

                self.assertEqual(expected, actual, f"mismatch for seed={seed}")
                self.assertFalse(
                    any("node_modules" in item for item in actual),
                    "secret under node_modules must never be reported",
                )
                self.assertFalse(
                    any(
                        Path(d).name in scanner.SKIP_DIRS
                        for d in scanned_dirs
                        if Path(d) != root
                    ),
                    f"scan_tree descended into SKIP_DIRS: {scanned_dirs}",
                )


if __name__ == "__main__":
    unittest.main()
