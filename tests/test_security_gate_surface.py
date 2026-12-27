#!/usr/bin/env python3
"""Security gates stay enabled locally and in CI, and the report is on the infra hub.

Issue #1506, CU78.
Run with: python3 security/tests/test_security_gate_surface.py
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

import yaml

from _layout import ADOPTER_CHECKOUT, REPO_ROOT, SECURITY  # noqa: E402
REPO = REPO_ROOT
CI = REPO / ".github" / "workflows" / "ci.yml"
CODEQL = REPO / ".github" / "workflows" / "codeql.yml"
ZAP = REPO / ".github" / "workflows" / "dast-zap.yml"
PIPELINE = REPO / "workspace" / "sdlc" / "run_pipeline.sh"
PREFLIGHT = REPO / "workspace" / "sdlc" / "preflight.sh"
COMPOSE = REPO / "infra" / "observability" / "docker-compose.yml"
HOMER = REPO / "infra" / "observability" / "dashboard" / "config.yml"
PROMETHEUS = REPO / "infra" / "observability" / "prometheus" / "prometheus.yml"
STACK = REPO / "infra" / "observability" / "grafana" / "provisioning" / "dashboards" / "notaire-stack-status.json"
SUMMARY = SECURITY /  "publish_summary.py"
PAGE = REPO / "infra" / "observability" / "security-reports" / "index.html"


def load_workflow(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if "on" not in data and True in data:
        data["on"] = data.pop(True)
    return data


@unittest.skipUnless(ADOPTER_CHECKOUT, "product tree lives in the adopter repository")
class GatePresenceTest(unittest.TestCase):
    def test_local_pipeline_runs_the_catalog_and_the_dast_baseline(self):
        pipeline = PIPELINE.read_text(encoding="utf-8")
        preflight = PREFLIGHT.read_text(encoding="utf-8")
        self.assertIn("python3 security/run_gates.py --profile local --skip-dast", pipeline)
        self.assertIn("python3 security/run_gates.py --profile local --only dast", pipeline)
        self.assertIn("python3 security/run_gates.py --profile local --skip-dast", preflight)
        self.assertNotIn("continue-on-error", pipeline)

    def test_ci_security_job_is_enabled_without_the_java_build(self):
        workflow = load_workflow(CI)
        job = workflow["jobs"]["security"]
        needs = job["needs"]
        if isinstance(needs, str):
            needs = [needs]
        self.assertIn("changes", needs)
        self.assertNotIn("build", needs)
        condition = str(job.get("if", ""))
        self.assertNotIn("false", condition)
        text = CI.read_text(encoding="utf-8")
        for step in ("python3 security/scan_secrets.py", "python3 security/run_gates.py --profile ci"):
            index = text.index(step)
            window = text[max(0, index - 200) : index + len(step) + 80]
            self.assertNotIn("continue-on-error", window, step)
        self.assertIn("aquasecurity/trivy-action", text)
        self.assertIn("GITHUB_STEP_SUMMARY", text)
        self.assertIn("security-case-report", text)

    def test_codeql_and_zap_workflows_are_enabled(self):
        codeql = load_workflow(CODEQL)
        self.assertNotIn("pull_request", codeql["on"])
        self.assertIn("workflow_dispatch", codeql["on"])
        self.assertIn("v*", codeql["on"]["push"]["tags"])
        self.assertIn("schedule", codeql["on"])
        codeql_text = CODEQL.read_text(encoding="utf-8")
        self.assertIn("github/codeql-action/analyze", codeql_text)
        self.assertNotIn("if: false", codeql_text)
        zap = load_workflow(ZAP)
        self.assertIn("schedule", zap["on"])
        zap_text = ZAP.read_text(encoding="utf-8")
        self.assertIn("zaproxy/action-baseline", zap_text)
        self.assertNotIn("if: false", zap_text)

    def test_summary_renders_case_status_without_secret_values(self):
        module_path = SUMMARY
        self.assertTrue(module_path.is_file(), "publish_summary.py")
        import importlib.util
        import sys

        spec = importlib.util.spec_from_file_location("publish_summary", module_path)
        module = importlib.util.module_from_spec(spec)
        sys.modules["publish_summary"] = module
        spec.loader.exec_module(module)
        rendered = module.render(
            {
                "profile": "ci",
                "summary": {"pass": 1, "fail": 0, "skip": 0},
                "cases": [
                    {
                        "id": "SEC-SEC-01",
                        "status": "PASS",
                        "family": "secrets",
                        "tool": "security/scan_secrets.py",
                        "detail": "no high-confidence secret",
                    }
                ],
            }
        )
        self.assertIn("SEC-SEC-01", rendered)
        self.assertIn("PASS", rendered)
        self.assertNotIn("ghp_", rendered)


class ReleaseSummaryTest(unittest.TestCase):
    def test_summary_shows_every_check_scanner_version_and_data_date(self):
        import importlib.util
        import sys
        import tempfile

        gates_path = SECURITY / "run_gates.py"
        spec = importlib.util.spec_from_file_location("run_gates_summary", gates_path)
        gates = importlib.util.module_from_spec(spec)
        sys.modules["run_gates_summary"] = gates
        spec.loader.exec_module(gates)
        summary_spec = importlib.util.spec_from_file_location("publish_summary_release", SUMMARY)
        summary = importlib.util.module_from_spec(summary_spec)
        sys.modules["publish_summary_release"] = summary
        summary_spec.loader.exec_module(summary)
        catalog = yaml.safe_load((SECURITY / "cases" / "catalog.yml").read_text(encoding="utf-8"))
        results = [
            gates.CaseResult(
                id=case["id"],
                family=case["family"],
                status="PASS",
                blocking=bool(case["blocking"]),
                tool=case["local_tool"],
                ci_tool=case["ci_tool"],
                detail="ok",
            )
            for case in catalog["cases"]
        ]
        known_db_date = "2024-03-15T08:30:00Z"
        known_java_date = "2024-03-16T09:00:00Z"
        original_cache = gates.TRIVY_CACHE
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "trivy-cache"
            for name, date in (("db", known_db_date), ("java-db", known_java_date)):
                folder = cache / name
                folder.mkdir(parents=True)
                (folder / "metadata.json").write_text(
                    json.dumps({"UpdatedAt": date}) + "\n",
                    encoding="utf-8",
                )
            dest = Path(tmp) / "report"
            gates.TRIVY_CACHE = cache
            try:
                gates.write_report(results, dest, "ci")
            finally:
                gates.TRIVY_CACHE = original_cache
            report = json.loads((dest / "report.json").read_text(encoding="utf-8"))
        rendered = summary.render(report)
        for case in catalog["cases"]:
            self.assertIn(f"| `{case['id']}` | PASS |", rendered)
        self.assertIn("0.75.0", rendered)
        self.assertIn("1.180.0", rendered)
        self.assertIn(known_db_date, rendered)
        self.assertIn(known_java_date, rendered)


@unittest.skipUnless(ADOPTER_CHECKOUT, "infra report surface lives in the adopter repository")
class InfraReportServiceTest(unittest.TestCase):
    def test_homer_and_compose_publish_the_report_service(self):
        compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
        service = compose["services"]["security-reports"]
        self.assertIn("8890:80", service["ports"])
        homer = HOMER.read_text(encoding="utf-8")
        self.assertIn("http://localhost:8890", homer)
        prometheus = PROMETHEUS.read_text(encoding="utf-8")
        self.assertIn("service: 'security-reports'", prometheus)
        dashboard = json.loads(STACK.read_text(encoding="utf-8"))
        blob = json.dumps(dashboard["panels"])
        self.assertIn('service=\\"security-reports\\"', blob)
        self.assertTrue(PAGE.is_file())
        page = PAGE.read_text(encoding="utf-8")
        self.assertIn("reports/latest/index.html", page)
        self.assertIn("Security", page)


if __name__ == "__main__":
    unittest.main()
