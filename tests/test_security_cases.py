#!/usr/bin/env python3
"""Security case catalog, local gates, and the AI SDLC wiring (issue #1500, CU78).

Run with: python3 security/tests/test_security_cases.py
"""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

from _layout import ADOPTER_CHECKOUT, REPO_ROOT, SECURITY  # noqa: E402
REPO_ROOT = REPO_ROOT
CATALOG = SECURITY /  "cases" / "catalog.yml"
RUNNER = SECURITY /  "run_gates.py"
DAST = SECURITY /  "dast_baseline.py"
RULES = SECURITY /  "semgrep" / "notaire.yml"
FIXTURE = SECURITY /  "semgrep" / "fixtures" / "bad"
ENSURE = SECURITY /  "tools" / "ensure_local_tools.sh"

REQUIRED_CASES = (
    "SEC-TM-01",
    "SEC-SEC-01",
    "SEC-SAST-01",
    "SEC-SCA-01",
    "SEC-DAST-01",
    "SEC-SDLC-01",
)
SDLC_FILES = (
    "workspace/sdlc/run_pipeline.sh",
    "workspace/sdlc/preflight.sh",
    "AGENTS.md",
    "CONSTITUTION.md",
    "CONSTITUTION-AGENT-CARD.md",
    ".claude/agents/openspec.md",
    ".claude/rules/ai-agent-workflow.md",
    "docs/300-development/304-ai-sdlc-cloud/FLEET-ARCHITECTURE.md",
)


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def planted_github_token() -> str:
    return "ghp_" + ("c" * 36)


def write_executable(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


@unittest.skipUnless(ADOPTER_CHECKOUT, "catalog evidence and product tree live in the adopter repository")
class CatalogSchemaTest(unittest.TestCase):
    def test_catalog_specifies_threat_model_sast_dast_sca_and_secrets(self):
        catalog = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
        self.assertEqual(1, catalog["version"])
        self.assertEqual("CU78", catalog["use_case"])
        cases = {case["id"]: case for case in catalog["cases"]}
        for case_id in REQUIRED_CASES:
            self.assertIn(case_id, cases)
            case = cases[case_id]
            for field in ("family", "title", "requirement", "local_tool", "ci_tool", "blocking"):
                self.assertTrue(case.get(field) or case.get(field) is False, field)
            self.assertIn(
                case["family"],
                {"threat-model", "secrets", "sast", "sca", "dast", "policy", "iac", "sbom", "authn"},
            )
        self.assertEqual("semgrep", cases["SEC-SAST-01"]["local_tool"])
        self.assertIn("codeql", cases["SEC-SAST-01"]["ci_tool"])
        self.assertEqual("trivy", cases["SEC-SCA-01"]["local_tool"])
        self.assertTrue(cases["SEC-SCA-01"]["fail_on_findings"])
        runner = RUNNER.read_text(encoding="utf-8")
        self.assertIn('"--exit-code"', runner)
        self.assertIn('"1"', runner)
        self.assertIn("zap", cases["SEC-DAST-01"]["ci_tool"].lower())
        self.assertIn("scan_secrets.py", cases["SEC-SEC-01"]["local_tool"])

    def test_dast_probes_the_live_people_collection(self):
        catalog = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
        cases = {case["id"]: case for case in catalog["cases"]}
        script = DAST.read_text(encoding="utf-8")
        self.assertEqual("/api/v1/people", cases["SEC-DAST-01"]["protected_path"])
        self.assertIn('PROTECTED_PATH = "/api/v1/people"', script)
        tools = (SECURITY / "docs" / "SECURITY-TOOLS.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("401 on `/api/v1/people`", tools)
        self.assertNotIn("/api/v1/personas", script)
        self.assertNotIn("/api/v1/personas", CATALOG.read_text(encoding="utf-8"))


@unittest.skipUnless(ADOPTER_CHECKOUT, "adopter product tree required")
class GateRunnerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gates = load_module(RUNNER, "run_gates")
        cls.dast = load_module(DAST, "dast_baseline")

    def test_secret_case_fails_on_a_planted_token_and_passes_on_the_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            planted = Path(tmp) / "notes.txt"
            planted.write_text("token=" + planted_github_token() + "\n", encoding="utf-8")
            failed = self.gates.assess_secrets(Path(tmp))
        self.assertEqual("FAIL", failed.status)
        self.assertNotIn(planted_github_token(), failed.detail)
        clean = self.gates.assess_secrets(REPO_ROOT)
        self.assertEqual("PASS", clean.status, clean.detail)

    def test_sast_requires_a_fixture_finding_and_a_clean_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            semgrep = root / "semgrep"
            write_executable(
                semgrep,
                "#!/bin/sh\n"
                'if echo "$*" | grep -q "fixtures/bad"; then\n'
                '  printf \'%s\\n\' \'{"results":[{"check_id":"notaire-log-password-value"}]}\'\n'
                "  exit 1\n"
                "fi\n"
                "exit 0\n",
            )
            passed = self.gates.assess_sast(REPO_ROOT, str(semgrep))
            self.assertEqual("PASS", passed.status, passed.detail)
            dirty = root / "semgrep-dirty"
            write_executable(dirty, "#!/bin/sh\nexit 1\n")
            failed = self.gates.assess_sast(REPO_ROOT, str(dirty))
        self.assertEqual("FAIL", failed.status)
        missing = self.gates.assess_sast(REPO_ROOT, None)
        self.assertEqual("FAIL", missing.status)

    def test_local_sca_fails_when_trivy_is_missing_and_passes_when_it_runs(self):
        missing = self.gates.assess_sca(REPO_ROOT, None, profile="local")
        self.assertEqual("FAIL", missing.status)
        with tempfile.TemporaryDirectory() as tmp:
            trivy = Path(tmp) / "trivy"
            write_executable(trivy, "#!/bin/sh\nexit 0\n")
            passed = self.gates.assess_sca(REPO_ROOT, str(trivy), profile="local")
        self.assertEqual("PASS", passed.status, passed.detail)
        configured = self.gates.assess_sca(REPO_ROOT, None, profile="ci")
        self.assertEqual("PASS", configured.status, configured.detail)

    def test_dast_baseline_accepts_401_and_rejects_a_stack_trace(self):
        good = _serve(_GoodHandler)
        bad = _serve(_LeakHandler)
        try:
            self.assertEqual([], self.dast.check_base(good))
            leaks = self.dast.check_base(bad)
            self.assertTrue(leaks, "stack trace response must fail the baseline")
        finally:
            good_server = _SERVERS.pop(good)
            bad_server = _SERVERS.pop(bad)
            good_server.shutdown()
            bad_server.shutdown()
            good_server.server_close()
            bad_server.server_close()

    def test_report_lists_every_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            tools = _passing_tools(Path(tmp))
            results = self.gates.run_cases(
                REPO_ROOT,
                profile="local",
                base_url=None,
                skip_dast=True,
                semgrep_bin=tools["semgrep"],
                trivy_bin=tools["trivy"],
            )
            dest = Path(tmp) / "report"
            self.gates.write_report(results, dest, profile="local")
            payload = json.loads((dest / "report.json").read_text(encoding="utf-8"))
            ids = {row["id"] for row in payload["cases"]}
            self.assertTrue(set(REQUIRED_CASES).issubset(ids))
            self.assertTrue((dest / "index.html").is_file())
            skipped = [row for row in payload["cases"] if row["id"] == "SEC-DAST-01"]
            self.assertEqual("SKIP", skipped[0]["status"])


@unittest.skipUnless(ADOPTER_CHECKOUT, "adopter product tree required")
class ProcessWiringTest(unittest.TestCase):
    def test_ai_sdlc_names_the_local_gate(self):
        for relative in SDLC_FILES:
            text = (REPO_ROOT / relative).read_text(encoding="utf-8")
            self.assertIn("security/run_gates.py", text, relative)
        preflight = (REPO_ROOT / "workspace/sdlc/preflight.sh").read_text(encoding="utf-8")
        self.assertIn("security gates (local)", preflight)
        pipeline = (REPO_ROOT / "workspace/sdlc/run_pipeline.sh").read_text(encoding="utf-8")
        self.assertIn("--only", pipeline)
        self.assertIn("dast", pipeline)
        openspec = (REPO_ROOT / ".claude/agents/openspec.md").read_text(encoding="utf-8")
        self.assertIn("security/cases/catalog.yml", openspec)
        self.assertTrue(ENSURE.is_file())
        self.assertTrue(RULES.is_file())
        self.assertTrue(FIXTURE.is_dir())


_SERVERS: dict[str, ThreadingHTTPServer] = {}


def _serve(handler: type[BaseHTTPRequestHandler]) -> str:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    _SERVERS[url] = server
    return url


class _GoodHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path.startswith("/actuator/health"):
            _send(self, 200, b'{"status":"UP"}')
        elif self.path.startswith("/api/"):
            _send(self, 401, b'{"error":"unauthorized"}')
        else:
            _send(self, 404, b"")

    def log_message(self, fmt, *args):
        return


class _LeakHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b"java.lang.IllegalStateException\n\tat com.licensis.notaire.Foo.bar(Foo.java:1)\n"
        if self.path.startswith("/actuator/health"):
            _send(self, 200, b'{"status":"UP"}')
        else:
            _send(self, 500, body)

    def log_message(self, fmt, *args):
        return


def _send(handler: BaseHTTPRequestHandler, status: int, body: bytes) -> None:
    handler.send_response(status)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _passing_tools(root: Path) -> dict[str, str]:
    semgrep = root / "semgrep"
    trivy = root / "trivy"
    write_executable(
        semgrep,
        "#!/bin/sh\n"
        'if echo "$*" | grep -q "fixtures/bad"; then\n'
        '  printf \'%s\\n\' \'{"results":[{"check_id":"notaire-log-password-value"}]}\'\n'
        "  exit 1\n"
        "fi\n"
        "exit 0\n",
    )
    write_executable(
        trivy,
        "#!/bin/sh\n"
        "out=\n"
        "prev=\n"
        'for arg in "$@"; do\n'
        '  if [ "$prev" = "-o" ]; then out="$arg"; fi\n'
        "  prev=$arg\n"
        "done\n"
        'if [ -n "$out" ]; then\n'
        '  case "$*" in\n'
        "    *cyclonedx*)\n"
        "      printf '%s\\n' '{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"components\":[]}' > \"$out\"\n"
        "      ;;\n"
        "    *)\n"
        "      printf '%s\\n' '{\"Results\":[]}' > \"$out\"\n"
        "      ;;\n"
        "  esac\n"
        "fi\n"
        "exit 0\n",
    )
    return {"semgrep": str(semgrep), "trivy": str(trivy)}


@unittest.skipUnless(ADOPTER_CHECKOUT, "adopter product tree required")
class RealSemgrepTest(unittest.TestCase):
    def test_rules_flag_the_fixture_and_the_repo_is_clean(self):
        gates = load_module(RUNNER, "run_gates_real")
        binary = gates.resolve_semgrep(REPO_ROOT)
        if binary is None:
            self.skipTest("semgrep is not installed; the CI security job installs it")
        result = gates.assess_sast(REPO_ROOT, binary)
        self.assertEqual("PASS", result.status, result.detail)


CI_TRIVY = (
    "name: ci\n"
    "jobs:\n"
    "  scan:\n"
    "    steps:\n"
    "      - uses: aquasecurity/trivy-action@0.28.0\n"
)
CODEQL_WORKFLOW = (
    "name: codeql\n"
    "jobs:\n"
    "  analyze:\n"
    "    steps:\n"
    "      - uses: github/codeql-action/analyze@v3\n"
)
PREP = "security/tools/ensure_local_tools.sh"
def _trivy_cache() -> Path:
    for candidate in (
        SECURITY / ".tools" / "trivy-cache",
        REPO_ROOT / "security" / ".tools" / "trivy-cache",
        SECURITY.parent / "notaire" / "security" / ".tools" / "trivy-cache",
    ):
        if candidate.exists():
            return candidate
    return SECURITY / ".tools" / "trivy-cache"


TRIVY_CACHE = _trivy_cache()
TRIVY_DB_META = TRIVY_CACHE / "db" / "metadata.json"


def _product_repo(root: Path) -> Path:
    workflows = root / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text(CI_TRIVY, encoding="utf-8")
    (workflows / "codeql.yml").write_text(CODEQL_WORKFLOW, encoding="utf-8")
    (root / "README.md").write_text("clean\n", encoding="utf-8")
    return root


def _offline_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HTTPS_PROXY"] = "http://127.0.0.1:9"
    env["HTTP_PROXY"] = "http://127.0.0.1:9"
    env["https_proxy"] = "http://127.0.0.1:9"
    env["http_proxy"] = "http://127.0.0.1:9"
    return env


def _with_env(env: dict[str, str]):
    previous = {key: os.environ.get(key) for key in env}

    class _Guard:
        def __enter__(self):
            os.environ.update(env)
            return self

        def __exit__(self, *exc):
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    return _Guard()


def _tool_candidates(*relative: str) -> list[Path]:
    roots = [SECURITY, REPO_ROOT / "security", SECURITY.parent / "notaire" / "security"]
    return [root.joinpath(*relative) for root in roots]


def _resolve_trivy(gates) -> str | None:
    found = gates.resolve_trivy(REPO_ROOT)
    if found:
        return found
    for candidate in _tool_candidates(".tools", "bin", "trivy"):
        if candidate.is_file():
            return str(candidate)
    return None


def _resolve_semgrep(gates) -> str | None:
    found = gates.resolve_semgrep(REPO_ROOT)
    if found:
        return found
    for candidate in _tool_candidates(".tools", "venv", "bin", "semgrep"):
        if candidate.is_file():
            return str(candidate)
    return None


class ClosedInSecurityCaseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gates = load_module(RUNNER, "run_gates_closed_in_cases")

    def test_sca_downloads_db_each_run(self):
        source = RUNNER.read_text(encoding="utf-8")
        self.assertTrue("--skip-db-update" in source, "SCA still downloads the Trivy DB each run")
        self.assertTrue("--skip-java-db-update" in source, "SCA still downloads the Trivy Java DB each run")
        self.assertTrue("--offline-scan" in source, "SCA is not an offline scan")
        self.assertTrue("trivy-cache" in source, "SCA does not use the prepared trivy-cache")
        recorded: list[list[str]] = []
        original = self.gates._run

        def capture(command, cwd, timeout):
            recorded.append(list(command))
            return original(command, cwd, timeout)

        self.gates._run = capture
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = _product_repo(Path(tmp))
                trivy = Path(tmp) / "trivy"
                write_executable(trivy, "#!/bin/sh\nexit 0\n")
                self.gates.assess_sca(root, str(trivy), profile="local")
                self.gates.assess_iac(root, str(trivy))
        finally:
            self.gates._run = original
        self.assertTrue(recorded, "Trivy was not invoked")
        for command in recorded:
            joined = " ".join(command)
            self.assertIn("--cache-dir", command, joined)
            self.assertIn("--skip-db-update", command, joined)
            self.assertIn("--skip-java-db-update", command, joined)
            self.assertIn("--offline-scan", command, joined)

    def test_missing_trivy_db_names_it_and_prep_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _product_repo(Path(tmp))
            trivy = Path(tmp) / "trivy"
            write_executable(trivy, "#!/bin/sh\nexit 0\n")
            hidden = None
            if TRIVY_CACHE.exists():
                hidden = TRIVY_CACHE.with_name("trivy-cache.red-hidden")
                TRIVY_CACHE.rename(hidden)
            try:
                result = self.gates.assess_sca(root, str(trivy), profile="local")
            finally:
                if hidden is not None:
                    hidden.rename(TRIVY_CACHE)
        self.assertEqual("FAIL", result.status, result.detail)
        self.assertIn("DB", result.detail.upper() + result.detail)
        self.assertTrue(
            "vulnerability" in result.detail.lower() or "trivy" in result.detail.lower() or "db" in result.detail.lower(),
            result.detail,
        )
        self.assertIn("ensure_local_tools.sh", result.detail)

    def test_missing_scanner_names_prep_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _product_repo(Path(tmp))
            sast = self.gates.assess_sast(root, None)
            sca = self.gates.assess_sca(root, None, profile="local")
        self.assertEqual("FAIL", sast.status, sast.detail)
        self.assertEqual("FAIL", sca.status, sca.detail)
        self.assertIn("ensure_local_tools.sh", sast.detail)
        self.assertIn("ensure_local_tools.sh", sca.detail)
        self.assertNotEqual("PASS", sast.status)
        self.assertNotEqual("SKIP", sast.status)
        self.assertNotEqual("SKIP", sca.status)

    def test_missing_tool_or_data_is_never_a_pass(self):
        cases = []
        with tempfile.TemporaryDirectory() as tmp:
            root = _product_repo(Path(tmp))
            trivy = Path(tmp) / "trivy"
            write_executable(trivy, "#!/bin/sh\nexit 0\n")
            semgrep = Path(tmp) / "semgrep"
            write_executable(
                semgrep,
                "#!/bin/sh\n"
                'if echo "$*" | grep -q "fixtures/bad"; then\n'
                '  printf \'%s\\n\' \'{"results":[{"check_id":"x"}]}\'\n'
                "  exit 1\n"
                "fi\n"
                "exit 0\n",
            )
            for tool in (None, str(semgrep)):
                result = self.gates.assess_sast(root, tool)
                cases.append(("sast", tool is not None, result))
            hidden = None
            if TRIVY_CACHE.exists():
                hidden = TRIVY_CACHE.with_name("trivy-cache.red-hidden")
                TRIVY_CACHE.rename(hidden)
            try:
                for tool in (None, str(trivy)):
                    cases.append(("sca", tool is not None, self.gates.assess_sca(root, tool)))
                    cases.append(("iac", tool is not None, self.gates.assess_iac(root, tool)))
            finally:
                if hidden is not None:
                    hidden.rename(TRIVY_CACHE)
        for family, present, result in cases:
            if not present:
                self.assertEqual("FAIL", result.status, f"{family} missing tool: {result.detail}")
                self.assertIn("ensure_local_tools.sh", result.detail)
            elif family in {"sca", "iac"}:
                self.assertEqual("FAIL", result.status, f"{family} missing DB must fail: {result.detail}")
                self.assertNotEqual("PASS", result.status)
                self.assertNotEqual("SKIP", result.status)

    def test_planted_semgrep_finding_fails_sast_offline(self):
        binary = _resolve_semgrep(self.gates)
        if binary is None:
            self.fail("semgrep is not installed; run security/tools/ensure_local_tools.sh")
        with tempfile.TemporaryDirectory() as tmp:
            root = _product_repo(Path(tmp))
            (root / "LoggedPassword.java").write_text(
                "class LoggedPassword { void m(org.slf4j.Logger log, User u) { log.info(u.getPassword()); } }\n"
                "class User { String getPassword() { return \"x\"; } }\n",
                encoding="utf-8",
            )
            plain = self.gates.assess_sast(root, binary)
            with _with_env(_offline_env()):
                closed = self.gates.assess_sast(root, binary)
        self.assertEqual("FAIL", plain.status, plain.detail)
        self.assertEqual(plain.status, closed.status, (plain.detail, closed.detail))

    def test_planted_secret_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "notes.txt").write_text("token=" + planted_github_token() + "\n", encoding="utf-8")
            plain = self.gates.assess_secrets(root)
            with _with_env(_offline_env()):
                closed = self.gates.assess_secrets(root)
        self.assertEqual("FAIL", plain.status, plain.detail)
        self.assertEqual(plain.status, closed.status)
        self.assertNotIn(planted_github_token(), plain.detail)

    def test_tomcat_11_0_26_fails_sca_with_prepared_db(self):
        if not TRIVY_DB_META.is_file():
            self.skipTest("Trivy DB is absent; not run, never passed")
        binary = _resolve_trivy(self.gates)
        if binary is None:
            self.fail("trivy is not installed; run security/tools/ensure_local_tools.sh")
        with tempfile.TemporaryDirectory() as tmp:
            root = _product_repo(Path(tmp))
            (root / "pom.xml").write_text(
                """<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>example</groupId>
  <artifactId>planted</artifactId>
  <version>1</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.tomcat.embed</groupId>
      <artifactId>tomcat-embed-core</artifactId>
      <version>11.0.26</version>
    </dependency>
  </dependencies>
</project>
""",
                encoding="utf-8",
            )
            plain = self.gates.assess_sca(root, binary, profile="local")
            with _with_env(_offline_env()):
                closed = self.gates.assess_sca(root, binary, profile="local")
        self.assertEqual("FAIL", plain.status, plain.detail)
        self.assertEqual(plain.status, closed.status, (plain.detail, closed.detail))

    def test_sca_detail_gives_db_date(self):
        source = RUNNER.read_text(encoding="utf-8")
        self.assertTrue("UpdatedAt" in source, "SCA detail does not give the Trivy DB UpdatedAt date")
        if not TRIVY_DB_META.is_file():
            self.skipTest("Trivy DB is absent; not run, never passed")
        binary = _resolve_trivy(self.gates)
        if binary is None:
            self.fail("trivy is not installed; run security/tools/ensure_local_tools.sh")
        result = self.gates.assess_sca(REPO_ROOT, binary, profile="local")
        meta = json.loads(TRIVY_DB_META.read_text(encoding="utf-8"))
        stamp = str(meta.get("UpdatedAt") or meta.get("updated_at") or "")
        self.assertTrue(stamp, meta)
        self.assertIn(stamp[:10], result.detail)


class RealTrivyTest(unittest.TestCase):
    def test_sca_passes_on_the_repo_with_prepared_db(self):
        if not TRIVY_DB_META.is_file():
            self.skipTest("Trivy DB is absent; not run, never passed")
        gates = load_module(RUNNER, "run_gates_real_trivy")
        binary = _resolve_trivy(gates)
        if binary is None:
            self.fail("trivy is not installed; run security/tools/ensure_local_tools.sh")
        result = gates.assess_sca(REPO_ROOT, binary, profile="local")
        self.assertEqual("PASS", result.status, result.detail)
        self.assertRegex(result.detail, r"\d{4}-\d{2}-\d{2}")


def load_tests(loader, tests, pattern):
    """verify.sh lists this file; also run the closed-in security guards (#2611)."""
    suite = unittest.TestSuite()
    suite.addTests(tests)
    suite.addTests(loader.loadTestsFromName("test_semgrep_closed_in"))
    suite.addTests(loader.loadTestsFromName("test_ensure_local_tools"))
    return suite


if __name__ == "__main__":
    unittest.main()
