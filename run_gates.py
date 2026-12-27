#!/usr/bin/env python3
"""Run the security case catalog locally or in CI and write a report.

Issue #1500, CU78. The catalog is the security test schema. The local profile
is the pre-PR gate (`workspace/sdlc/run_pipeline.sh` and `preflight.sh`). The
CI profile runs the same cases and checks the deeper CodeQL and ZAP workflows.
"""

from __future__ import annotations

import argparse
import html
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml

SECURITY = Path(__file__).resolve().parent
_PARENT = SECURITY.parent
REPO_ROOT = (
    _PARENT
    if (_PARENT / "docker-compose.yml").exists()
    or (_PARENT / "docker-compose.prod.yml").exists()
    else SECURITY
)
CATALOG_PATH = SECURITY / "cases" / "catalog.yml"
POLICY_PATH = SECURITY / "policy" / "security-policy.yml"
SCANNER_PATH = SECURITY / "scan_secrets.py"
DEFAULT_REPORT = REPO_ROOT / "reports" / "security" / "latest"
PREP_CMD = "security/tools/ensure_local_tools.sh"
TRIVY_CACHE = SECURITY / ".tools" / "trivy-cache"
SEMGREP_ENV = {"SEMGREP_SEND_METRICS": "off"}


def _tmpdir() -> Path:
    return Path(os.environ.get("TMPDIR") or tempfile.gettempdir())


def _certifi_file() -> str:
    venv_lib = SECURITY / ".tools" / "venv" / "lib"
    if venv_lib.is_dir():
        for pem in sorted(venv_lib.glob("python*/site-packages/certifi/cacert.pem")):
            if pem.is_file():
                return str(pem)
    try:
        import certifi
    except ImportError:
        certifi = None
    if certifi is not None:
        where = certifi.where()
        if Path(where).is_file():
            return where
    for candidate in (Path("/etc/ssl/cert.pem"), Path("/etc/ssl/certs/ca-certificates.crt")):
        if candidate.is_file():
            return str(candidate)
    return ""


def refresh_semgrep_env() -> dict[str, str]:
    root = _tmpdir()
    root.mkdir(parents=True, exist_ok=True)
    settings = root / "semgrep-settings.yml"
    if not settings.is_file():
        settings.write_text("{}\n", encoding="utf-8")
    env = {
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "SEMGREP_SETTINGS_FILE": str(settings),
        "SEMGREP_LOG_FILE": str(root / "semgrep.log"),
        "SEMGREP_VERSION_CACHE_PATH": str(root / "semgrep-version-cache"),
    }
    cert = _certifi_file()
    if cert:
        env["SSL_CERT_FILE"] = cert
        env["REQUESTS_CA_BUNDLE"] = cert
    SEMGREP_ENV.clear()
    SEMGREP_ENV.update(env)
    return SEMGREP_ENV


def _trivy_offline_args() -> list[str]:
    return [
        "--cache-dir",
        str(TRIVY_CACHE),
        "--skip-db-update",
        "--skip-java-db-update",
        "--offline-scan",
    ]


def _trivy_db_problem() -> str | None:
    db_meta = TRIVY_CACHE / "db" / "metadata.json"
    java_meta = TRIVY_CACHE / "java-db" / "metadata.json"
    if not db_meta.is_file():
        return f"Trivy vulnerability DB is missing; run {PREP_CMD} --db"
    if not java_meta.is_file():
        return f"Trivy Java DB is missing; run {PREP_CMD} --db"
    return None


def _trivy_db_date() -> str:
    return _cache_date(TRIVY_CACHE / "db" / "metadata.json")


def _trivy_java_db_date() -> str:
    return _cache_date(TRIVY_CACHE / "java-db" / "metadata.json")


def _cache_date(meta: Path) -> str:
    if not meta.is_file():
        return ""
    try:
        payload = json.loads(meta.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return ""
    return str(payload.get("UpdatedAt") or payload.get("updated_at") or "")


def _pinned_versions() -> dict[str, str]:
    text = (SECURITY / "tools" / "ensure_local_tools.sh").read_text(encoding="utf-8")
    versions = {"trivy": "", "semgrep": ""}
    trivy = re.search(r'^TRIVY_VERSION="([^"]+)"', text, re.M)
    semgrep = re.search(r'^SEMGREP_VERSION="([^"]+)"', text, re.M)
    if trivy:
        versions["trivy"] = trivy.group(1)
    if semgrep:
        versions["semgrep"] = semgrep.group(1)
    return versions


@dataclass
class CaseResult:
    id: str
    family: str
    status: str
    blocking: bool
    tool: str
    ci_tool: str
    detail: str


def load_catalog(path: Path = CATALOG_PATH) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def load_scanner():
    spec = importlib.util.spec_from_file_location("scan_secrets", SCANNER_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SCANNER_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["scan_secrets"] = module
    spec.loader.exec_module(module)
    return module


def _result(case: dict, status: str, detail: str) -> CaseResult:
    return CaseResult(
        id=case["id"],
        family=case["family"],
        status=status,
        blocking=bool(case["blocking"]),
        tool=str(case["local_tool"]),
        ci_tool=str(case["ci_tool"]),
        detail=detail,
    )


def _case(case_id: str, family: str, blocking: bool = True) -> dict:
    return {
        "id": case_id,
        "family": family,
        "blocking": blocking,
        "local_tool": "",
        "ci_tool": "",
    }


def assess_evidence(repo: Path, case: dict) -> CaseResult:
    problems: list[str] = []
    for item in case.get("evidence", []):
        path = repo / item["path"]
        if not path.is_file():
            problems.append(f"missing {item['path']}")
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for needle in item.get("must_contain", []):
            if needle not in text:
                problems.append(f"{item['path']} missing {needle}")
    if problems:
        return _result(case, "FAIL", "; ".join(problems))
    return _result(case, "PASS", "evidence present")


def assess_secrets(scan_root: Path) -> CaseResult:
    case = _case("SEC-SEC-01", "secrets")
    case["local_tool"] = "security/scan_secrets.py"
    case["ci_tool"] = "security/scan_secrets.py"
    scanner = load_scanner()
    policy = scanner.load_policy(POLICY_PATH)
    findings = scanner.scan_tree(scan_root, policy)
    if findings:
        return _result(case, "FAIL", scanner.format_findings(findings) or "secret findings")
    return _result(case, "PASS", "no high-confidence secret")


def resolve_semgrep(repo: Path) -> str | None:
    vendored = SECURITY / ".tools" / "venv" / "bin" / "semgrep"
    if vendored.is_file() and os_access(vendored):
        return str(vendored)
    return None


def resolve_trivy(repo: Path) -> str | None:
    vendored = SECURITY / ".tools" / "bin" / "trivy"
    if vendored.is_file() and os_access(vendored):
        return str(vendored)
    return None


def os_access(path: Path) -> bool:
    return path.stat().st_mode & 0o111 != 0


def _run(command: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.update(refresh_semgrep_env())
    return subprocess.run(
        command,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        check=False,
    )


def assess_sast(repo: Path, semgrep_bin: str | None) -> CaseResult:
    case = _case("SEC-SAST-01", "sast")
    case["local_tool"] = "semgrep"
    case["ci_tool"] = "semgrep + codeql"
    if not semgrep_bin:
        return _result(case, "FAIL", f"semgrep is not installed; run {PREP_CMD}")
    refresh_semgrep_env()
    rules = SECURITY / "semgrep" / "notaire.yml"
    fixture = SECURITY / "semgrep" / "fixtures" / "bad"
    codeql = repo / ".github" / "workflows" / "codeql.yml"
    if not codeql.is_file() or "github/codeql-action" not in codeql.read_text(encoding="utf-8"):
        return _result(case, "FAIL", "CodeQL workflow is missing")
    try:
        fixture_run = _run(
            [semgrep_bin, "scan", "--config", str(rules), "--metrics", "off", "--json", str(fixture)],
            repo,
            300,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return _result(case, "FAIL", f"fixture scan failed: {error.__class__.__name__}")
    try:
        payload = json.loads(fixture_run.stdout or "{}")
    except json.JSONDecodeError:
        return _result(case, "FAIL", "fixture scan did not return JSON")
    if not payload.get("results"):
        return _result(case, "FAIL", "fixture scan found nothing; the rules are not proving a finding")
    try:
        clean = _run(
            [
                semgrep_bin,
                "scan",
                "--config",
                str(rules),
                "--metrics",
                "off",
                "--error",
                "--quiet",
                "--exclude",
                "security/semgrep/fixtures",
                "--exclude",
                "security/.tools",
                ".",
            ],
            repo,
            600,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return _result(case, "FAIL", f"tree scan failed: {error.__class__.__name__}")
    if clean.returncode != 0:
        tail = (clean.stdout or clean.stderr or "semgrep reported a finding").strip()
        return _result(case, "FAIL", tail[-500:])
    return _result(case, "PASS", "semgrep clean; CodeQL workflow present")


def assess_sca(repo: Path, trivy_bin: str | None, profile: str = "local") -> CaseResult:
    case = _case("SEC-SCA-01", "sca")
    case["local_tool"] = "trivy"
    case["ci_tool"] = "trivy-action"
    workflow = repo / ".github" / "workflows" / "ci.yml"
    text = workflow.read_text(encoding="utf-8") if workflow.is_file() else ""
    # The product tree must run trivy-action. The standalone security repo's own
    # ci.yml only runs verify.sh; scanning that tree is still a valid local SCA.
    if repo.resolve() != SECURITY.resolve() and "aquasecurity/trivy-action" not in text:
        return _result(case, "FAIL", "ci.yml does not run trivy-action")
    if profile == "ci":
        return _result(case, "PASS", "CI runs aquasecurity/trivy-action (blocking on CRITICAL/HIGH, SR-13)")
    if not trivy_bin:
        return _result(case, "FAIL", f"trivy is not installed; run {PREP_CMD}")
    db_date = _trivy_db_date()
    try:
        completed = _run(
            [
                trivy_bin,
                "fs",
                ".",
                "--scanners",
                "vuln",
                "--ignore-unfixed",
                "--severity",
                "CRITICAL,HIGH",
                "--exit-code",
                "1",
                "--quiet",
                *_trivy_offline_args(),
                # Product tree only: ignore local tooling / agent scratch that is
                # gitignored or not shipped (stale worktrees otherwise fail SEC-SCA-01).
                "--skip-dirs",
                "security/.tools",
                "--skip-dirs",
                "reports",
                "--skip-dirs",
                ".claude/worktrees",
                "--skip-dirs",
                "local-ai",
                "--skip-dirs",
                ".opencode",
            ],
            repo,
            900,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return _result(case, "FAIL", f"trivy failed to start: {error.__class__.__name__}")
    missing = _trivy_db_problem()
    if missing:
        return _result(case, "FAIL", missing)
    date_note = f" vulnerability data UpdatedAt {db_date}" if db_date else ""
    if completed.returncode != 0:
        tail = (completed.stderr or completed.stdout or "trivy failed").strip()[-500:]
        return _result(case, "FAIL", f"{tail}{date_note}".strip())
    return _result(case, "PASS", f"trivy found no fixed CRITICAL/HIGH vulnerabilities;{date_note}".rstrip(";"))


def assess_dast(repo: Path, base_url: str | None, skip: bool, profile: str) -> CaseResult:
    case = _case("SEC-DAST-01", "dast")
    case["local_tool"] = "security/dast_baseline.py"
    case["ci_tool"] = "zap"
    workflow = repo / ".github" / "workflows" / "dast-zap.yml"
    zap_text = workflow.read_text(encoding="utf-8") if workflow.is_file() else ""
    if "zaproxy/action-baseline" not in zap_text:
        return _result(case, "FAIL", "dast-zap.yml does not run zaproxy/action-baseline")
    if profile == "ci":
        return _result(case, "PASS", "CI DAST is the ZAP baseline on a version tag and Monday (blocking allowlist, #1738, #2004)")
    if skip or not base_url:
        return _result(
            case,
            "SKIP",
            "live baseline runs in run_pipeline.sh after the stack is up",
        )
    spec = importlib.util.spec_from_file_location(
        "dast_baseline", SECURITY / "dast_baseline.py"
    )
    if spec is None or spec.loader is None:
        return _result(case, "FAIL", "dast_baseline.py is missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    failures = module.check_base(base_url)
    if failures:
        return _result(case, "FAIL", "; ".join(failures))
    return _result(case, "PASS", f"baseline passed for {base_url}")


TRIVY_SKIP_DIRS = (
    "security/.tools",
    "reports",
    ".claude/worktrees",
    "local-ai",
    ".opencode",
)


def _trivy_skip_args() -> list[str]:
    args: list[str] = []
    for directory in TRIVY_SKIP_DIRS:
        args.extend(["--skip-dirs", directory])
    return args


def _load_authn():
    spec = importlib.util.spec_from_file_location("authn_probe", SECURITY / "authn_probe.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("authn_probe.py is missing")
    module = importlib.util.module_from_spec(spec)
    sys.modules["authn_probe"] = module
    spec.loader.exec_module(module)
    return module


def _read_this_run_report(out: Path, completed: subprocess.CompletedProcess[str], label: str) -> tuple[dict | None, str | None]:
    if completed.returncode != 0:
        return None, (completed.stderr or completed.stdout or f"{label} failed").strip()[-500:]
    if not out.is_file():
        return None, f"{label} wrote no report"
    raw = out.read_text(encoding="utf-8")
    if not raw.strip():
        return None, f"{label} report is empty"
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return None, f"{label} report is not JSON"
    if not isinstance(payload, dict):
        return None, f"{label} report is not JSON"
    return payload, None


def assess_iac(repo: Path, trivy_bin: str | None) -> CaseResult:
    case = _case("SEC-IAC-01", "iac", blocking=True)
    case["local_tool"] = "trivy"
    case["ci_tool"] = "trivy"
    if not trivy_bin:
        return _result(case, "FAIL", f"trivy is not installed; run {PREP_CMD}")
    missing = _trivy_db_problem()
    if missing:
        return _result(case, "FAIL", missing)
    out = SECURITY / ".tools" / "iac.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    cache = Path(tempfile.mkdtemp(prefix="trivy-iac-"))
    try:
        completed = _run(
            [
                trivy_bin,
                "fs",
                ".",
                "--scanners",
                "misconfig",
                "--severity",
                "HIGH,CRITICAL",
                "--format",
                "json",
                "--quiet",
                "--exit-code",
                "0",
                "-o",
                str(out),
                "--cache-dir",
                str(cache),
                "--skip-db-update",
                "--skip-java-db-update",
                "--skip-check-update",
                "--offline-scan",
                *_trivy_skip_args(),
            ],
            repo,
            900,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        shutil.rmtree(cache, True)
        return _result(case, "FAIL", f"trivy misconfig failed to start: {error.__class__.__name__}")
    payload, problem = _read_this_run_report(out, completed, "trivy misconfig")
    shutil.rmtree(cache, True)
    if problem:
        return _result(case, "FAIL", problem)
    if "Results" not in payload:
        return _result(case, "FAIL", "trivy misconfig inspected no configuration file")
    counts = {"CRITICAL": 0, "HIGH": 0}
    first: list[str] = []
    for result in payload.get("Results") or []:
        target = str(result.get("Target") or "")
        for finding in result.get("Misconfigurations") or []:
            severity = str(finding.get("Severity") or "").upper()
            if severity in counts:
                counts[severity] += 1
                if len(first) < 3:
                    rule = str(finding.get("ID") or finding.get("AVDID") or "")
                    first.append(f"{target} {rule}".strip())
    detail = f"trivy misconfig HIGH={counts['HIGH']} CRITICAL={counts['CRITICAL']} (report {out})"
    if first:
        detail = f"{detail}; {'; '.join(first)}"
    if counts["HIGH"] or counts["CRITICAL"]:
        return _result(case, "FAIL", detail)
    return _result(case, "PASS", detail)


def assess_sbom(repo: Path, trivy_bin: str | None) -> CaseResult:
    case = _case("SEC-SBOM-01", "sbom")
    case["local_tool"] = "trivy"
    case["ci_tool"] = "trivy-cyclonedx"
    if not trivy_bin:
        return _result(case, "FAIL", f"trivy is not installed; run {PREP_CMD}")
    missing = _trivy_db_problem()
    if missing:
        return _result(case, "FAIL", missing)
    out = SECURITY / ".tools" / "sbom.cdx.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    try:
        completed = _run(
            [
                trivy_bin,
                "fs",
                ".",
                "--format",
                "cyclonedx",
                "--quiet",
                "-o",
                str(out),
                *_trivy_offline_args(),
                *_trivy_skip_args(),
            ],
            repo,
            900,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return _result(case, "FAIL", f"trivy sbom failed to start: {error.__class__.__name__}")
    payload, problem = _read_this_run_report(out, completed, "trivy sbom")
    if problem:
        return _result(case, "FAIL", problem)
    components = payload.get("components") or []
    if not components:
        return _result(case, "FAIL", "trivy sbom wrote no component list")
    return _result(case, "PASS", f"CycloneDX components={len(components)} sha_path={out}")


def assess_authn(repo: Path, case: dict, base_url: str | None) -> CaseResult:
    evidence = assess_evidence(repo, case)
    if evidence.status != "PASS":
        return evidence
    if not base_url:
        return _result(case, "PASS", "control files present; live probe not requested")
    try:
        probe = _load_authn()
    except RuntimeError as error:
        return _result(case, "FAIL", str(error))
    rate = os.environ.get("NOTAIRE_PROBE_RATE_MAX")
    try:
        rate_max = int(rate) if rate else None
    except ValueError:
        return _result(case, "FAIL", "NOTAIRE_PROBE_RATE_MAX is not an integer")
    try:
        checks = probe.check_api(
            base_url,
            username=os.environ.get("NOTAIRE_PROBE_USER") or None,
            password=os.environ.get("NOTAIRE_PROBE_PASSWORD") or None,
            rate_limit_max=rate_max,
            frontend_url=os.environ.get("NOTAIRE_PROBE_FRONTEND") or None,
        )
    except (OSError, TimeoutError) as error:
        return _result(case, "FAIL", f"live probe failed: {error.__class__.__name__}")
    failed = [item for item in checks if item.status == "FAIL"]
    summary = "; ".join(f"{item.id}={item.status}" for item in checks)
    if failed:
        detail = "; ".join(f"{item.id}: {item.detail}" for item in failed)
        return _result(case, "FAIL", detail[:500])
    return _result(case, "PASS", summary[:500])


def run_cases(
    repo: Path,
    *,
    profile: str,
    base_url: str | None,
    skip_dast: bool,
    semgrep_bin: str | None,
    trivy_bin: str | None,
    only: str | None = None,
) -> list[CaseResult]:
    catalog = load_catalog(SECURITY / "cases" / "catalog.yml")
    results: list[CaseResult] = []
    for case in catalog["cases"]:
        if only and case["family"] != only and case["id"] != only:
            continue
        family = case["family"]
        if family in {"threat-model", "policy"}:
            results.append(assess_evidence(repo, case))
        elif family == "secrets":
            results.append(assess_secrets(repo))
        elif family == "sast":
            results.append(assess_sast(repo, semgrep_bin))
        elif family == "sca":
            results.append(assess_sca(repo, trivy_bin, profile=profile))
        elif family == "dast":
            results.append(assess_dast(repo, base_url, skip_dast, profile))
        elif family == "iac":
            results.append(assess_iac(repo, trivy_bin))
        elif family == "sbom":
            results.append(assess_sbom(repo, trivy_bin))
        elif family == "authn":
            results.append(assess_authn(repo, case, base_url))
        else:
            results.append(_result(case, "FAIL", f"unknown family {family}"))
    return results


def write_report(results: list[CaseResult], dest: Path, profile: str) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    versions = _pinned_versions()
    payload = {
        "profile": profile,
        "use_case": "CU78",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "trivy_version": versions["trivy"],
        "semgrep_version": versions["semgrep"],
        "trivy_db_date": _trivy_db_date(),
        "trivy_java_db_date": _trivy_java_db_date(),
        "cases": [asdict(result) for result in results],
        "summary": {
            "pass": sum(1 for result in results if result.status == "PASS"),
            "fail": sum(1 for result in results if result.status == "FAIL"),
            "skip": sum(1 for result in results if result.status == "SKIP"),
        },
    }
    (dest / "report.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    rows = []
    for result in results:
        rows.append(
            "<tr>"
            f"<td>{html.escape(result.id)}</td>"
            f"<td>{html.escape(result.family)}</td>"
            f"<td class=\"{html.escape(result.status)}\">{html.escape(result.status)}</td>"
            f"<td>{html.escape(result.tool)}</td>"
            f"<td>{html.escape(result.ci_tool)}</td>"
            f"<td>{html.escape(result.detail)}</td>"
            "</tr>"
        )
    document = (
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<title>Security cases</title>"
        "<style>body{font-family:-apple-system,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem}"
        "table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #ddd;text-align:left;vertical-align:top}"
        ".PASS{color:#1a7f37;font-weight:600}.FAIL{color:#cf222e;font-weight:600}.SKIP{color:#9a6700;font-weight:600}"
        "</style></head><body>"
        f"<h1>Security cases — {html.escape(profile)}</h1>"
        f"<p>CU78 · {html.escape(payload['generated_at'])} · "
        f"pass {payload['summary']['pass']} · fail {payload['summary']['fail']} · "
        f"skip {payload['summary']['skip']}</p>"
        f"<p>Trivy {html.escape(payload['trivy_version'])} · "
        f"Semgrep {html.escape(payload['semgrep_version'])} · "
        f"vulnerability data {html.escape(payload['trivy_db_date'] or 'missing')} · "
        f"Java data {html.escape(payload['trivy_java_db_date'] or 'missing')}</p>"
        "<table><tr><th>Case</th><th>Family</th><th>Status</th><th>Local tool</th><th>CI tool</th><th>Detail</th></tr>"
        + "".join(rows)
        + "</table></body></html>\n"
    )
    (dest / "index.html").write_text(document, encoding="utf-8")


def exit_code(results: list[CaseResult]) -> int:
    return 1 if any(result.blocking and result.status == "FAIL" for result in results) else 0


def install_tools(repo: Path) -> None:
    script = SECURITY / "tools" / "ensure_local_tools.sh"
    completed = subprocess.run(["bash", str(script)], cwd=repo, check=False)
    if completed.returncode != 0:
        print(
            f"security tools are missing; run {PREP_CMD} "
            "(or bash workspace/sdlc/prepare-gate.sh)",
            file=sys.stderr,
        )
        raise SystemExit(completed.returncode)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the Notaire security case catalog")
    parser.add_argument("--profile", choices=("local", "ci"), default="local")
    parser.add_argument("--base-url", default=None)
    parser.add_argument("--skip-dast", action="store_true")
    parser.add_argument("--only", default=None, help="family or case id, for example dast")
    parser.add_argument("--report-dir", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--no-install", action="store_true")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT)
    args = parser.parse_args(argv)
    repo = args.repo.resolve()
    if args.profile == "local" and not args.no_install and args.only != "dast":
        install_tools(repo)
    semgrep_bin = resolve_semgrep(repo)
    trivy_bin = resolve_trivy(repo)
    results = run_cases(
        repo,
        profile=args.profile,
        base_url=args.base_url,
        skip_dast=args.skip_dast,
        semgrep_bin=semgrep_bin,
        trivy_bin=trivy_bin,
        only=args.only,
    )
    write_report(results, args.report_dir, args.profile)
    for result in results:
        print(f"{result.status:4} {result.id} {result.detail}")
    print(f"report: {args.report_dir / 'index.html'}")
    return exit_code(results)


if __name__ == "__main__":
    raise SystemExit(main())
