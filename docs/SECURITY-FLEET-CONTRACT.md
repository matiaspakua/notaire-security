# Security fleet contract

This repository is the **cybersecurity fleet** workspace for Notaire (and future
adopters): policy-as-code, gate runner, Semgrep rules, secret scan, installation
isolation checks, repository-protection rulesets, and the Sec by Design program
documentation.

## Where this fits

| Repository | Role | How Notaire consumes it |
|---|---|---|
| `notaire` | Product, fleet, adopter | Root repository |
| `infrastructure` | Observability and deployment stack | Git submodule at `infra/` |
| `notaire-security` | This repository: security gates, policy-as-code, Semgrep, secret scan | Git submodule at `security/` (release pin `security-v1.0.x`) |
| `notaire-testing` | E2E, database, and performance suites | Workflow-pinned (`NOTAIRE_TESTING_ROOT`) |

## What the product must keep

| Asset | Where (Notaire) | Why |
|-------|-----------------|-----|
| Threat models, STRIDE/LINDDUN register, diagrams | `docs/200-architecture/206-security/` | Tied to application code and architecture |
| Auth / SQLi / input / OWASP guides, ROLE-TEMPLATE | same tree | Product knowledge next to the code |
| `SECURITY.md`, CODEOWNERS, Dependabot, CodeQL, Trivy, DAST workflows | repository root / `.github/` | GitHub reads them from the product repo (ADR-024) |

## What this fleet owns

| Asset | Path here |
|-------|-----------|
| Gate runner and case catalog | `run_gates.py`, `cases/catalog.yml` |
| Policy as code | `policy/security-policy.yml` |
| Semgrep rules + fixtures | `semgrep/` |
| Secret scan | `scan_secrets.py` |
| Program / procedure docs | `docs/CYBERSECURITY-PROGRAM.md`, assessment, tools, monitoring, HTTPS-TLS runbook, installation-isolation checklist |
| Protect-main ruleset helpers | `rulesets/`, `apply-protect-main-ruleset.sh` |

## How Notaire consumes this product

1. Git submodule at `security/` pointing at `matiaspakua/notaire-security` (release pin `security-v1.0.x`).
2. CI and preflight invoke `verify.sh` (`security/verify.sh` in the adopter) and
   `run_gates.py --profile local|ci` (`security/run_gates.py` in the adopter).
3. Catalog evidence paths that point at product docs (threat models) are resolved
   against the adopter checkout via `adopter_layout.py` (`NOTAIRE_APP_ROOT`, or parent
   directory when `docker-compose.yml` / `docker-compose.prod.yml` is present).

## Seams

| Seam | Purpose | Default / Fallback |
|---|---|---|
| `NOTAIRE_APP_ROOT` | Path to the adopter (`notaire`) checkout when running standalone | Unset -> compose-marker parent detection, then standalone (`REPO_ROOT = SECURITY`) |
| Compose marker (`docker-compose.yml` / `docker-compose.prod.yml`) | Detects submodule layout when `NOTAIRE_APP_ROOT` is unset | Falls back to standalone when absent |
| `NOTAIRE_TESTING_ROOT` | Path to `notaire-testing` for testing-stack image-pin checks | `REPO_ROOT / "testing"` |
| `--repo` (`run_gates.py`) | Target repository root for SAST, SCA, and secret scan | `REPO_ROOT` from `adopter_layout.py` |
| `reports/security/latest/` | Output directory for `run_gates.py` (`report.json`, `index.html`) | Under `REPO_ROOT` (`--report-dir` overrides) |

## Inputs the fleet reads from the product

- Application tree for SAST/secrets/SCA (adopter `--repo`).
- Threat-model evidence paths listed in `cases/catalog.yml`.
- Product workflow job names (ruleset / gate-surface guards) when
  `ADOPTER_CHECKOUT` is true.

## Outputs

- Local/CI gate report under `reports/security/latest/` (in the adopter).
- Module verify exit code from `bash verify.sh`.
