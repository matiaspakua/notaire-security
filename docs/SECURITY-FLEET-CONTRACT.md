# Security fleet contract

This repository is the **cybersecurity fleet** workspace for Notaire (and future
adopters): policy-as-code, gate runner, Semgrep rules, secret scan, installation
isolation checks, repository-protection rulesets, and the Sec by Design program
documentation.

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
| Program / procedure docs | `docs/CYBERSECURITY-PROGRAM.md`, `docs/SECURITY-PLAN.md`, `docs/THREAT-MODEL.md` (fleet STRIDE, synced to LikeC4), `docs/ASVS-L2.md`, `docs/OWASP-TOP10.md`, `docs/FINDINGS.md`, assessment, tools, monitoring, HTTPS-TLS, incident response, secret rotation, installation-isolation checklist |
| Protect-main ruleset helpers | `rulesets/`, `apply-protect-main-ruleset.sh` |

## How Notaire consumes this product

1. Git submodule at `security/` pointing at `matiaspakua/notaire-security`.
2. CI and preflight invoke `bash security/verify.sh` and
   `python3 security/run_gates.py --profile local|ci` (paths unchanged).
3. Catalog evidence paths that point at product docs (threat models) are resolved
   against the adopter checkout (`--repo`, default: parent of the submodule when
   `docker-compose.yml` is present).

## Inputs the fleet reads from the product

- Application tree for SAST/secrets/SCA (adopter `--repo`).
- Threat-model evidence paths listed in `cases/catalog.yml`.
- Product workflow job names (ruleset / gate-surface guards) when
  `ADOPTER_CHECKOUT` is true.

## Outputs

- Local/CI gate report under `reports/security/latest/` (in the adopter).
- Module verify exit code from `bash verify.sh`.
