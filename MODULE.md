# security

**Purpose:** the security fleet's workspace: repository protection as code, the
map of every security control, and the Sec by Design program documentation.

**Verify:** `bash verify.sh` (from this repository, standalone or with `NOTAIRE_APP_ROOT=../notaire`); from `notaire`, the module manifest runs this same script at `security/verify.sh`.

## Where this fits

| Repository | Role | How Notaire consumes it |
|---|---|---|
| `notaire` | Product, fleet, adopter | Root repository |
| `infrastructure` | Observability and deployment stack | Git submodule at `infra/` |
| `notaire-security` | This repository: security gates, policy-as-code, program docs | Git submodule at `security/` (release pin `security-v1.0.x`) |
| `notaire-testing` | E2E, database, and performance suites | Workflow-pinned (`NOTAIRE_TESTING_ROOT`) |

## Contract (what other modules may rely on)

- `rulesets/protect-main.desired.json` is the desired state of the `protect-main` ruleset; `apply-protect-main-ruleset.sh` applies it and `assert-protect-main-ruleset.sh` checks it (both need an admin `gh` session).
- `enable-gh-secure.sh` reports and applies the GitHub security baseline (admin `gh` session).
- `tests/` also guards Dependabot hygiene and image pins when an adopter checkout is present.
- Required status check names (`CI`, `Frontend CI`, `Playwright E2E`, `Code Lint`, `PR Validation`) are guarded against the adopter workflow job names.
- Program docs live under `docs/` in this repository (see SECURITY-FLEET-CONTRACT).

## Where the other security controls live

They stay next to what they protect (ADR-024).

| Control | Location | Why it stays there |
|---------|----------|--------------------|
| Vulnerability policy | product `SECURITY.md` | GitHub reads it from the repository root |
| Code owners | product `.github/CODEOWNERS` | GitHub reads it from `.github/` |
| Dependabot | product `.github/dependabot.yml` | GitHub reads it from `.github/` |
| CodeQL, Trivy, DAST (ZAP) | product `.github/workflows/` | release tag, schedule, or manual dispatch |
| Threat model / STRIDE / diagrams | product `docs/200-architecture/206-security/` | tied to application code |
| Auth, input validation, SQL injection guides | same product tree | knowledge next to the code |
| Application security code | product `backend-api/.../security` | product code |

## Seams

- `NOTAIRE_APP_ROOT` (env var) or compose-marker parent detection (`adopter_layout.py`).
- Adopter `.github/workflows/*.yml` and `.claude/rules/hooks.md`, read by guards when `ADOPTER_CHECKOUT`.
- Catalog evidence paths under the adopter threat-model tree.

## Must not

- Hold product application code or copies of root GitHub security controls.

Product: [matiaspakua/notaire](https://github.com/matiaspakua/notaire). Rationale: ADR-024 / ADR-026.
