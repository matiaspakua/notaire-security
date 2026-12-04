# AGENTS.md — notaire-security

## Authority

This repository is the **security fleet** satellite of the Notaire system. Its governing
principles and cross-repository rules live in the adopter repository:

- [notaire CONSTITUTION.md](https://github.com/matiaspakua/notaire/blob/main/CONSTITUTION.md)
- [notaire AGENTS.md](https://github.com/matiaspakua/notaire/blob/main/AGENTS.md)

Nothing in this file contradicts those documents.

## Where this fits

| Repository | Role | Consumption |
|---|---|---|
| `notaire` | Product, fleet, adopter | Root repository |
| `infrastructure` | Observability and deployment stack | Git submodule at `infra/` |
| `notaire-security` | This repository: security gates, policy-as-code, Semgrep, secret scan | Git submodule at `security/` (release pin `security-v1.0.x`) |
| `notaire-testing` | E2E, database, and performance suites | Workflow-pinned (`NOTAIRE_TESTING_ROOT`) |

## Rules

- **Tests first.** Write or update failing tests before changing production code or scripts.
- **Conventional Commits.** Use `feat:`, `fix:`, `docs:`, `chore:`, `test:`, `refactor:` prefixes.
- **Never commit to `main`.** Work on a feature/intent branch and merge via pull request.
- **Release pin.** `notaire` pins this repository by commit SHA / release tag (`security-v1.0.x`).
- **No weakening of security gates (CYBERSECURITY-PROGRAM §8).** Do not weaken Trivy, CodeQL,
  the secret scan (`scan_secrets.py`), or image-pin tests (`tests/test_image_pins_and_dependabot.py`).
- **Single adopter resolver.** All adopter detection goes through `adopter_layout.py`; never
  probe `notaire/docker-compose.yml` or `..` directly.

## Verify

Standalone (this repository alone):

```bash
bash verify.sh
```

Standalone against a sibling `notaire` checkout:

```bash
NOTAIRE_APP_ROOT=../notaire bash verify.sh
```

Submodule layout (from `notaire`):

```bash
bash security/verify.sh
```

Markdown lint:

```bash
npx --no-install markdownlint-cli2 --config .markdownlint-cli2.jsonc "*.md" "docs/**/*.md"
```

## Seams

| Seam | Purpose | Default / Fallback |
|---|---|---|
| `NOTAIRE_APP_ROOT` | Adopter (`notaire`) checkout path for standalone runs | Unset -> compose-marker parent detection, then standalone (`REPO_ROOT = SECURITY`) |
| Compose marker | Detects submodule layout when `NOTAIRE_APP_ROOT` is unset | Falls back to standalone when absent |
| `NOTAIRE_TESTING_ROOT` | Path to `notaire-testing` for testing-stack image-pin checks | `REPO_ROOT / "testing"` |
| `--repo` (`run_gates.py`) | Target repository root for SAST, SCA, and secret scan | `REPO_ROOT` from `adopter_layout.py` |
| `reports/security/latest/` | Output directory for `run_gates.py` reports | Under `REPO_ROOT` (`--report-dir` overrides) |

## What must stay in notaire (ADR-024)

| Control | Location in `notaire` | Why it stays there |
|---|---|---|
| Vulnerability policy | `notaire/SECURITY.md` | GitHub reads it from the repository root |
| Code owners | `notaire/.github/CODEOWNERS` | GitHub reads it from `.github/` |
| Dependabot config | `notaire/.github/dependabot.yml` | GitHub reads it from `.github/` |
| CodeQL, Trivy, ZAP workflows | `notaire/.github/workflows/` | Tied to product build, release tags, and schedules |
| Threat models, STRIDE, diagrams | `notaire/docs/200-architecture/206-security/` | Tied to application code |
| Application security code | `notaire/backend-api/` | Product source code |
