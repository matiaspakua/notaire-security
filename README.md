# notaire-security

**Release pin:** `security-v1.0.0` — Notaire consumes this tag (or the matching commit SHA).

Cybersecurity fleet for [Notaire](https://github.com/matiaspakua/notaire):
gates, policy-as-code, Semgrep, secret scan, repository-protection helpers, and
Sec by Design program documentation.

Notaire consumes this repository as a **git submodule at `security/`** (release pin `security-v1.0.x`). Code-tied
threat models stay in the product under `docs/200-architecture/206-security/`.
See [docs/SECURITY-FLEET-CONTRACT.md](docs/SECURITY-FLEET-CONTRACT.md).

## Where this fits

The Notaire system is split across four repositories:

| Repository | Role | How Notaire consumes it |
|---|---|---|
| `notaire` | Product, fleet, adopter | Root repository (`backend-api/`, `frontend/`, `workspace/`) |
| `infrastructure` | Observability and deployment stack | Git submodule at `infra/` |
| `notaire-security` | This repository: security gates, policy-as-code, Semgrep, secret scan | Git submodule at `security/` (release pin `security-v1.0.x`) |
| `notaire-testing` | E2E, database, and performance suites | Workflow-pinned (`NOTAIRE_TESTING_ROOT`) |

## Layout

```text
run_gates.py          security case catalog runner
policy/               policy-as-code
cases/                gate catalog
semgrep/              SAST rules + fixtures
scan_secrets.py       secret scan
rulesets/             protect-main desired state
docs/                 program + fleet contract
tests/                guards (adopter-aware via _layout)
verify.sh             module verify
```

## Verify

Standalone (this repository alone):

```bash
pip install pyyaml
bash verify.sh
```

Standalone against a sibling `notaire` checkout via `NOTAIRE_APP_ROOT`:

```bash
NOTAIRE_APP_ROOT=../notaire bash verify.sh
```

Submodule layout (from `notaire`):

```bash
bash security/verify.sh
python3 security/run_gates.py --profile local --skip-dast
```

## License

MIT — see [LICENSE](LICENSE).
