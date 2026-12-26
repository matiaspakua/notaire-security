# notaire-security

**Release pin:** `security-v1.0.4` — Notaire consumes this tag (or the matching commit SHA).

Cybersecurity fleet for [Notaire](https://github.com/matiaspakua/notaire):
gates, policy-as-code, Semgrep, secret scan, repository-protection helpers, and
Sec by Design program documentation. The 2026-12-06 cycle (plan, STRIDE model
aligned to Notaire's LikeC4 view, ASVS Level 2, findings, assessment) is under
`docs/`.

Notaire consumes this repository as a **git submodule at `security/`**. Code-tied
threat models stay in the product under `docs/200-architecture/206-security/`.
See [docs/SECURITY-FLEET-CONTRACT.md](docs/SECURITY-FLEET-CONTRACT.md).

## Layout

```text
run_gates.py          security case catalog runner
authn_probe.py        live JWT, MFA scope, role, CORS, header, and quota checks
policy/               policy-as-code
cases/                gate catalog
semgrep/              SAST rules + fixtures
scan_secrets.py       secret scan
rulesets/             protect-main desired state
docs/                 program, STRIDE model, ASVS, findings, runbooks
tests/                guards (adopter-aware via _layout)
verify.sh             module verify
```

## Verify

```bash
pip install pyyaml
bash tools/ensure_local_tools.sh
bash tools/ensure_local_tools.sh --db
bash verify.sh
```

`--db` downloads the Trivy vulnerability DB and Java DB into `.tools/trivy-cache`.
The local gates read that prepared cache only (`--skip-db-update --offline-scan`).


Against an adopter checkout (submodule layout):

```bash
python3 security/run_gates.py --profile local --skip-dast
python3 security/run_gates.py --profile local --base-url http://localhost:8080
```

## License

MIT — see [LICENSE](LICENSE).
