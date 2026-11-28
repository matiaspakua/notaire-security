# notaire-security

**Release pin:** `security-v1.0.0` — Notaire consumes this tag (or the matching commit SHA).

Cybersecurity fleet for [Notaire](https://github.com/matiaspakua/notaire):
gates, policy-as-code, Semgrep, secret scan, repository-protection helpers, and
Sec by Design program documentation.

Notaire consumes this repository as a **git submodule at `security/`**. Code-tied
threat models stay in the product under `docs/200-architecture/206-security/`.
See [docs/SECURITY-FLEET-CONTRACT.md](docs/SECURITY-FLEET-CONTRACT.md).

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

```bash
pip install pyyaml
bash verify.sh
```

Against an adopter checkout (submodule layout):

```bash
python3 security/run_gates.py --profile local --skip-dast
```

## License

MIT — see [LICENSE](LICENSE).
