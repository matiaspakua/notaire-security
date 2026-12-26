#!/usr/bin/env bash
# Verifies this security product (standalone or as a git submodule at security/).
set -euo pipefail
SEC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SEC"

bash -n apply-protect-main-ruleset.sh
bash -n assert-protect-main-ruleset.sh
python3 tests/test_security_standalone.py
python3 tests/test_protect_main_ruleset.py
python3 tests/test_dependabot_hygiene.py
python3 tests/test_image_pins_and_dependabot.py
python3 tests/test_security_policy.py
python3 tests/test_security_cases.py
python3 tests/test_ensure_local_tools.py
python3 tests/test_semgrep_closed_in.py
python3 tests/test_security_gate_surface.py
python3 tests/test_installation_isolation.py
python3 tests/test_assessment_currency.py
python3 tests/test_authn_probe.py
python3 tests/test_cycle_docs.py
python3 scan_secrets.py
