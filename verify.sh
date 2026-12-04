#!/usr/bin/env bash
# Verifies this security product (standalone or as a git submodule at security/).
set -euo pipefail
SEC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SEC"

mode="$(python3 -c 'import adopter_layout as al; print("adopter: " + str(al.REPO_ROOT) if al.ADOPTER_CHECKOUT else "standalone")')"
echo "notaire-security verify ($mode)"

find . -path './.tools' -prune -o -type f -name '*.sh' -exec bash -n {} +
python3 -m unittest discover -s tests -p 'test_*.py'
python3 scan_secrets.py
