"""Re-export shim for the single adopter resolver seam (adopter_layout.py)."""

from __future__ import annotations

import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent
_SECURITY_DIR = TESTS.parent
if str(_SECURITY_DIR) not in sys.path:
    sys.path.insert(0, str(_SECURITY_DIR))

from adopter_layout import (  # noqa: E402, F401
    ADOPTER_CHECKOUT,
    NOTAIRE_APP_ROOT,
    REPO_ROOT,
    SECURITY,
    requires,
)
