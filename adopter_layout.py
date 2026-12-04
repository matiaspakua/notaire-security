"""Single adopter resolver seam for notaire-security (standalone or submodule).

Resolution order:
1. NOTAIRE_APP_ROOT environment variable (must be an existing directory).
2. Parent directory when it holds docker-compose.yml or docker-compose.prod.yml.
3. Standalone: REPO_ROOT = SECURITY.
"""

from __future__ import annotations

import os
import unittest
from pathlib import Path

SECURITY = Path(__file__).resolve().parent
_PARENT = SECURITY.parent


def _resolve_repo_root() -> tuple[Path, Path | None]:
    raw = os.environ.get("NOTAIRE_APP_ROOT", "").strip()
    if raw:
        candidate = Path(raw).expanduser().resolve()
        if not candidate.is_dir():
            raise RuntimeError(
                f"NOTAIRE_APP_ROOT does not point to an existing directory: {raw}"
            )
        return candidate, candidate
    if (
        (_PARENT / "docker-compose.yml").exists()
        or (_PARENT / "docker-compose.prod.yml").exists()
    ):
        return _PARENT, None
    return SECURITY, None


REPO_ROOT, NOTAIRE_APP_ROOT = _resolve_repo_root()
ADOPTER_CHECKOUT = REPO_ROOT != SECURITY


def requires(*relative_paths: str):
    """Return a unittest.skipUnless decorator requiring adopter paths."""
    if not ADOPTER_CHECKOUT:
        detail = f": {', '.join(relative_paths)}" if relative_paths else ""
        return unittest.skipUnless(
            False,
            f"adopter product tree required (run as security/ submodule or set NOTAIRE_APP_ROOT){detail}",
        )
    missing = [rel for rel in relative_paths if not (REPO_ROOT / rel).exists()]
    if missing:
        hint = (
            "initialise the infra/ submodule or set NOTAIRE_APP_ROOT"
            if any(rel == "infra" or rel.startswith("infra/") for rel in missing)
            else "check adopter checkout or set NOTAIRE_APP_ROOT"
        )
        return unittest.skipUnless(
            False,
            f"needs notaire's {', '.join(missing)} ({hint})",
        )
    return unittest.skipUnless(True, "")
