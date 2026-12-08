"""Single place where the vendored engine is put on the import path.

The vendored modules in ``engine/`` use flat imports between themselves
(``from url_safety import ...``), which is how upstream claude-seo ships them.
Rewriting those imports to be package-relative would make every future merge
from upstream a conflict, so instead the directory is added to ``sys.path``
once, here, and nowhere else.

Nothing outside this module may import the vendored names directly. That keeps
the seam between "their code" and "our code" to one file, and means a vendor
upgrade is a file copy plus a test run.
"""

from __future__ import annotations

import sys
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parent.parent / "engine"

if not ENGINE_DIR.is_dir():  # pragma: no cover - misconfigured checkout
    raise RuntimeError(f"vendored engine directory not found at {ENGINE_DIR}")

if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

# Imported after the path insertion, hence the noqa.
from crawl_site import crawl_site, is_same_site_host  # noqa: E402
from fetch_page import fetch_page  # noqa: E402
from page_checks import CHECKS, SECURITY_CHECKS, run_checks  # noqa: E402
from sitemap_discovery import discover_sitemaps  # noqa: E402
from url_safety import (  # noqa: E402
    URLSafetyError,
    validate_public_url_strict,
)

__all__ = [
    "CHECKS",
    "SECURITY_CHECKS",
    "URLSafetyError",
    "crawl_site",
    "discover_sitemaps",
    "fetch_page",
    "is_same_site_host",
    "run_checks",
    "validate_public_url_strict",
]


def vendor_commit() -> str:
    """The upstream commit the engine was vendored from, for /health."""
    marker = ENGINE_DIR / "VENDOR_COMMIT"
    try:
        return marker.read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"
