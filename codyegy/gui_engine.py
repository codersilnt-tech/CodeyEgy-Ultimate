"""Shared GUI adapter for the unified authorized web assessment engine."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from typing import Any

from .web_full_scan import run_web_full_scan


def run_authorized_web_assessment(url: str, report_dir: str | Path, *,
                                  authorized: bool = False,
                                  max_pages: int = 50,
                                  max_depth: int = 3,
                                  delay: float = 0.25) -> dict[str, Any]:
    """Create a one-host local scope and call the same engine used by the CLI."""
    if not authorized:
        raise PermissionError("GUI website assessment requires explicit authorization confirmation.")
    raw = str(url or "").strip()
    if not raw:
        raise ValueError("Enter a website URL.")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS website URLs are supported.")
    if not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("Enter a valid URL without embedded credentials or fragments.")
    host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    if not host or len(host) > 253:
        raise ValueError("The website hostname is invalid.")
    normalized = urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path or "/", parsed.query, ""))
    folder = Path(report_dir).expanduser()
    folder.mkdir(parents=True, exist_ok=True)
    safe_name = host.replace(":", "_")
    scope_folder = folder / ".scopes"
    scope_folder.mkdir(parents=True, exist_ok=True)
    scope_path = scope_folder / f"gui_scope_{safe_name}.json"
    scope_path.write_text(json.dumps({
        "project": "CodyEgy GUI authorized assessment",
        "allowed_hosts": [host],
        "authorization_reference": "user_confirmed_in_gui",
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return run_web_full_scan(
        normalized, str(scope_path), authorized=True,
        max_pages=max_pages, max_depth=max_depth, delay=delay,
    )
