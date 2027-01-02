"""One-command orchestrator for the core, bounded web assessment modules."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .web_assessment import audit_web_target
from .web_crawler import crawl_web_target
from .api_spec import inventory_openapi
from .web_surface_audit import audit_web_surface
from .web_findings import summarize
from .core import assess_website
from .web_scope import load_scope, validate_target, resolve_public_addresses


def run_web_full_scan(url: str, scope_file: str, *, authorized: bool = False,
                      max_pages: int = 50, max_depth: int = 3,
                      delay: float = 0.25) -> dict[str, Any]:
    """Run HTTP/TLS configuration, same-host page inventory, and OpenAPI discovery."""
    if not authorized:
        raise PermissionError("Full web scan requires explicit authorization confirmation.")
    scope = Path(scope_file).expanduser()
    if not scope.is_file() or scope.stat().st_size > 65536:
        raise ValueError("A readable exact-host scope JSON file up to 64 KB is required.")
    if not 1 <= max_pages <= 200 or not 0 <= max_depth <= 5 or not 0.1 <= delay <= 2:
        raise ValueError("Scan bounds are outside the supported safe range.")

    # Validate the exact authorized host before invoking the legacy network inventory engine.
    host, _ = validate_target(url, load_scope(scope))
    resolve_public_addresses(host)

    modules: dict[str, Any] = {}
    errors: list[dict[str, str]] = []
    jobs = (
        ("network_surface", lambda: assess_website(url, authorized=True)),
        ("web_configuration", lambda: audit_web_target(url, str(scope), authorized=True)),
        ("site_inventory", lambda: crawl_web_target(
            url, str(scope), authorized=True, max_pages=max_pages,
            max_depth=max_depth, delay=delay)),
        ("api_spec_inventory", lambda: inventory_openapi(
            url, str(scope), authorized=True, delay=delay)),
        ("surface_checks", lambda: audit_web_surface(
            url, str(scope), authorized=True, delay=delay)),
    )
    for name, run in jobs:
        try:
            modules[name] = run()
        except Exception as exc:
            # Keep the full run useful if one bounded submodule cannot complete.
            modules[name] = {"status": "failed", "error_type": type(exc).__name__}
            errors.append({"module": name, "error": str(exc)[:300]})

    target = url
    for item in modules.values():
        if not isinstance(item, dict):
            continue
        candidate = item.get("target")
        if not candidate and isinstance(item.get("scope"), dict):
            candidate = item["scope"].get("active_target")
        if candidate:
            target = candidate
            break
    findings: list[dict] = []
    for module in modules.values():
        if isinstance(module, dict) and isinstance(module.get("findings"), list):
            findings.extend(module["findings"])
    return {
        "project": "CodyEgy",
        "assessment_type": "web_full_scan",
        "target": target,
        "modules": modules,
        "findings": findings,
        "summary": summarize(findings),
        "execution": {
            "modules_attempted": len(jobs),
            "modules_completed": sum(1 for value in modules.values()
                                     if value.get("status") != "failed"),
            "modules_failed": errors,
        },
        "limitations": [
            "This orchestrates DNS/CT and bounded common TCP-port inventory, HTTP/TLS configuration, same-host GET crawling, OpenAPI discovery, CORS preflight, discovery-file status checks, and sensitive-path HEAD checks.",
            "Forms are inventoried but not submitted; discovered API operations are inventoried but not invoked.",
            "This does not prove absence of vulnerabilities and does not replace authenticated role, IDOR, upload, business-logic, or manual testing.",
            "The exact hostname is validated against the scope before the legacy network inventory runs; CT names are passive candidates and are not automatically scanned.",
        ],
    }
