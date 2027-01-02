"""One-command orchestrator for bounded web assessment modules."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .web_assessment import audit_web_target
from .web_crawler import crawl_web_target
from .api_spec import inventory_openapi
from .web_surface_audit import audit_web_surface
from .web_findings import summarize
from .web_review import review_web_inventory
from .core import assess_website
from .web_scope import load_scope, validate_target, resolve_public_addresses


_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_STATUS_RANK = {"false_positive": 0, "fixed": 1, "needs_review": 2,
                "potential": 3, "confirmed": 4}


def _finding_key(item: dict[str, Any]) -> tuple[str, str, str]:
    """Build a conservative cross-module key without merging different assets."""
    title = re.sub(r"[^a-z0-9]+", " ", str(item.get("title", "")).lower()).strip()
    category = str(item.get("category") or item.get("type") or "").lower()
    evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
    if "content security policy" in title or title in {"missing csp", "csp missing"}:
        category, title = "http_security_header", "missing content security policy"
    elif "permissions policy" in title:
        category, title = "http_security_header", "missing permissions policy"
    elif "cookie" in title and ("secure" in title or evidence.get("missing_attribute") == "secure"):
        category = "cookie_security"
        title = "cookie missing secure"
    asset = str(item.get("asset") or item.get("target") or "").strip().lower().rstrip("/")
    if "://" in asset:
        parsed_asset = urlsplit(asset)
        asset = (parsed_asset.hostname or "").lower().rstrip(".")
        if parsed_asset.port:
            asset += f":{parsed_asset.port}"
        asset += parsed_asset.path.rstrip("/")
    if category == "cookie_security":
        cookie_name = str(evidence.get("cookie_name") or "")
        asset = asset + "|" + cookie_name.lower()
    return category, asset, title


def _deduplicate_findings(modules: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    merged: dict[tuple[str, str, str], dict[str, Any]] = {}
    raw_count = 0
    for module_name, module in modules.items():
        if not isinstance(module, dict) or not isinstance(module.get("findings"), list):
            continue
        for source in module["findings"]:
            if not isinstance(source, dict):
                continue
            raw_count += 1
            item = dict(source)
            if not item.get("asset"):
                module_target = module.get("target")
                if not module_target and isinstance(module.get("scope"), dict):
                    module_target = module["scope"].get("active_target")
                item["asset"] = module_target or "site"
            item["source_modules"] = [module_name]
            key = _finding_key(item)
            current = merged.get(key)
            if current is None:
                item["duplicate_count"] = 1
                item["evidence_variants"] = [item.get("evidence", {})]
                merged[key] = item
                continue
            current["duplicate_count"] += 1
            if module_name not in current["source_modules"]:
                current["source_modules"].append(module_name)
            current["evidence_variants"].append(item.get("evidence", {}))
            if _SEVERITY_RANK.get(str(item.get("severity", "INFO")).upper(), 0) > _SEVERITY_RANK.get(str(current.get("severity", "INFO")).upper(), 0):
                current["severity"] = item["severity"]
            if _STATUS_RANK.get(str(item.get("status", "potential")).lower(), 0) > _STATUS_RANK.get(str(current.get("status", "potential")).lower(), 0):
                current["status"] = item["status"]
            if not current.get("description") and item.get("description"):
                current["description"] = item["description"]
            if not current.get("recommendation") and item.get("recommendation"):
                current["recommendation"] = item["recommendation"]
    return list(merged.values()), raw_count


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
    addresses = resolve_public_addresses(host)

    modules: dict[str, Any] = {}
    errors: list[dict[str, str]] = []

    def run_security_review() -> dict[str, Any]:
        inventory = modules.get("site_inventory")
        if not isinstance(inventory, dict) or inventory.get("status") == "failed":
            raise RuntimeError("Site inventory unavailable; metadata review skipped.")
        return review_web_inventory(inventory, modules.get("api_spec_inventory"))

    jobs = (
        ("network_surface", lambda: assess_website(url, authorized=True)),
        ("web_configuration", lambda: audit_web_target(url, str(scope), authorized=True)),
        ("site_inventory", lambda: crawl_web_target(
            url, str(scope), authorized=True, max_pages=max_pages,
            max_depth=max_depth, delay=delay)),
        ("api_spec_inventory", lambda: inventory_openapi(
            url, str(scope), authorized=True, delay=delay)),
        ("security_review", run_security_review),
        ("surface_checks", lambda: audit_web_surface(
            url, str(scope), authorized=True, delay=delay)),
    )
    for name, run in jobs:
        try:
            modules[name] = run()
        except Exception as exc:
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

    findings, raw_findings_count = _deduplicate_findings(modules)
    return {
        "project": "CodyEgy",
        "assessment_type": "web_full_scan",
        "target": target,
        "resolved_addresses": addresses,
        "modules": modules,
        "findings": findings,
        "summary": summarize(findings),
        "finding_quality": {
            "raw_module_findings": raw_findings_count,
            "deduplicated_findings": len(findings),
            "duplicates_collapsed": raw_findings_count - len(findings),
            "deduplication_key": "normalized category + asset + title; evidence variants retained",
        },
        "execution": {
            "modules_attempted": len(jobs),
            "modules_completed": sum(1 for value in modules.values()
                                     if value.get("status") != "failed"),
            "modules_failed": errors,
        },
        "limitations": [
            "This orchestrates DNS/CT and bounded common TCP-port inventory, HTTP/TLS configuration, same-host GET crawling, OpenAPI discovery, CORS preflight, discovery-file status checks, and sensitive-path HEAD checks.",
            "Forms are inventoried and reviewed for authentication, CSRF indicators, uploads, hidden business-rule fields, personal-data fields, and duplicate parameter names; forms are never submitted.",
            "Discovered API operations are inventoried but not invoked; authenticated authorization and business-logic checks remain separate test-account stages.",
            "This does not prove absence of vulnerabilities and does not replace authenticated role, IDOR, upload, business-logic, or manual testing.",
            "The exact hostname is validated against the scope before the legacy network inventory runs; CT names are passive candidates and are not automatically scanned.",
            "Findings from multiple modules are conservatively deduplicated; distinct assets remain separate and evidence variants are retained.",
        ],
    }
