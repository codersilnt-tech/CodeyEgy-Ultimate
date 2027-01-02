"""Bounded OpenAPI/Swagger discovery for authorized same-host assessments.

Only conventional specification URLs are fetched. API route templates are inventoried;
discovered operations are never called.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import ssl
import time
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlsplit
from .web_scope import load_scope, validate_target, resolve_public_addresses

SPEC_PATHS = (
    "/openapi.json", "/swagger.json", "/api/openapi.json", "/api/swagger.json",
    "/api-docs", "/api-docs.json", "/v1/openapi.json", "/api/v1/openapi.json",
    "/.well-known/openapi.json", "/docs/openapi.json",
    "/swagger/v1/swagger.json", "/swagger/v2/swagger.json",
    "/v2/api-docs", "/v3/api-docs",
)
METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def inventory_openapi(url: str, scope_file: str, *, authorized: bool = False,
                      timeout: int = 8, max_bytes: int = 524288,
                      delay: float = 0.25, max_routes: int = 500) -> dict:
    """Fetch bounded conventional spec paths and inventory documented operations."""
    if not authorized:
        raise PermissionError("Explicit authorization confirmation is required.")
    if not 1 <= timeout <= 30:
        raise ValueError("timeout must be between 1 and 30 seconds.")
    if not 1024 <= max_bytes <= 1048576:
        raise ValueError("max_bytes must be between 1 KiB and 1 MiB.")
    if not 0 <= delay <= 5:
        raise ValueError("delay must be between 0 and 5 seconds.")
    if not 1 <= max_routes <= 2000:
        raise ValueError("max_routes must be between 1 and 2000.")
    scope = load_scope(scope_file)
    host, start_url = validate_target(url, scope)
    addresses = resolve_public_addresses(host)
    parsed_start = urlsplit(start_url)
    origin = f"{parsed_start.scheme}://{parsed_start.netloc}"
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    checked, specifications, operations = [], [], []
    for index, path in enumerate(SPEC_PATHS):
        candidate = urljoin(origin + "/", path.lstrip("/"))
        parsed = urlsplit(candidate)
        if parsed.hostname != host or parsed.scheme not in {"http", "https"}:
            continue
        if index and delay:
            time.sleep(delay)
        request = urllib.request.Request(candidate, headers={
            "User-Agent": "CodyEgy/3.0 authorized-api-inventory",
            "Accept": "application/json"}, method="GET")
        try:
            response = opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            record = {"url": candidate, "status": exc.code, "found": False}
            location = exc.headers.get("Location") if exc.headers else None
            if location:
                destination = urlsplit(urljoin(candidate, location))
                record.update({
                    "redirect_location": location[:500],
                    "redirect_target_scheme": destination.scheme,
                    "redirect_target_host": (destination.hostname or "").lower().rstrip("."),
                })
            checked.append(record)
            continue
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            checked.append({"url": candidate, "error": type(exc).__name__, "found": False})
            continue
        with response:
            status = getattr(response, "status", getattr(response, "code", 0))
            content_type = response.headers.get("Content-Type", "")
            body = response.read(max_bytes + 1)
        truncated = len(body) > max_bytes
        body = body[:max_bytes]
        record = {"url": candidate, "status": status, "content_type": content_type,
                  "sampled_bytes": len(body), "truncated_at_limit": truncated, "found": False}
        checked.append(record)
        if status < 200 or status >= 300 or truncated:
            continue
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(document, dict) or not isinstance(document.get("paths"), dict):
            continue
        record["found"] = True
        specifications.append({"url": candidate,
            "openapi_version": str(document.get("openapi", ""))[:40],
            "swagger_version": str(document.get("swagger", ""))[:40]})
        for route, details in document["paths"].items():
            if not isinstance(route, str) or not route.startswith("/") or not isinstance(details, dict):
                continue
            for method, operation in details.items():
                method = str(method).lower()
                if method not in METHODS or not isinstance(operation, dict):
                    continue
                operations.append({"path": route[:256], "method": method.upper(),
                                   "operation_id_present": bool(operation.get("operationId"))})
                if len(operations) >= max_routes:
                    break
            if len(operations) >= max_routes:
                break
        if len(operations) >= max_routes:
            break
    return {
        "assessment_type": "authorized_openapi_inventory",
        "target": start_url, "resolved_addresses": addresses,
        "scope": {"allowed_hosts": scope["allowed_hosts"], "active_host": host,
                  "authorization_reference": scope["authorization_reference"]},
        "specifications_checked": checked, "specifications_found": specifications,
        "operations_discovered": len(operations), "operations": operations,
        "findings": ([{"title": "OpenAPI/Swagger specification exposed", "severity": "INFO",
            "category": "api_documentation_inventory", "status": "needs_review",
            "confidence": "high",
            "description": "A same-host API specification was accessible. Exposure is not by itself proof of a vulnerability.",
            "recommendation": "Review whether the specification is intended to be public and verify documented operations enforce server-side authentication and authorization.",
            "evidence": {"specification_count": len(specifications),
                         "operation_count": len(operations)}}] if specifications else []),
        "limitations": [
            "Only a fixed set of conventional same-host JSON specification paths is checked.",
            "YAML specifications, authenticated documentation, custom paths, and remote references are not fetched.",
            "Documented API operations are inventoried only; no API route is invoked.",
            "Responses are size-bounded; truncated specifications are not parsed.",
            "No credentials, request bodies, secrets, or arbitrary specification extensions are copied into the report.",
            "This inventory does not validate BOLA/IDOR, mass assignment, rate limits, or other API vulnerabilities."]}

def main() -> None:
    parser = argparse.ArgumentParser(description="CodyEgy authorized OpenAPI/Swagger inventory")
    parser.add_argument("url")
    parser.add_argument("--scope-file", required=True)
    parser.add_argument("--authorized", action="store_true")
    parser.add_argument("--timeout", type=int, default=8)
    parser.add_argument("--max-bytes", type=int, default=524288)
    parser.add_argument("--delay", type=float, default=0.25)
    parser.add_argument("--max-routes", type=int, default=500)
    parser.add_argument("--output")
    args = parser.parse_args()
    data = inventory_openapi(args.url, args.scope_file, authorized=args.authorized,
        timeout=args.timeout, max_bytes=args.max_bytes, delay=args.delay, max_routes=args.max_routes)
    rendered = json.dumps(data, indent=2, ensure_ascii=False)
    if args.output:
        destination = Path(args.output)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(rendered + "\n", encoding="utf-8")
        print(f"[+] Report: {destination}")
    else:
        print(rendered)

if __name__ == "__main__":
    main()
