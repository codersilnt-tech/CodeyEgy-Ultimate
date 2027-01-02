"""Bounded same-host surface checks: CORS, standard discovery files and sensitive paths."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

from .web_scope import load_scope, validate_target, resolve_public_addresses
from .web_findings import make_finding, summarize

SENSITIVE_PATHS = (
    "/.env", "/.git/config", "/.DS_Store", "/backup.zip", "/backup.tar.gz",
    "/db.sql", "/dump.sql", "/phpinfo.php", "/server-status", "/actuator",
    "/actuator/health", "/debug", "/admin", "/wp-config.php",
    "/swagger-ui/", "/api-docs", "/graphql", "/.well-known/security.txt",
)
DISCOVERY_PATHS = (
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def audit_web_surface(url: str, scope_file: str, *, authorized: bool = False,
                      timeout: int = 6, delay: float = 0.2) -> dict:
    if not authorized:
        raise PermissionError("Surface audit requires explicit authorization confirmation.")
    if not 1 <= timeout <= 15 or not 0.1 <= delay <= 2:
        raise ValueError("Timeout or delay is outside supported bounds.")
    scope = load_scope(scope_file)
    host, target = validate_target(url, scope)
    addresses = resolve_public_addresses(host)
    parsed = urlsplit(target)
    origin = urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    observations: list[dict] = []
    findings: list[dict] = []

    def record_redirect(path: str, status: int, headers: dict[str, str]) -> None:
        location = headers.get("location")
        if not location or status not in {301, 302, 303, 307, 308}:
            return
        destination = urlsplit(urljoin(origin + "/", location))
        observations.append({
            "kind": "redirect", "path": path, "status": status,
            "location": location[:500], "destination_scheme": destination.scheme,
            "destination_host": (destination.hostname or "").lower().rstrip("."),
        })
        if parsed.scheme == "https" and destination.scheme.lower() == "http":
            findings.append(make_finding(
                title="HTTPS endpoint redirects to HTTP",
                severity="MEDIUM", category="transport_security",
                asset=origin + path,
                description="An HTTPS request returned a redirect whose Location uses unencrypted HTTP. The redirect was recorded but not followed.",
                recommendation="Keep redirects on HTTPS, configure the canonical HTTPS base URL, and verify proxy/load-balancer forwarded-protocol handling.",
                evidence={"path": path, "status": status,
                          "location": location[:500],
                          "destination_host": (destination.hostname or "").lower().rstrip(".")},
                status="potential", confidence="medium"))

    def send(path: str, method: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str]]:
        endpoint = origin + path
        request = urllib.request.Request(
            endpoint, headers={"User-Agent": "CodyEgy/authorized-surface-audit",
                               "Accept": "*/*", **(headers or {})}, method=method)
        try:
            response = opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            final = urlsplit(response.geturl())
            if (final.hostname or "").lower().rstrip(".") != host:
                raise PermissionError("A redirect attempted to leave the exact authorized host.")
            selected = {key.lower(): value[:500] for key, value in response.headers.items()
                        if key.lower() in {"content-type", "allow", "access-control-allow-origin",
                                           "access-control-allow-credentials", "access-control-allow-methods",
                                           "access-control-allow-headers", "location"}}
            return int(response.status), selected

    for path in DISCOVERY_PATHS:
        try:
            status, headers = send(path, "GET")
            observations.append({"kind": "discovery_file", "path": path,
                                 "status": status, "headers": headers})
            record_redirect(path, status, headers)
        except Exception as exc:
            observations.append({"kind": "discovery_file", "path": path,
                                 "status": "error", "error_type": type(exc).__name__})
        time.sleep(delay)

    # Use an unowned reserved test origin to detect wildcard or reflected CORS policy.
    probe_origin = "https://codyegy.invalid"
    try:
        status, headers = send("/", "OPTIONS", {
            "Origin": probe_origin,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "content-type",
        })
        allow_origin = headers.get("access-control-allow-origin", "")
        allow_credentials = headers.get("access-control-allow-credentials", "").lower()
        observations.append({"kind": "cors_preflight", "status": status,
                             "allow_origin": allow_origin or None,
                             "allow_credentials": allow_credentials == "true",
                             "response_eligible": 200 <= status < 300})
        record_redirect("/", status, headers)
        if 200 <= status < 300 and allow_origin == "*" and allow_credentials == "true":
            findings.append(make_finding(
                title="CORS wildcard origin and credentials policy needs review",
                severity="LOW", category="cors", asset=host,
                description="The OPTIONS response advertises wildcard origin together with credential support. Browsers reject credentialed CORS responses using a wildcard origin, so this combination is not proof of credentialed cross-origin data access.",
                recommendation="Use an explicit trusted-origin allowlist when cross-origin credentials are required, and verify the actual browser response on protected routes.",
                evidence={"allow_origin": allow_origin, "allow_credentials": True},
                status="needs_review", confidence="high"))
        elif 200 <= status < 300 and allow_origin == probe_origin and allow_credentials == "true":
            findings.append(make_finding(
                title="CORS appears to reflect an arbitrary Origin with credentials",
                severity="HIGH", category="cors", asset=host,
                description="The preflight response echoed a reserved untrusted Origin and allowed credentials.",
                recommendation="Validate Origin against a strict allowlist and reject untrusted origins.",
                evidence={"allow_origin": allow_origin, "allow_credentials": True},
                status="needs_review", confidence="high"))
        elif 200 <= status < 300 and allow_origin == "*":
            findings.append(make_finding(
                title="CORS allows any origin",
                severity="LOW", category="cors", asset=host,
                description="The preflight response allows any origin; impact depends on exposed resources and credential policy.",
                recommendation="Restrict cross-origin access to the origins required by the application.",
                evidence={"allow_origin": allow_origin, "allow_credentials": allow_credentials == "true"},
                status="needs_review", confidence="medium"))
    except Exception as exc:
        observations.append({"kind": "cors_preflight", "status": "error",
                             "error_type": type(exc).__name__})
    time.sleep(delay)

    for path in SENSITIVE_PATHS:
        try:
            status, headers = send(path, "HEAD")
            observations.append({"kind": "sensitive_path", "path": path,
                                 "status": status, "headers": headers})
            record_redirect(path, status, headers)
            if status in {200, 206} and path in {
                "/.env", "/.git/config", "/backup.zip", "/backup.tar.gz",
                "/db.sql", "/dump.sql", "/wp-config.php",
            }:
                findings.append(make_finding(
                    title="Potentially sensitive file path is accessible",
                    severity="HIGH", category="exposed_file", asset=host + path,
                    description=f"HEAD returned HTTP {status} for a path commonly used for sensitive files. HEAD status alone does not confirm file contents.",
                    recommendation="Verify the resource without downloading sensitive content, remove public access, and inspect deployment artifacts and server routing.",
                    evidence={"path": path, "status": status, "headers": headers},
                    status="needs_review", confidence="medium"))
        except Exception as exc:
            observations.append({"kind": "sensitive_path", "path": path,
                                 "status": "error", "error_type": type(exc).__name__})
        time.sleep(delay)

    return {
        "project": scope["project"], "assessment_type": "authorized_web_surface",
        "target": target.split("?", 1)[0], "resolved_addresses": addresses,
        "observations": observations, "findings": findings,
        "summary": summarize(findings),
        "limitations": [
            "Discovery files are status-checked only; their contents are not retained.",
            "Sensitive paths use HEAD only and do not download file contents; status 200 is a lead, not proof of disclosure.",
            "CORS is tested with one reserved untrusted Origin and OPTIONS; browser behavior and application routes require further validation.",
            "Only the exact hostname is tested; redirects to other hosts are rejected.",
        ],
    }
