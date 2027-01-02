"""Low-impact, exact-scope web configuration assessment."""
from __future__ import annotations
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from .web_scope import load_scope, validate_target, resolve_public_addresses
from .web_findings import make_finding, summarize

class _NoRedirect(urllib.request.HTTPRedirectHandler):\n    def redirect_request(self, req, fp, code, msg, headers, newurl):\n        return None\n\nSECURITY_HEADERS = {
    "strict-transport-security": ("MEDIUM", "Use HSTS on HTTPS origins after validating all subdomains and deployment requirements."),
    "content-security-policy": ("MEDIUM", "Deploy a tested Content-Security-Policy appropriate to the application's resources."),
    "x-content-type-options": ("LOW", "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": ("LOW", "Set a Referrer-Policy appropriate to the application's privacy requirements."),
    "permissions-policy": ("INFO", "Explicitly restrict browser features the application does not need."),
}

def audit_web_target(url: str, scope_file: str, *, authorized: bool = False,
                     timeout: int = 8, max_bytes: int = 262144) -> dict:
    if not authorized:
        raise PermissionError("Explicit authorization confirmation is required.")
    scope = load_scope(scope_file)
    host, target = validate_target(url, scope)
    addresses = resolve_public_addresses(host)
    request = urllib.request.Request(target, headers={
        "User-Agent": "CodyEgy/2.0 authorized-web-assessment",
        "Accept": "text/html,application/json;q=0.9,*/*;q=0.5"
    }, method="GET")
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    findings, response_data = [], {}
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(max_bytes)
            headers = {k.lower(): v for k, v in response.headers.items()}
            response_data = {"status": response.status, "final_url": response.geturl(),
                             "content_type": headers.get("content-type", ""),
                             "sampled_bytes": len(body), "headers": headers}
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        response_data = {"status": exc.code, "final_url": exc.geturl(),
                         "content_type": headers.get("content-type", ""),
                         "sampled_bytes": 0, "headers": headers}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Bounded HTTP request failed: {exc}") from exc

    final = urlsplit(response_data["final_url"])
    if final.hostname != host:
        raise PermissionError("The target redirected to a different host; redirect was not accepted as in-scope.")
    if final.scheme != "https":
        findings.append(make_finding(title="HTTPS not used", severity="HIGH",
            category="transport_security", asset=host,
            description="The final response URL uses HTTP rather than HTTPS.",
            recommendation="Serve the application over HTTPS and redirect HTTP requests to HTTPS.",
            evidence={"final_scheme": final.scheme}, status="confirmed", confidence="high"))
    for header, (severity, recommendation) in SECURITY_HEADERS.items():
        if header not in headers:
            findings.append(make_finding(title=f"Missing {header}", severity=severity,
                category="http_security_header", asset=host,
                description=f"The sampled response did not include the {header} response header.",
                recommendation=recommendation,
                evidence={"response_status": response_data["status"], "header": header},
                status="potential", confidence="medium"))
    return {"project": scope["project"], "version": "2.0-development",
            "assessment_type": "authorized_low_impact_web_configuration",
            "target": target.split("?", 1)[0], "resolved_addresses": addresses,
            "scope": {"allowed_hosts": scope["allowed_hosts"], "active_host": host,
                      "authorization_reference": scope["authorization_reference"]},
            "response": {k: v for k, v in response_data.items() if k != "headers"},
            "findings": findings, "summary": summarize(findings),
            "limitations": [
                "This is a low-impact HTTP configuration assessment, not a full penetration test.",
                "Only the exact authorized hostname is requested; redirects to other hosts are rejected.",
                "Only a bounded response sample is read; no crawling, login attempts, exploit payloads, or data extraction occur.",
                "Missing headers are configuration observations and are not automatically exploitable vulnerabilities.",
                "Private, loopback, link-local, and other non-public resolved addresses are blocked by this initial web-audit command."
            ]}
