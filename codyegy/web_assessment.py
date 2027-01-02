"""Low-impact, exact-scope web configuration assessment."""
from __future__ import annotations

import ssl
import socket
from datetime import datetime, timezone
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .web_scope import load_scope, validate_target, resolve_public_addresses
from .web_findings import make_finding, summarize


def _tls_details(host: str, addresses: list[str], timeout: int) -> dict:
    """Inspect the verified TLS peer using an approved public IP."""
    if not addresses:
        raise RuntimeError("No approved public address is available for TLS inspection.")
    context = ssl.create_default_context()
    with socket.create_connection((addresses[0], 443), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as conn:
            cert = conn.getpeercert()
            not_after = cert.get("notAfter")
            expires_at = ssl.cert_time_to_seconds(not_after) if not_after else None
            days_remaining = (int((expires_at - datetime.now(timezone.utc).timestamp()) // 86400)
                              if expires_at is not None else None)
            issuer = ", ".join(f"{key}={value}" for group in cert.get("issuer", ())
                               for key, value in group)
            sans = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]
            cipher = conn.cipher()
            return {"verified": True, "tls_version": conn.version(),
                    "cipher": cipher[0] if cipher else None,
                    "cipher_bits": cipher[2] if cipher else None, "issuer": issuer,
                    "not_before": cert.get("notBefore"), "not_after": not_after,
                    "days_until_expiry": days_remaining, "dns_san_count": len(sans),
                    "hostname": host, "connected_ip": addresses[0]}


def _tls_findings(host: str, details: dict) -> list[dict]:
    remaining = details.get("days_until_expiry")
    if remaining is None or remaining > 30:
        return []
    expired = remaining < 0
    return [make_finding(
        title="TLS certificate expired" if expired else "TLS certificate expires soon",
        severity="HIGH" if expired else "MEDIUM", category="tls_certificate", asset=host,
        description=("The verified TLS certificate is expired." if expired else
                     f"The verified TLS certificate expires in {remaining} day(s)."),
        recommendation="Renew the certificate before expiry and verify automated renewal and deployment.",
        evidence={"days_until_expiry": remaining, "not_after": details.get("not_after")},
        status="confirmed", confidence="high")]

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

SECURITY_HEADERS = {
    "strict-transport-security": ("MEDIUM", "Use HSTS on HTTPS origins after validating all subdomains and deployment requirements."),
    "content-security-policy": ("MEDIUM", "Deploy a tested Content-Security-Policy appropriate to the application's resources."),
    "x-content-type-options": ("LOW", "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": ("LOW", "Set a Referrer-Policy appropriate to the application's privacy requirements."),
    "permissions-policy": ("INFO", "Explicitly restrict browser features the application does not need."),
}

def _cookie_findings(host: str, set_cookie_values: list[str]) -> list[dict]:
    findings = []
    for index, raw in enumerate(set_cookie_values, 1):
        parts = [part.strip() for part in raw.split(";")]
        name = parts[0].split("=", 1)[0].strip() if parts else f"cookie-{index}"
        attributes = {part.split("=", 1)[0].strip().lower() for part in parts[1:] if part}
        for attribute, severity, recommendation in (
            ("secure", "MEDIUM", "Set the Secure attribute so the cookie is sent only over HTTPS."),
            ("httponly", "LOW", "Set HttpOnly when client-side JavaScript does not need to read this cookie."),
            ("samesite", "LOW", "Set an appropriate SameSite policy, considering legitimate cross-site flows."),
        ):
            if attribute not in attributes:
                findings.append(make_finding(
                    title=f"Cookie missing {attribute.title()} attribute",
                    severity=severity, category="cookie_security", asset=host,
                    description=f"The response sets cookie '{name}' without the {attribute.title()} attribute.",
                    recommendation=recommendation,
                    evidence={"cookie_name": name, "missing_attribute": attribute},
                    status="potential", confidence="medium"))
    return findings

def _csp_findings(host: str, csp: str) -> list[dict]:
    if not csp:
        return []
    directives = {}
    for segment in csp.split(";"):
        tokens = segment.strip().split()
        if tokens:
            directives[tokens[0].lower()] = [token.lower() for token in tokens[1:]]
    findings = []
    if "'unsafe-inline'" in directives.get("script-src", []) or "'unsafe-inline'" in directives.get("default-src", []):
        findings.append(make_finding(
            title="CSP permits unsafe inline scripts", severity="MEDIUM",
            category="content_security_policy", asset=host,
            description="The Content-Security-Policy includes 'unsafe-inline' in script-src or default-src.",
            recommendation="Prefer nonces or hashes for required inline scripts and remove unsafe-inline where feasible.",
            evidence={"directive": "script-src/default-src", "value": "'unsafe-inline'"},
            status="potential", confidence="medium"))
    if "'unsafe-eval'" in directives.get("script-src", []) or "'unsafe-eval'" in directives.get("default-src", []):
        findings.append(make_finding(
            title="CSP permits unsafe eval", severity="LOW",
            category="content_security_policy", asset=host,
            description="The Content-Security-Policy permits JavaScript eval-like execution.",
            recommendation="Remove 'unsafe-eval' and refactor dependent code where feasible.",
            evidence={"directive": "script-src/default-src", "value": "'unsafe-eval'"},
            status="potential", confidence="medium"))
    return findings

def audit_web_target(url: str, scope_file: str, *, authorized: bool = False,
                     timeout: int = 8, max_bytes: int = 262144) -> dict:
    if not authorized:
        raise PermissionError("Explicit authorization confirmation is required.")
    if not 1 <= timeout <= 30:
        raise ValueError("timeout must be between 1 and 30 seconds.")
    if not 1024 <= max_bytes <= 1048576:
        raise ValueError("max_bytes must be between 1 KiB and 1 MiB.")

    scope = load_scope(scope_file)
    host, target = validate_target(url, scope)
    addresses = resolve_public_addresses(host)
    request = urllib.request.Request(target, headers={
        "User-Agent": "CodyEgy/2.1 authorized-web-assessment",
        "Accept": "text/html,application/json;q=0.9,*/*;q=0.5"
    }, method="GET")
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    findings, response_data = [], {}

    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(max_bytes)
            header_items = list(response.headers.items())
            headers = {key.lower(): value for key, value in header_items}
            set_cookies = (response.headers.get_all("Set-Cookie", [])
                           if hasattr(response.headers, "get_all") else
                           [value for key, value in header_items if key.lower() == "set-cookie"])
            response_data = {"status": response.status, "final_url": response.geturl(),
                             "content_type": headers.get("content-type", ""),
                             "sampled_bytes": len(body), "headers": headers}
    except urllib.error.HTTPError as exc:
        header_items = list(exc.headers.items()) if exc.headers else []
        headers = {key.lower(): value for key, value in header_items}
        set_cookies = ((exc.headers.get_all("Set-Cookie", [])
                        if hasattr(exc.headers, "get_all") else
                        [value for key, value in header_items if key.lower() == "set-cookie"])
                       if exc.headers else [])
        response_data = {"status": exc.code, "final_url": exc.geturl(),
                         "content_type": headers.get("content-type", ""),
                         "sampled_bytes": 0, "headers": headers}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Bounded HTTP request failed: {exc}") from exc

    final = urlsplit(response_data["final_url"])
    if (final.hostname or "").lower().rstrip(".") != host:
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

    tls_data = None\n    if final.scheme == "https":\n        try:\n            tls_data = _tls_details(host, addresses, timeout)\n            findings.extend(_tls_findings(host, tls_data))\n        except (ssl.SSLError, OSError, ValueError) as exc:\n            findings.append(make_finding(\n                title="TLS certificate or handshake verification failed", severity="HIGH",\n                category="tls_certificate", asset=host,\n                description="A verified TLS session could not be established for certificate inspection.",\n                recommendation="Inspect certificate validity, hostname coverage, trust chain, and TLS configuration.",\n                evidence={"error_type": type(exc).__name__},\n                status="needs_review", confidence="medium"))\n\n    tls_data = None
    if final.scheme == "https":
        try:
            tls_data = _tls_details(host, addresses, timeout)
            findings.extend(_tls_findings(host, tls_data))
        except (ssl.SSLError, OSError, ValueError) as exc:
            findings.append(make_finding(
                title="TLS certificate or handshake verification failed", severity="HIGH",
                category="tls_certificate", asset=host,
                description="A verified TLS session could not be established for certificate inspection.",
                recommendation="Inspect certificate validity, hostname coverage, trust chain, and TLS configuration.",
                evidence={"error_type": type(exc).__name__},
                status="needs_review", confidence="medium"))

    findings.extend(_cookie_findings(host, set_cookies))
    findings.extend(_csp_findings(host, headers.get("content-security-policy", "")))

    return {"project": scope["project"], "version": "2.1-development",
            "assessment_type": "authorized_low_impact_web_configuration",
            "target": target.split("?", 1)[0], "resolved_addresses": addresses,
            "scope": {"allowed_hosts": scope["allowed_hosts"], "active_host": host,
                      "authorization_reference": scope["authorization_reference"]},
            "response": {key: value for key, value in response_data.items() if key != "headers"},
            "tls": tls_data,\n            "tls": tls_data,
            "findings": findings, "summary": summarize(findings),
            "limitations": [
                "This is a low-impact HTTP configuration assessment, not a full penetration test.",
                "Only the exact authorized hostname is requested; redirects to other hosts are rejected.",
                "Only a bounded response sample is read; no crawling, login attempts, exploit payloads, or data extraction occur.",
                "Missing headers, cookie attributes, and CSP directives are configuration observations, not proof of exploitability.",
                "Private, loopback, link-local, and other non-public addresses returned during the preflight DNS lookup are blocked.",
                "DNS is resolved before urllib opens the connection; this version does not pin the HTTP socket to the preflight IP, so it is not a complete DNS-rebinding/SSRF defense."
            ]}
