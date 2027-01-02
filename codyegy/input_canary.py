"""Bounded GET-only input canaries for reflection and database error review.

Only an inert marker and a single-quote syntax canary are sent. No executable
script, SQL statement, data extraction, or state-changing request is used.
"""
from __future__ import annotations

import hashlib
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

from .web_scope import load_scope, resolve_public_addresses, validate_target
from .web_findings import make_finding, summarize


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


SQL_ERROR_SIGNATURES = (
    ("sqlstate", "SQLSTATE error signature"),
    ("syntax error at or near", "PostgreSQL syntax error signature"),
    ("you have an error in your sql syntax", "MySQL syntax error signature"),
    ("sqlite_error", "SQLite error signature"),
    ("ora-01756", "Oracle quoted-string error signature"),
    ("unterminated quoted string", "Database quoted-string error signature"),
)


def probe_get_parameters(url: str, scope_file: str | Path, parameters: list[str], *,
                         authorized: bool = False, timeout: int = 8,
                         delay: float = 0.5, max_bytes: int = 65536) -> dict[str, Any]:
    if not authorized:
        raise PermissionError("Input canary checks require explicit authorization confirmation.")
    if not 1 <= timeout <= 20 or not 0.25 <= delay <= 2 or not 1024 <= max_bytes <= 131072:
        raise ValueError("Probe timeout, delay, or response-size limit is outside safe bounds.")
    if not isinstance(parameters, list) or not 1 <= len(parameters) <= 10:
        raise ValueError("Provide between 1 and 10 explicit query parameter names.")
    if any(not isinstance(name, str) or not name or len(name) > 80 or
           not name.replace("_", "").replace("-", "").isalnum() for name in parameters):
        raise ValueError("Parameter names may contain only letters, digits, underscores, and hyphens.")
    host, target = validate_target(url, load_scope(scope_file))
    parsed = urlsplit(target)
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError("Probe URL must not contain query strings, fragments, or credentials.")
    addresses = resolve_public_addresses(host)
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    seed = hashlib.sha256(target.encode("utf-8")).hexdigest()[:10].upper()
    results = []
    findings = []
    for parameter in dict.fromkeys(parameters):
        for kind, value in (("reflection_marker", f"CODYEGY_REFLECT_{seed}_{parameter}"),
                            ("quote_canary", f"CODYEGY_INPUT_{seed}_{parameter}'")):
            query = urlencode({parameter: value})
            probe_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", query, ""))
            request = urllib.request.Request(probe_url, headers={
                "User-Agent": "CodyEgy/authorized-input-canary",
                "Accept": "text/html,application/json,text/plain;q=0.9,*/*;q=0.1"
            }, method="GET")
            try:
                response = opener.open(request, timeout=timeout)
            except urllib.error.HTTPError as exc:
                response = exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                results.append({"parameter": parameter, "probe": kind,
                                "status": None, "error": type(exc).__name__})
                time.sleep(delay)
                continue
            with response:
                status = int(getattr(response, "status", getattr(response, "code", 0)))
                content_type = response.headers.get("Content-Type", "")
                body = response.read(max_bytes)
            text = body.decode("utf-8", errors="replace").lower()
            reflected = kind == "reflection_marker" and value.lower() in text
            signature = next((label for needle, label in SQL_ERROR_SIGNATURES if needle in text), None) if kind == "quote_canary" else None
            results.append({"parameter": parameter, "probe": kind, "status": status,
                            "content_type": content_type, "sampled_bytes": len(body),
                            "marker_reflected": reflected, "database_error_signature": signature})
            if reflected:
                findings.append(make_finding(
                    title="Input marker reflected in response", severity="INFO",
                    category="input_reflection", asset=target,
                    description=f"A unique inert marker supplied through parameter '{parameter}' appeared in the sampled response.",
                    recommendation="Review the exact output context and encoding. Reflection alone is not proof of XSS; validate context-specific escaping in a controlled review.",
                    evidence={"parameter": parameter, "response_status": status,
                              "marker": value, "sampled_bytes": len(body)},
                    status="needs_review", confidence="low"))
            if signature:
                findings.append(make_finding(
                    title="Database error signature observed after quote canary", severity="MEDIUM",
                    category="injection_error_disclosure", asset=target,
                    description=f"A database-related error signature appeared after a single-quote canary in parameter '{parameter}'.",
                    recommendation="Review server-side parameterization and error handling. Do not infer SQL injection without controlled validation by the application owner.",
                    evidence={"parameter": parameter, "response_status": status,
                              "signature": signature, "sampled_bytes": len(body)},
                    status="needs_review", confidence="low"))
            time.sleep(delay)

    return {
        "project": "CodyEgy", "assessment_type": "authorized_get_input_canary_review",
        "target": target, "resolved_addresses": addresses,
        "coverage": {"parameters_tested": len(set(parameters)), "requests_attempted": len(results),
                     "requests_completed": sum(item.get("status") is not None for item in results)},
        "results": results, "findings": findings, "summary": summarize(findings),
        "limitations": [
            "GET-only canaries: an inert reflection marker and a single-quote syntax perturbation.",
            "No executable XSS, SQL statements, authentication bypass, data extraction, or state-changing request is sent.",
            "Only explicitly supplied parameter names are tested; JSON bodies, POST forms, headers, and nested application state are not tested.",
            "Marker reflection is not proof of XSS, and a database error signature is not proof of SQL injection.",
            "Only the exact hostname in the supplied scope file is targeted; redirects are not followed.",
            "DNS is preflight-checked but the HTTP socket is not pinned to the preflight address.",
        ],
    }
