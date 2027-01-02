"""Low-impact GET-only authorization matrix using client-provided test sessions.

Session values are read from environment variables and are never written to
reports. Only explicitly configured routes on the exact allowlisted host are
requested. This does not test state-changing operations or session rotation.
"""
from __future__ import annotations

import json
import os
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from .web_scope import load_scope, resolve_public_addresses, validate_target
from .web_findings import make_finding, summarize


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def run_authorization_matrix(config_path: str | Path, *, authorized: bool = False,
                             timeout: int = 8, delay: float = 0.25,
                             max_bytes: int = 65536) -> dict[str, Any]:
    if not authorized:
        raise PermissionError("Authorization matrix requires explicit authorization confirmation.")
    if not 1 <= timeout <= 20 or not 0.1 <= delay <= 2 or not 1024 <= max_bytes <= 262144:
        raise ValueError("Timeout, delay, or response-size limit is outside safe bounds.")
    path = Path(config_path).expanduser()
    if not path.is_file() or path.stat().st_size > 1_048_576:
        raise ValueError("A readable authorization-matrix JSON file up to 1 MB is required.")
    config = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise ValueError("Matrix configuration root must be an object.")
    base_url = config.get("base_url", "")
    scope_file = config.get("scope_file", "")
    host, validated_base = validate_target(base_url, load_scope(scope_file))
    addresses = resolve_public_addresses(host)
    routes = config.get("routes", [])
    accounts = config.get("accounts", {})
    if not isinstance(routes, list) or not 1 <= len(routes) <= 50:
        raise ValueError("Configure between 1 and 50 approved routes.")
    if not isinstance(accounts, dict) or len(accounts) > 4:
        raise ValueError("Configure no more than four named test roles.")
    if any(not isinstance(name, str) or name == "anonymous" or not isinstance(item, dict)
           for name, item in accounts.items()):
        raise ValueError("Account roles must be named objects; anonymous is reserved.")
    sessions: dict[str, tuple[str, str]] = {}
    for role, item in accounts.items():
        if not isinstance(role, str) or not role or len(role) > 32 or not role.replace("_", "").replace("-", "").isalnum():
            raise ValueError("Role names must be 1-32 letters, digits, underscores, or hyphens.")
        env_name = item.get("env")
        header = item.get("header", "Authorization")
        prefix = item.get("prefix", "Bearer ")
        if (not isinstance(env_name, str) or not env_name.isidentifier() or
                header not in {"Authorization", "Cookie"} or not isinstance(prefix, str)):
            raise ValueError(f"Invalid environment/header configuration for role {role}.")
        secret = os.environ.get(env_name, "")
        if not secret:
            raise ValueError(f"Session environment variable {env_name} is not set.")
        if any(char in secret for char in "\r\n") or any(char in prefix for char in "\r\n"):
            raise ValueError("Session header values may not contain line breaks.")
        sessions[role] = (header, prefix + secret)

    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    roles = ["anonymous", *sessions]
    results = []
    findings = []
    for route in routes:
        if not isinstance(route, dict):
            raise ValueError("Each route must be an object.")
        route_path = route.get("path")
        if (not isinstance(route_path, str) or len(route_path) > 2048 or
                not route_path.startswith("/") or route_path.startswith("//")):
            raise ValueError("Each route path must be a bounded same-origin path beginning with one slash.")
        base_parts = urlsplit(validated_base)
        origin = f"{base_parts.scheme}://{base_parts.netloc}"
        target = urljoin(origin + "/", route_path.lstrip("/"))
        parsed = urlsplit(target)
        if (parsed.hostname or "").lower().rstrip(".") != host or parsed.scheme not in {"http", "https"}:
            raise PermissionError("Authorization matrix route escaped the exact authorized host.")
        if parsed.username or parsed.password or parsed.fragment or parsed.query:
            raise ValueError("Route paths may not contain credentials, query strings, or fragments.")
        expected = route.get("expected_status_by_role", {})
        if not isinstance(expected, dict):
            raise ValueError("expected_status_by_role must be an object.")
        for role in roles:
            allowed = expected.get(role)
            if allowed is not None and (not isinstance(allowed, list) or not allowed or
                                        any(type(code) is not int or not 100 <= code <= 599 for code in allowed)):
                raise ValueError(f"Expected status for {role} must be a non-empty list of HTTP status codes.")
            headers = {"User-Agent": "CodyEgy/authorized-authz-matrix", "Accept": "application/json,text/plain,*/*"}
            if role in sessions:
                header, value = sessions[role]
                headers[header] = value
            request = urllib.request.Request(target, headers=headers, method="GET")
            try:
                response = opener.open(request, timeout=timeout)
            except urllib.error.HTTPError as exc:
                response = exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                results.append({"route": route.get("name", route_path), "path": route_path,
                                "role": role, "status": None, "error": type(exc).__name__})
                continue
            with response:
                status = int(getattr(response, "status", getattr(response, "code", 0)))
                content_type = response.headers.get("Content-Type", "")
                sample = response.read(max_bytes)
            record = {"route": route.get("name", route_path), "path": route_path,
                      "role": role, "status": status, "content_type": content_type,
                      "sampled_bytes": len(sample), "expected_statuses": allowed}
            results.append(record)
            if allowed is not None and status not in allowed:
                likely_exposure = role == "anonymous" and status < 300 and any(code in {401, 403, 404} for code in allowed)
                findings.append(make_finding(
                    title="Authorization response differs from expected policy",
                    severity="HIGH" if likely_exposure else "MEDIUM",
                    category="access_control", asset=target,
                    description=f"Role '{role}' received HTTP {status}, outside the configured expected status set.",
                    recommendation="Review the route's server-side authorization policy. Confirm with synthetic data and an independent test before classifying as a vulnerability.",
                    evidence={"route": route.get("name", route_path), "role": role,
                              "actual_status": status, "expected_statuses": allowed},
                    status="needs_review", confidence="medium"))
            time.sleep(delay)

    return {
        "project": "CodyEgy", "assessment_type": "authorized_get_only_access_control_matrix",
        "target": host, "resolved_addresses": addresses,
        "coverage": {"routes_configured": len(routes), "roles_checked": roles,
                     "requests_completed": sum(item.get("status") is not None for item in results)},
        "results": results, "findings": findings, "summary": summarize(findings),
        "limitations": [
            "GET requests only; no form submission or state-changing operation is attempted.",
            "Session values are read from environment variables and are never included in output or report files.",
            "A status mismatch is a review lead, not proof of data exposure; response bodies are not retained.",
            "Session rotation, logout invalidation, CSRF, and write-operation authorization require separate approved tests.",
            "Use only client-owned test accounts and synthetic records. Never place production credentials in the configuration file.",
            "DNS is preflight-checked but connections are not pinned to the resolved address.",
        ],
    }
