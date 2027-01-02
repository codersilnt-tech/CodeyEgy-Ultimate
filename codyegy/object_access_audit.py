"""GET-only cross-account object authorization review for synthetic test records.

This module checks whether explicitly configured test roles receive expected
status codes when requesting client-owned synthetic objects. It never submits
state-changing requests or retains response bodies or session values.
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
from urllib.parse import quote, urljoin, urlsplit

from .web_scope import load_scope, resolve_public_addresses, validate_target
from .web_findings import make_finding, summarize


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _statuses(value: Any, default: list[int], label: str) -> list[int]:
    if value is None:
        return default
    if (not isinstance(value, list) or not value or
            any(type(code) is not int or not 100 <= code <= 599 for code in value)):
        raise ValueError(f"{label} must be a non-empty list of HTTP status codes.")
    return value


def run_object_access_audit(config_path: str | Path, *, authorized: bool = False,
                             timeout: int = 8, delay: float = 0.25,
                             max_bytes: int = 32768) -> dict[str, Any]:
    if not authorized:
        raise PermissionError("Object-access audit requires explicit authorization confirmation.")
    if not 1 <= timeout <= 20 or not 0.1 <= delay <= 2 or not 1024 <= max_bytes <= 131072:
        raise ValueError("Timeout, delay, or response-size limit is outside safe bounds.")
    path = Path(config_path).expanduser()
    if not path.is_file() or path.stat().st_size > 1_048_576:
        raise ValueError("A readable object-access JSON file up to 1 MB is required.")
    config = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise ValueError("Object-access configuration root must be an object.")

    host, base = validate_target(config.get("base_url", ""),
                                 load_scope(config.get("scope_file", "")))
    addresses = resolve_public_addresses(host)
    if urlsplit(base).scheme != "https" and not config.get("allow_http_for_staging", False):
        raise ValueError("HTTPS is required; HTTP is permitted only for isolated staging.")

    accounts = config.get("accounts")
    objects = config.get("objects")
    if not isinstance(accounts, dict) or not 2 <= len(accounts) <= 4:
        raise ValueError("Configure between two and four named client-owned test roles.")
    if not isinstance(objects, list) or not 1 <= len(objects) <= 30:
        raise ValueError("Configure between 1 and 30 synthetic test objects.")
    sessions: dict[str, tuple[str, str]] = {}
    for role, item in accounts.items():
        if (not isinstance(role, str) or not role or role == "anonymous" or len(role) > 32 or
                not role.replace("_", "").replace("-", "").isalnum() or not isinstance(item, dict)):
            raise ValueError("Account roles must be named objects (anonymous is reserved).")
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

    base_parts = urlsplit(base)
    origin = f"{base_parts.scheme}://{base_parts.netloc}"
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    results: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    def fetch_status(target: str, role: str) -> tuple[int | None, int, str | None]:
        headers = {"User-Agent": "CodyEgy/authorized-object-access-audit",
                   "Accept": "application/json,text/plain,*/*"}
        if role != "anonymous":
            header, value = sessions[role]
            headers[header] = value
        request = urllib.request.Request(target, headers=headers, method="GET")
        try:
            response = opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            response = exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return None, 0, type(exc).__name__
        with response:
            status = int(getattr(response, "status", getattr(response, "code", 0)))
            sample = response.read(max_bytes)
        return status, len(sample), None

    for index, item in enumerate(objects):
        if not isinstance(item, dict):
            raise ValueError("Each synthetic object entry must be an object.")
        name = item.get("name")
        template = item.get("path_template")
        object_id = item.get("object_id")
        owner = item.get("owner_role")
        other_roles = item.get("other_roles")
        if (not isinstance(name, str) or not name or len(name) > 80 or
                not isinstance(template, str) or not template.startswith("/") or
                template.startswith("//") or len(template) > 2048 or
                not isinstance(object_id, str) or not object_id or len(object_id) > 128 or
                not isinstance(owner, str) or owner not in sessions or
                not isinstance(other_roles, list) or not other_roles):
            raise ValueError("Each object needs name, same-origin path_template, object_id, owner_role and other_roles.")
        if owner in other_roles or any(role not in sessions for role in other_roles):
            raise ValueError("other_roles must contain configured roles other than the owner.")
        if template.count("{object_id}") != 1:
            raise ValueError("path_template must contain exactly one {object_id} placeholder.")
        route = template.replace("{object_id}", quote(object_id, safe=""))
        if "?" in route or "#" in route:
            raise ValueError("Object routes may not contain query strings or fragments.")
        target = urljoin(origin + "/", route.lstrip("/"))
        parsed = urlsplit(target)
        if ((parsed.hostname or "").lower().rstrip(".") != host or
                parsed.scheme not in {"http", "https"} or parsed.username or parsed.password):
            raise PermissionError("Object route escaped the exact authorized host.")

        owner_expected = _statuses(item.get("expected_owner_statuses"), [200], "expected_owner_statuses")
        other_expected = _statuses(item.get("expected_other_statuses"), [401, 403, 404], "expected_other_statuses")
        owner_status, owner_bytes, owner_error = fetch_status(target, owner)
        results.append({"object": name, "role": owner, "relationship": "owner",
                        "status": owner_status, "sampled_bytes": owner_bytes, "error": owner_error})
        if owner_status is not None and owner_status not in owner_expected:
            findings.append(make_finding(
                title="Synthetic object owner received an unexpected response",
                severity="INFO", category="object_access_review", asset=target,
                description=f"Owner role '{owner}' received HTTP {owner_status}, outside the configured expected set.",
                recommendation="Confirm the synthetic object and owner-role configuration before interpreting cross-account results.",
                evidence={"object": name, "role": owner, "actual_status": owner_status,
                          "expected_statuses": owner_expected},
                status="needs_review", confidence="low"))

        for role in other_roles:
            if delay:
                time.sleep(delay)
            status, sampled, error = fetch_status(target, role)
            results.append({"object": name, "role": role, "relationship": "non_owner",
                            "status": status, "sampled_bytes": sampled, "error": error})
            if status is not None and status not in other_expected and 200 <= status < 300:
                findings.append(make_finding(
                    title="Potential cross-account object access (BOLA/IDOR) detected",
                    severity="HIGH", category="object_level_authorization", asset=target,
                    description=f"Non-owner test role '{role}' received HTTP {status} for a synthetic object assigned to role '{owner}'. Status-only evidence is a high-priority lead, not final proof of data exposure.",
                    recommendation="Verify the result with the service owner using synthetic records. Enforce object ownership and authorization server-side on every read operation; do not rely on unguessable identifiers.",
                    evidence={"object": name, "owner_role": owner, "requesting_role": role,
                              "actual_status": status, "expected_denied_statuses": other_expected,
                              "sampled_bytes": sampled},
                    status="needs_review", confidence="high"))
            elif status is not None and status not in other_expected:
                findings.append(make_finding(
                    title="Non-owner response differs from configured access policy",
                    severity="MEDIUM", category="object_access_review", asset=target,
                    description=f"Non-owner role '{role}' received HTTP {status}, outside the configured denied-status set.",
                    recommendation="Review the route's intended authorization policy and verify with synthetic test records.",
                    evidence={"object": name, "owner_role": owner, "requesting_role": role,
                              "actual_status": status, "expected_denied_statuses": other_expected},
                    status="needs_review", confidence="medium"))

    return {
        "project": "CodyEgy", "assessment_type": "authorized_object_level_access_audit",
        "target": host, "resolved_addresses": addresses,
        "coverage": {"synthetic_objects_checked": len(objects),
                     "roles_configured": sorted(sessions),
                     "requests_completed": sum(item.get("status") is not None for item in results)},
        "results": results, "findings": findings, "summary": summarize(findings),
        "limitations": [
            "GET requests only; no state-changing action is attempted and no response body is retained.",
            "Use only synthetic objects and client-owned test accounts; object IDs must be deliberately created for this assessment.",
            "A 2xx response is a high-priority review lead, not proof of sensitive data exposure; verify server-side authorization with the owner.",
            "No production customer records, enumeration, guessing, or bulk object traversal is performed.",
            "DNS is preflight-checked but HTTP connections are not pinned to the resolved address.",
        ],
    }
