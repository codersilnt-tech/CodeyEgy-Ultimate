"""Bounded session lifecycle audit using client-owned test credentials.

Performs one pre-login GET, one configured login POST, one protected GET,
one configured logout POST, and one post-logout replay GET. Never records
credential values, cookie values, authorization headers, or response bodies.
"""
from __future__ import annotations

import hashlib
import http.cookiejar
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from .web_scope import load_scope, resolve_public_addresses, validate_target
from .web_findings import make_finding, summarize


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _cookie_fingerprint(jar: http.cookiejar.CookieJar) -> dict[str, str]:
    # Hash values in memory only; never serialize them.
    return {cookie.name: hashlib.sha256(cookie.value.encode("utf-8")).hexdigest()
            for cookie in jar}


def _status_and_headers(opener: Any, request: urllib.request.Request,
                        timeout: int, max_bytes: int) -> tuple[int, Any, int]:
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        status = int(getattr(response, "status", getattr(response, "code", 0)))
        headers = response.headers
        sample = response.read(max_bytes)
    return status, headers, len(sample)


def _same_origin_url(origin: str, path: str, host: str) -> str:
    if isinstance(path, str) and path.startswith("//"):
        raise PermissionError("Configured endpoint attempted to escape the exact authorized host.")
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 2048:
        raise ValueError("Configured endpoints must be bounded same-origin paths beginning with one slash.")
    target = urljoin(origin + "/", path.lstrip("/"))
    parsed = urlsplit(target)
    if ((parsed.hostname or "").lower().rstrip(".") != host or
            parsed.scheme not in {"http", "https"} or parsed.username or parsed.password or
            parsed.fragment):
        raise PermissionError("Configured endpoint escaped the exact authorized host.")
    return target


def _safe_expected(value: Any, default: list[int], label: str) -> list[int]:
    if value is None:
        return default
    if (not isinstance(value, list) or not value or
            any(type(code) is not int or not 100 <= code <= 599 for code in value)):
        raise ValueError(f"{label} must be a non-empty list of HTTP status codes.")
    return value


def run_session_audit(config_path: str | Path, *, authorized: bool = False,
                      timeout: int = 10, delay: float = 0.25,
                      max_bytes: int = 32768) -> dict[str, Any]:
    """Run the explicitly configured test-account session lifecycle."""
    if not authorized:
        raise PermissionError("Session audit requires explicit authorization confirmation.")
    if not 1 <= timeout <= 20 or not 0.1 <= delay <= 2 or not 1024 <= max_bytes <= 131072:
        raise ValueError("Timeout, delay, or response-size limit is outside safe bounds.")
    path = Path(config_path).expanduser()
    if not path.is_file() or path.stat().st_size > 1_048_576:
        raise ValueError("A readable session-audit JSON file up to 1 MB is required.")
    config = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise ValueError("Session-audit configuration root must be an object.")

    host, base = validate_target(config.get("base_url", ""), load_scope(config.get("scope_file", "")))
    addresses = resolve_public_addresses(host)
    parsed_base = urlsplit(base)
    origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
    if parsed_base.scheme != "https" and not config.get("allow_http_for_staging", False):
        raise ValueError("HTTPS is required; HTTP is permitted only with allow_http_for_staging=true.")
    endpoints = config.get("endpoints")
    credentials = config.get("credentials")
    if not isinstance(endpoints, dict) or not isinstance(credentials, dict):
        raise ValueError("Configure endpoints and credentials objects.")
    login_path, protected_path, logout_path = (
        endpoints.get("login"), endpoints.get("protected"), endpoints.get("logout"))
    prelogin_path = endpoints.get("prelogin", "/")
    if not all(isinstance(item, str) for item in (login_path, protected_path, logout_path, prelogin_path)):
        raise ValueError("prelogin, login, protected, and logout paths are required.")
    urls = {name: _same_origin_url(origin, value, host) for name, value in
            (("prelogin", prelogin_path), ("login", login_path),
             ("protected", protected_path), ("logout", logout_path))}
    username_env, password_env = credentials.get("username_env"), credentials.get("password_env")
    if not all(isinstance(item, str) and item.isidentifier() for item in (username_env, password_env)):
        raise ValueError("Credentials must reference valid environment-variable names.")
    username, password = os.environ.get(username_env, ""), os.environ.get(password_env, "")
    if not username or not password:
        raise ValueError("Configured test-account username/password environment variables are not set.")
    if any("\r" in item or "\n" in item for item in (username, password)):
        raise ValueError("Credential values may not contain line breaks.")

    method = str(config.get("login_encoding", "form")).lower()
    if method not in {"form", "json"}:
        raise ValueError("login_encoding must be form or json.")
    username_field = str(config.get("username_field", "username"))
    password_field = str(config.get("password_field", "password"))
    if not username_field or not password_field or len(username_field) > 128 or len(password_field) > 128:
        raise ValueError("Credential field names must be 1-128 characters.")
    expected = config.get("expected_status", {})
    if not isinstance(expected, dict):
        raise ValueError("expected_status must be an object.")
    prelogin_ok = _safe_expected(expected.get("prelogin"), [200, 204], "prelogin")
    login_ok = _safe_expected(expected.get("login"), [200, 204, 302, 303], "login")
    protected_ok = _safe_expected(expected.get("protected"), [200], "protected")
    logout_ok = _safe_expected(expected.get("logout"), [200, 204, 302, 303], "logout")
    invalidated_ok = _safe_expected(expected.get("invalidated"), [401, 403, 302, 303], "invalidated")

    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    findings: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    def request(url: str, method_name: str = "GET", body: bytes | None = None,
                content_type: str | None = None) -> tuple[int, Any, int]:
        headers = {"User-Agent": "CodyEgy/authorized-session-audit",
                   "Accept": "application/json,text/plain,*/*"}
        if content_type:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(url, data=body, headers=headers, method=method_name)
        return _status_and_headers(opener, req, timeout, max_bytes)

    pre_status, _, pre_bytes = request(urls["prelogin"])
    results.append({"step": "prelogin", "status": pre_status, "sampled_bytes": pre_bytes})
    if pre_status not in prelogin_ok:
        findings.append(make_finding(
            title="Pre-login endpoint returned an unexpected status", severity="MEDIUM",
            category="session_management", asset=urls["prelogin"],
            description=f"Pre-login GET returned HTTP {pre_status}, outside the configured expected set.",
            recommendation="Review the configured pre-login endpoint and expected response policy.",
            evidence={"step": "prelogin", "status": pre_status, "expected": prelogin_ok},
            status="needs_review", confidence="medium"))
        return {"project": "CodyEgy", "assessment_type": "authorized_session_lifecycle",
                "target": host, "resolved_addresses": addresses, "results": results,
                "findings": findings, "summary": summarize(findings),
                "coverage": {"steps_completed": 1, "session_rotation": "not_tested",
                             "logout_invalidation": "not_tested"},
                "limitations": ["Login was not attempted because pre-login failed."]}

    before = _cookie_fingerprint(jar)
    payload = {username_field: username, password_field: password}
    if method == "json":
        body = json.dumps(payload).encode("utf-8")
        content_type = "application/json"
    else:
        body = urllib.parse.urlencode(payload).encode("utf-8")
        content_type = "application/x-www-form-urlencoded"
    login_status, _, login_bytes = request(urls["login"], "POST", body, content_type)
    # Drop local references as soon as the request is complete.
    payload.clear()
    body = b""
    results.append({"step": "login", "status": login_status, "sampled_bytes": login_bytes})
    after = _cookie_fingerprint(jar)
    if login_status not in login_ok:
        findings.append(make_finding(
            title="Test-account login did not return an expected status", severity="MEDIUM",
            category="authentication", asset=urls["login"],
            description=f"Configured login POST returned HTTP {login_status}.",
            recommendation="Check test-account credentials, login field mapping, CSRF requirements, and configured expected statuses.",
            evidence={"step": "login", "status": login_status, "expected": login_ok},
            status="needs_review", confidence="medium"))
        return {"project": "CodyEgy", "assessment_type": "authorized_session_lifecycle",
                "target": host, "resolved_addresses": addresses, "results": results,
                "findings": findings, "summary": summarize(findings),
                "coverage": {"steps_completed": 2, "session_rotation": "not_tested",
                             "logout_invalidation": "not_tested"},
                "limitations": ["Login did not reach an expected status; protected/logout steps were skipped.",
                                "CSRF token extraction and JSON response-token authentication are not implemented."]}

    # Cookie rotation is only testable when a cookie-based session is issued.
    common = set(before).intersection(after)
    changed = any(before[name] != after[name] for name in common)
    added = bool(set(after) - set(before))
    rotation_testable = bool(before and after)
    rotation_status = "not_testable"
    if rotation_testable and not (changed or added):
        rotation_status = "unchanged"
        findings.append(make_finding(
            title="Session cookie did not visibly rotate after login", severity="MEDIUM",
            category="session_management", asset=urls["login"],
            description="The cookie names and values observed before and after login did not show a new or changed cookie. This can indicate session fixation, but application-specific session design must be reviewed.",
            recommendation="Verify server-side session identifier renewal after authentication and ensure the pre-authentication identifier cannot access authenticated resources.",
            evidence={"prelogin_cookie_names": sorted(before), "postlogin_cookie_names": sorted(after)},
            status="needs_review", confidence="medium"))
    elif not rotation_testable:
        rotation_status = "not_testable"
    else:
        rotation_status = "changed"

    time.sleep(delay)
    protected_status, _, protected_bytes = request(urls["protected"])
    results.append({"step": "protected", "status": protected_status, "sampled_bytes": protected_bytes})
    if protected_status not in protected_ok:
        findings.append(make_finding(
            title="Authenticated test session could not access the protected endpoint", severity="MEDIUM",
            category="authentication", asset=urls["protected"],
            description=f"Protected GET returned HTTP {protected_status}, outside the configured expected set.",
            recommendation="Confirm the test account, protected endpoint, and session cookie scope before assessing the authentication flow.",
            evidence={"step": "protected", "status": protected_status, "expected": protected_ok},
            status="needs_review", confidence="medium"))

    time.sleep(delay)
    logout_status, _, logout_bytes = request(urls["logout"], "POST", b"", "application/x-www-form-urlencoded")
    results.append({"step": "logout", "status": logout_status, "sampled_bytes": logout_bytes})
    if logout_status not in logout_ok:
        findings.append(make_finding(
            title="Logout endpoint returned an unexpected status", severity="MEDIUM",
            category="session_management", asset=urls["logout"],
            description=f"Configured logout POST returned HTTP {logout_status}.",
            recommendation="Review logout route behavior and verify server-side session invalidation.",
            evidence={"step": "logout", "status": logout_status, "expected": logout_ok},
            status="needs_review", confidence="medium"))

    time.sleep(delay)
    replay_status, _, replay_bytes = request(urls["protected"])
    results.append({"step": "post_logout_replay", "status": replay_status, "sampled_bytes": replay_bytes})
    if replay_status not in invalidated_ok:
        findings.append(make_finding(
            title="Session remained accepted after logout", severity="HIGH",
            category="session_management", asset=urls["protected"],
            description=f"The same test session received HTTP {replay_status} after logout.",
            recommendation="Invalidate the server-side session on logout and reject all subsequent requests using the revoked identifier.",
            evidence={"step": "post_logout_replay", "status": replay_status,
                      "expected": invalidated_ok},
            status="needs_review", confidence="high"))
    return {
        "project": "CodyEgy", "assessment_type": "authorized_session_lifecycle",
        "target": host, "resolved_addresses": addresses, "results": results,
        "coverage": {"steps_completed": len(results),
                     "session_rotation": rotation_status,
                     "session_rotation_cookie_names": {
                         "prelogin": sorted(before), "postlogin": sorted(after)
                     } if rotation_testable else {},
                     "logout_invalidation": "passed_expected_response" if replay_status in invalidated_ok else "unexpected_response"},
        "findings": findings, "summary": summarize(findings),
        "limitations": [
            "Uses one configured client-owned test account and only the explicitly configured endpoints.",
            "CSRF token discovery, MFA workflows, JSON/header bearer-token extraction, privilege-change rotation, and expiry timing are not implemented.",
            "A changed cookie is an indicator, not proof of secure session renewal; server-side behavior requires review.",
            "HTTP is refused unless allow_http_for_staging=true; use HTTPS outside isolated staging.",
            "No response body, credential, cookie value, or authorization header is retained.",
        ],
    }
