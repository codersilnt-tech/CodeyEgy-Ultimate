"""Bounded, same-host crawler for explicitly authorized web assessments.

The crawler performs GET requests only, never submits forms, never follows redirects,
and records page/form/endpoint inventory without retaining query-string values.
"""
from __future__ import annotations

from collections import deque
from html.parser import HTMLParser
import re
import ssl
import time
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlsplit, urlunsplit

from .web_scope import load_scope, validate_target, resolve_public_addresses
from .web_findings import make_finding, summarize


class _InventoryParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict] = []
        self.scripts: list[str] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        values = {k.lower(): v or "" for k, v in attrs}
        if tag == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "area" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "script" and values.get("src"):
            self.scripts.append(values["src"])
        elif tag == "form":
            self._form = {"method": values.get("method", "get").lower(),
                          "action": values.get("action", ""),
                          "enctype": values.get("enctype", "application/x-www-form-urlencoded").lower(),
                          "inputs": [], "has_password": False,
                          "has_csrf_named_field": False}
            self.forms.append(self._form)
        elif tag in {"input", "textarea", "select", "button"} and self._form is not None:
            name = values.get("name", "")
            kind = values.get("type", tag).lower()
            self._form["inputs"].append({"name": name[:80], "type": kind[:40],
                                         "accept": values.get("accept", "")[:200],
                                         "required": "required" in values,
                                         "multiple": "multiple" in values})
            if kind == "password":
                self._form["has_password"] = True
            if any(token in name.lower() for token in ("csrf", "xsrf", "nonce")):
                self._form["has_csrf_named_field"] = True

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _safe_url(base: str, candidate: str, host: str) -> str | None:
    try:
        parsed = urlsplit(urljoin(base, candidate))
        if parsed.scheme not in {"http", "https"} or (parsed.hostname or "").lower().rstrip(".") != host:
            return None
        if parsed.username or parsed.password:
            return None
        port = parsed.port
        if port not in (None, 80 if parsed.scheme == "http" else 443):
            return None
        # Query values and fragments are deliberately discarded to avoid replaying
        # state-changing links or retaining secrets embedded in URLs.
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
    except (ValueError, TypeError):
        return None



def _extract_api_paths(script: str, base_url: str, host: str) -> set[str]:
    """Extract likely API route references from JavaScript without executing it."""
    candidates = set()
    call_patterns = (
        re.compile(r"""(?:fetch|axios\.(?:get|post|put|patch|delete))\s*\(\s*(['"])([^'"]{1,2048})\1""", re.IGNORECASE),
        re.compile(r"""\.open\s*\(\s*['"][A-Z]+['"]\s*,\s*(['"])([^'"]{1,2048})\1""", re.IGNORECASE),
    )
    route_pattern = re.compile(r"""(['"])((?:/api/|/graphql(?:/|$)|/v[0-9]+/)[^'"]{0,1024})\1""", re.IGNORECASE)
    for pattern in call_patterns:
        for match in pattern.finditer(script):
            resolved = _safe_url(base_url, match.group(2), host)
            if resolved:
                candidates.add(resolved)
    for match in route_pattern.finditer(script):
        resolved = _safe_url(base_url, match.group(2), host)
        if resolved:
            candidates.add(resolved)
    return candidates


def crawl_web_target(url: str, scope_file: str, *, authorized: bool = False,
                     max_pages: int = 50, max_depth: int = 3,
                     timeout: int = 8, max_bytes: int = 262144,
                     delay: float = 0.25) -> dict:
    if not authorized:
        raise PermissionError("Explicit authorization confirmation is required.")
    if not 1 <= max_pages <= 200:
        raise ValueError("max_pages must be between 1 and 200.")
    if not 0 <= max_depth <= 8:
        raise ValueError("max_depth must be between 0 and 8.")
    if not 1 <= timeout <= 30:
        raise ValueError("timeout must be between 1 and 30 seconds.")
    if not 1024 <= max_bytes <= 1048576:
        raise ValueError("max_bytes must be between 1 KiB and 1 MiB.")
    if not 0 <= delay <= 5:
        raise ValueError("delay must be between 0 and 5 seconds.")

    scope = load_scope(scope_file)
    host, start_url = validate_target(url, scope)
    addresses = resolve_public_addresses(host)
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    queue = deque([(start_url, 0)])
    visited: set[str] = set()
    pages: list[dict] = []
    forms: list[dict] = []
    scripts: set[str] = set()
    findings: list[dict] = []
    api_endpoints: set[str] = set()

    while queue and len(pages) < max_pages:
        current, depth = queue.popleft()
        if current in visited:
            continue
        visited.add(current)
        request = urllib.request.Request(current, headers={
            "User-Agent": "CodyEgy/3.0 authorized-crawler",
            "Accept": "text/html,application/xhtml+xml;q=0.9"
        }, method="GET")
        if pages and delay:
            time.sleep(delay)
        try:
            response = opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            # Redirects are intentionally not followed; other HTTP statuses remain inventory.
            if 300 <= exc.code < 400:
                pages.append({"url": current, "status": exc.code, "depth": depth,
                              "content_type": "", "redirect_blocked": True})
                continue
            response = exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            pages.append({"url": current, "error": type(exc).__name__, "depth": depth})
            continue

        with response:
            status = getattr(response, "status", getattr(response, "code", 0))
            content_type = response.headers.get("Content-Type", "")
            body = response.read(max_bytes) if "html" in content_type.lower() else b""
            pages.append({"url": current, "status": status, "depth": depth,
                          "content_type": content_type, "sampled_bytes": len(body),
                          "truncated_at_limit": len(body) == max_bytes})
        if not body:
            continue
        parser = _InventoryParser()
        try:
            parser.feed(body.decode("utf-8", errors="replace"))
        except Exception:
            continue
        page_forms = []
        for form in parser.forms:
            action = _safe_url(current, form["action"] or current, host)
            record = {"page": current, "method": form["method"] if form["method"] in {"get", "post"} else "other",
                      "action": action, "input_count": len(form["inputs"]),
                      "has_password_field": form["has_password"],
                      "has_csrf_named_field": form["has_csrf_named_field"],
                      "enctype": form["enctype"], "inputs": form["inputs"]}
            page_forms.append(record)
            forms.append(record)
            if record["has_password_field"] and urlsplit(current).scheme != "https":
                findings.append(make_finding(
                    title="Password form served over HTTP", severity="HIGH",
                    category="web_form_transport", asset=current,
                    description="A sampled page contains a password field but is served over unencrypted HTTP.",
                    recommendation="Serve the login flow exclusively over HTTPS and enforce secure transport.",
                    evidence={"page": current, "form_method": record["method"]},
                    status="confirmed", confidence="high"))
            if record["method"] == "post" and not record["has_csrf_named_field"]:
                findings.append(make_finding(
                    title="POST form has no obvious CSRF token field", severity="INFO",
                    category="web_form_review", asset=current,
                    description="The form inventory did not find a field with a common CSRF token name; protection may be implemented elsewhere.",
                    recommendation="Review server-side CSRF protections and framework middleware; this inventory is not proof of a vulnerability.",
                    evidence={"page": current, "action": action},
                    status="needs_review", confidence="low"))
        for ref in parser.scripts:
            resolved = _safe_url(current, ref, host)
            if resolved:
                scripts.add(resolved)
        if depth < max_depth:
            for ref in parser.links:
                resolved = _safe_url(current, ref, host)
                if resolved and resolved not in visited:
                    queue.append((resolved, depth + 1))

    # Inspect bounded same-host JavaScript assets without executing scripts.
    script_samples = 0
    for script_url in sorted(scripts)[:min(50, max_pages)]:
        try:
            if delay:
                time.sleep(delay)
            script_request = urllib.request.Request(script_url, headers={
                "User-Agent": "CodyEgy/3.0 authorized-crawler",
                "Accept": "application/javascript,text/javascript,*/*;q=0.1"
            }, method="GET")
            with opener.open(script_request, timeout=timeout) as script_response:
                script_type = script_response.headers.get("Content-Type", "").lower()
                if "javascript" not in script_type and "ecmascript" not in script_type and "text/plain" not in script_type:
                    continue
                script_body = script_response.read(max_bytes)
            script_samples += 1
            api_endpoints.update(_extract_api_paths(
                script_body.decode("utf-8", errors="replace"), script_url, host))
        except (urllib.error.URLError, TimeoutError, OSError):
            continue

    if api_endpoints:
        findings.append(make_finding(
            title="Potential API routes discovered in JavaScript",
            severity="INFO", category="web_api_inventory", asset=start_url,
            description="Static JavaScript inspection identified same-host API route references. This is an inventory lead, not evidence of a vulnerability.",
            recommendation="Review each discovered route for authentication, authorization, input validation, rate limiting, and data minimization using approved test accounts.",
            evidence={"endpoint_count": len(api_endpoints)},
            status="needs_review", confidence="low"))

    return {
        "project": scope["project"], "version": "3.0-development",
        "assessment_type": "authorized_bounded_web_crawl",
        "target": start_url, "resolved_addresses": addresses,
        "scope": {"allowed_hosts": scope["allowed_hosts"], "active_host": host,
                  "authorization_reference": scope["authorization_reference"]},
        "crawl": {"pages_requested": len(pages), "pages_discovered": len(visited),
                  "forms_discovered": len(forms), "scripts_discovered": len(scripts),
                  "script_samples_analyzed": script_samples, "api_endpoints_discovered": len(api_endpoints),
                  "max_pages": max_pages, "max_depth": max_depth,
                  "request_delay_seconds": delay},
        "pages": pages, "forms": forms, "script_references": sorted(scripts),
        "api_endpoints": sorted(api_endpoints)[:500],
        "findings": findings, "summary": summarize(findings),
        "limitations": [
            "GET requests only; forms are inventoried but never submitted.",
            "No authentication, credential attempts, exploit payloads, file uploads, or data extraction.",
            "Only the exact authorized hostname is crawled; cross-host links and redirects are not followed.",
            "Query strings and fragments are stripped before requests; path-only inventory may miss query-driven routes.",
            "Page count, depth, response size, timeout, and request rate are bounded.",
            "A missing obvious CSRF field is a manual-review hint, not proof of missing CSRF protection.",
            "DNS is checked before requests but HTTP connections are not pinned to the preflight IP; this is not complete DNS-rebinding protection."
        ]
    }
