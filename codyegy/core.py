from __future__ import annotations
import datetime as dt
import json
import re
import socket
import ssl
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path

SEVERITY_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
SECURITY_HEADERS = {
    "Strict-Transport-Security": ("MEDIUM", "Enforces HTTPS for supported browsers."),
    "Content-Security-Policy": ("MEDIUM", "Restricts the sources from which page resources may load."),
    "X-Content-Type-Options": ("LOW", "Helps prevent MIME-type sniffing."),
    "X-Frame-Options": ("LOW", "Legacy framing protection; CSP frame-ancestors is preferred."),
    "Referrer-Policy": ("LOW", "Controls referrer information sent by the browser."),
    "Permissions-Policy": ("INFO", "Controls access to selected browser features."),
}

def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat()

def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("URL is empty")
    # Reject explicitly supplied unsupported schemes instead of accidentally
    # treating e.g. ftp://host as an HTTPS hostname.
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", raw) and not re.match(r"^https?://", raw, re.I):
        raise ValueError("Only http:// and https:// URLs are supported")
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    try:
        p = urllib.parse.urlsplit(raw)
        port = p.port  # Force validation of malformed/out-of-range ports.
    except ValueError as exc:
        raise ValueError("Enter a valid http:// or https:// URL") from exc
    if p.scheme.lower() not in ("http", "https") or not p.hostname:
        raise ValueError("Enter a valid http:// or https:// URL")
    if p.username or p.password:
        raise ValueError("Credentials in URLs are not accepted")
    if any(ch.isspace() for ch in p.hostname):
        raise ValueError("URL hostname cannot contain whitespace")
    return urllib.parse.urlunsplit((p.scheme.lower(), p.netloc, p.path or "/", p.query, ""))

def redact_url(raw: str) -> str:
    p = urllib.parse.urlsplit(raw)
    if not p.query:
        return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, "", ""))
    safe = []
    for part in p.query.split("&"):
        key = part.split("=", 1)[0]
        safe.append(key + "=REDACTED")
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, "&".join(safe), ""))

def request_headers(url: str, timeout: int = 10):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "CodyEgy/4.0 (authorized passive assessment)", "Accept": "*/*"},
        method="GET",
    )
    context = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=context) as response:
        return response.status, response.geturl(), dict(response.headers.items())

def assess_website(raw_url: str, authorized: bool = False):
    if not authorized:
        raise PermissionError("Confirm that you own the target or have written authorization.")
    url = normalize_url(raw_url)
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname
    findings = []
    evidence = {"dns": {}, "http_status": None, "final_url": None, "tls": None}

    try:
        infos = socket.getaddrinfo(host, None)
        evidence["dns"]["addresses"] = sorted({x[4][0] for x in infos})
    except OSError as exc:
        raise RuntimeError(f"DNS resolution failed: {exc}") from exc

    try:
        status, final_url, headers = request_headers(url)
        evidence["http_status"] = status
        evidence["final_url"] = redact_url(final_url)
        lower_headers = {k.lower(): v for k, v in headers.items()}

        if urllib.parse.urlsplit(final_url).scheme != "https":
            findings.append({
                "title": "HTTPS not used after request",
                "severity": "HIGH",
                "type": "configuration_observation",
                "description": "The final response URL is not HTTPS.",
                "recommendation": "Configure HTTPS and redirect HTTP requests to HTTPS."
            })

        for header, (severity, meaning) in SECURITY_HEADERS.items():
            if header.lower() not in lower_headers:
                findings.append({
                    "title": f"Missing {header}",
                    "severity": severity,
                    "type": "missing_header",
                    "description": f"{meaning} The response did not include this header.",
                    "recommendation": f"Review and configure {header} where appropriate."
                })

        set_cookie = [v for k, v in headers.items() if k.lower() == "set-cookie"]
        for cookie in set_cookie:
            name = cookie.split("=", 1)[0].strip() or "unnamed"
            low = cookie.lower()
            for attr, severity in (("secure", "MEDIUM"), ("httponly", "MEDIUM"), ("samesite", "LOW")):
                if not re.search(r"(?:^|;)\s*" + attr + r"(?:=|;|$)", low):
                    findings.append({
                        "title": f"Cookie attribute not observed: {attr}",
                        "severity": severity,
                        "type": "cookie_configuration",
                        "description": f"Cookie '{name}' does not visibly include the {attr} attribute.",
                        "recommendation": f"Review whether the {attr} attribute should be set for this cookie."
                    })

        evidence["server_header_present"] = "server" in lower_headers
    except urllib.error.HTTPError as exc:
        evidence["http_status"] = exc.code
        findings.append({
            "title": "HTTP error response",
            "severity": "INFO",
            "type": "observation",
            "description": f"The server returned HTTP {exc.code}.",
            "recommendation": "Review the response manually; an HTTP error is not automatically a vulnerability."
        })
    except Exception as exc:
        findings.append({
            "title": "HTTP assessment could not complete",
            "severity": "INFO",
            "type": "assessment_limit",
            "description": str(exc),
            "recommendation": "Check reachability and review the target using an approved testing process."
        })

    if parsed.scheme == "https":
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, parsed.port or 443), timeout=8) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                    cert = tls_sock.getpeercert()
                    expiry = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                    days = (expiry - dt.datetime.now(dt.timezone.utc)).days
                    evidence["tls"] = {"verified": True, "expires_utc": expiry.isoformat(), "days_remaining": days}
                    if days < 0:
                        findings.append({
                            "title": "TLS certificate expired",
                            "severity": "HIGH",
                            "type": "tls_configuration",
                            "description": "The certificate is expired.",
                            "recommendation": "Renew and correctly deploy the certificate."
                        })
                    elif days <= 30:
                        findings.append({
                            "title": "TLS certificate expires soon",
                            "severity": "MEDIUM",
                            "type": "tls_configuration",
                            "description": f"The certificate expires in {days} days.",
                            "recommendation": "Renew the certificate before expiration."
                        })
        except Exception as exc:
            evidence["tls"] = {"verified": False, "error": str(exc)}
            findings.append({
                "title": "TLS verification failed",
                "severity": "HIGH",
                "type": "tls_configuration",
                "description": str(exc),
                "recommendation": "Investigate certificate validity, hostname matching, and TLS configuration."
            })

    findings.sort(key=lambda x: SEVERITY_ORDER.get(x["severity"], 0), reverse=True)
    return {
        "project": "CodyEgy",
        "version": "4.0.0",
        "scan_time_utc": utc_now(),
        "target": redact_url(url),
        "assessment_type": "passive_http_tls_configuration_review",
        "findings": findings,
        "evidence": evidence,
        "limitations": [
            "This is a limited configuration review, not a penetration test.",
            "Missing headers are observations and are not automatically exploitable vulnerabilities.",
            "No exploitation, credential testing, brute force, crawling, or data extraction is performed.",
            "CVSS is not assigned because these observations do not establish a validated vulnerability."
        ]
    }

def _search_url(base: str, query: str) -> str:
    return base.format(q=urllib.parse.quote(query, safe=""))


def _public_sources(kind: str, value: str):
    quoted = '"' + value + '"'
    sources = [
        {"name": "Google", "url": _search_url("https://www.google.com/search?q={q}", quoted)},
        {"name": "Bing", "url": _search_url("https://www.bing.com/search?q={q}", quoted)},
        {"name": "DuckDuckGo", "url": _search_url("https://duckduckgo.com/?q={q}", quoted)},
        {"name": "Brave Search", "url": _search_url("https://search.brave.com/search?q={q}", quoted)},
    ]
    if kind == "username":
        u = urllib.parse.quote(value, safe="")
        sources.extend([
            {"name": "GitHub users", "url": f"https://github.com/search?q={u}&type=users"},
            {"name": "Reddit", "url": _search_url("https://www.reddit.com/search/?q={q}", quoted)},
            {"name": "Instagram search", "url": _search_url("https://www.google.com/search?q={q}", f'site:instagram.com {quoted}')},
            {"name": "TikTok search", "url": _search_url("https://www.google.com/search?q={q}", f'site:tiktok.com {quoted}')},
            {"name": "X search", "url": _search_url("https://x.com/search?q={q}", quoted)},
            {"name": "YouTube", "url": _search_url("https://www.youtube.com/results?search_query={q}", value)},
            {"name": "Twitch", "url": _search_url("https://www.google.com/search?q={q}", f'site:twitch.tv {quoted}')},
            {"name": "Pinterest", "url": _search_url("https://www.google.com/search?q={q}", f'site:pinterest.com {quoted}')},
            {"name": "Medium", "url": _search_url("https://www.google.com/search?q={q}", f'site:medium.com {quoted}')},
        ])
    elif kind == "email":
        sources.append({"name": "Have I Been Pwned (manual check)", "url": "https://haveibeenpwned.com/"})
        sources.append({"name": "Firefox Monitor (manual check)", "url": "https://monitor.mozilla.org/"})
    elif kind == "phone":
        sources.append({"name": "Country/number metadata (format only)", "url": "https://www.google.com/search?q=" + urllib.parse.quote('phone number country code ' + value)})
    return sources


def _github_username_check(username: str):
    """Check whether a public GitHub user profile exists via the official API."""
    endpoint = "https://api.github.com/users/" + urllib.parse.quote(username, safe="")
    req = urllib.request.Request(
        endpoint,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "CodyEgy-OSINT/4.0 (public profile existence check)",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            profile = json.loads(response.read().decode("utf-8"))
        return {
            "provider": "GitHub",
            "status": "found",
            "profile_url": profile.get("html_url"),
            "account_type": profile.get("type"),
            "public_repos": profile.get("public_repos"),
            "created_at": profile.get("created_at"),
            "note": "Public profile exists; this does not establish the account owner's identity.",
        }
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"provider": "GitHub", "status": "not_found"}
        if exc.code in (403, 429):
            return {"provider": "GitHub", "status": "rate_limited_or_forbidden", "http_status": exc.code}
        return {"provider": "GitHub", "status": "provider_error", "http_status": exc.code}
    except Exception as exc:
        return {"provider": "GitHub", "status": "lookup_failed", "detail": str(exc)}


def _hibp_email_check(email: str):
    """Optional official HIBP API lookup. Never logs or stores the API key."""
    import os
    api_key = os.environ.get("HIBP_API_KEY", "").strip()
    if not api_key:
        return {"provider": "Have I Been Pwned", "status": "not_configured", "detail": "Set HIBP_API_KEY to enable the official API lookup."}
    endpoint = "https://haveibeenpwned.com/api/v3/breachedaccount/" + urllib.parse.quote(email, safe="") + "?truncateResponse=false"
    req = urllib.request.Request(endpoint, headers={
        "hibp-api-key": api_key,
        "user-agent": "CodyEgy-OSINT/4.0 (user-initiated email exposure lookup)",
    })
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            breaches = json.loads(response.read().decode("utf-8"))
        return {"provider": "Have I Been Pwned", "status": "results", "breach_count": len(breaches),
                "breaches": [{"name": b.get("Name"), "domain": b.get("Domain"),
                              "breach_date": b.get("BreachDate"), "data_classes": b.get("DataClasses", [])}
                             for b in breaches]}
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"provider": "Have I Been Pwned", "status": "no_match_returned_by_provider"}
        if exc.code == 401:
            return {"provider": "Have I Been Pwned", "status": "authentication_failed", "detail": "The API key was rejected."}
        return {"provider": "Have I Been Pwned", "status": "provider_error", "http_status": exc.code}
    except Exception as exc:
        return {"provider": "Have I Been Pwned", "status": "lookup_failed", "detail": str(exc)}


def osint_lookup(kind: str, value: str):
    value = value.strip()
    if not value:
        raise ValueError("Input is empty")
    if kind == "username":
        value = value.lstrip("@")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value):
            raise ValueError("Username contains unsupported characters")
    elif kind == "email":
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
            raise ValueError("Invalid email format")
    elif kind == "phone":
        value = re.sub(r"[^\d+]", "", value)
        if not re.fullmatch(r"\+?\d{7,15}", value):
            raise ValueError("Use an international phone format, e.g. +201XXXXXXXXX")
    else:
        raise ValueError("Unsupported OSINT type")

    result = {
        "project": "CodyEgy", "version": "4.0.0", "type": kind, "query": value,
        "created_utc": utc_now(),
        "sources": [{**src, "status": "not_checked", "coverage_note": "Search link only; no automated account verification."}
                    for src in _public_sources(kind, value)],
        "provider_checks": [],
        "limitations": [
            "Search engines and platform links are supplied; this is not a complete crawl of every platform.",
            "A search result or profile URL does not prove that an account belongs to the queried person.",
            "Private accounts, authentication barriers, credentials, and non-public data are not accessed.",
            "Deep-web and dark-web coverage is not comprehensive. Only explicitly configured, lawful threat-intelligence providers can be queried.",
            "No stolen passwords, credential dumps, or private personal records are collected or displayed."
        ]
    }
    if kind == "username":
        result["provider_checks"].append(_github_username_check(value))
    if kind == "email":
        result["provider_checks"].append(_hibp_email_check(value))
    if kind == "phone":
        try:
            import phonenumbers
            number = phonenumbers.parse(value, None)
            result["phone_metadata"] = {
                "valid": phonenumbers.is_valid_number(number),
                "possible": phonenumbers.is_possible_number(number),
                "region": phonenumbers.region_code_for_number(number),
                "country_code": number.country_code,
                "national_format": phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.NATIONAL),
                "international_format": phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
                "note": "Numbering-plan metadata only; does not identify the subscriber."
            }
        except ImportError:
            result["phone_metadata"] = {"status": "optional_dependency_missing", "install": "pip install phonenumbers"}
        except Exception as exc:
            result["phone_metadata"] = {"status": "could_not_parse", "detail": str(exc)}
    return result

def save_report(data, reports_dir="reports"):
    folder = Path(reports_dir)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    filename = f"{data.get('type', 'website')}_{stamp}.json"
    path = folder / filename
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return str(path)
