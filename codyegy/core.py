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
        headers={"User-Agent": "CodyEgy/4.1 (authorized passive assessment)", "Accept": "*/*"},
        method="GET",
    )
    context = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=context) as response:
        return response.status, response.geturl(), dict(response.headers.items())

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 587: "SMTP submission", 993: "IMAPS",
    995: "POP3S", 1433: "Microsoft SQL Server", 1521: "Oracle DB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP alternate",
    8443: "HTTPS alternate", 9200: "Elasticsearch", 27017: "MongoDB",
}
SENSITIVE_PORTS = {21, 23, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 27017}


def _finding(title, severity, category, description, recommendation, evidence=None):
    return {
        "title": title, "severity": severity, "type": category,
        "description": description, "recommendation": recommendation,
        "evidence": evidence or {},
    }


def _resolve_host(host):
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({item[4][0] for item in infos})


def _discover_ct_subdomains(host, limit=80):
    """Passive Certificate Transparency lookup; names are candidates, not ownership proof."""
    try:
        query = urllib.parse.quote("%." + host, safe="")
        req = urllib.request.Request(
            "https://crt.sh/?q=" + query + "&output=json",
            headers={"User-Agent": "CodyEgy/4.1 (authorized passive asset inventory)"},
        )
        with urllib.request.urlopen(req, timeout=8) as response:
            rows = json.loads(response.read(2_000_000).decode("utf-8", "replace"))
        names = set()
        for row in rows:
            for name in str(row.get("name_value", "")).splitlines():
                name = name.strip().lower().lstrip("*.")
                if name == host or name.endswith("." + host):
                    names.add(name)
        return sorted(names)[:limit], None
    except Exception as exc:
        return [], str(exc)


def _probe_ports(host, ports=None, timeout=0.45):
    """Bounded TCP connect checks against a fixed common-port set; no payloads or exploits."""
    results = []
    for port in (ports or COMMON_PORTS):
        state = "closed"
        banner = None
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                state = "open"
                if port == 22:
                    sock.settimeout(0.35)
                    try:
                        raw = sock.recv(256)
                        banner = raw.decode("ascii", "replace").strip()[:180]
                    except OSError:
                        pass
        except (OSError, TimeoutError):
            pass
        results.append({
            "port": port, "service": COMMON_PORTS.get(port, "unknown"),
            "state": state, "banner": banner,
        })
    return results


def _inspect_tls(host, port, timeout=5):
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as conn:
            cert = conn.getpeercert()
            expiry = dt.datetime.strptime(
                cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=dt.timezone.utc)
            days = (expiry - dt.datetime.now(dt.timezone.utc)).days
            return {
                "verified": True, "protocol": conn.version(),
                "cipher": conn.cipher()[0] if conn.cipher() else None,
                "expires_utc": expiry.isoformat(), "days_remaining": days,
                "subject_alt_names": [
                    value for kind, value in cert.get("subjectAltName", [])
                    if kind == "DNS"
                ][:50],
            }


def assess_website(raw_url: str, authorized: bool = False):
    """Bounded, non-exploitative surface review for explicitly authorized targets."""
    if not authorized:
        raise PermissionError("Confirm ownership or written authorization before scanning.")
    url = normalize_url(raw_url)
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname
    findings = []
    evidence = {
        "dns": {}, "http": {}, "tls": {}, "ssh": {},
        "port_scan": [], "subdomains": [],
    }

    try:
        addresses = _resolve_host(host)
    except OSError as exc:
        raise RuntimeError(f"DNS resolution failed: {exc}") from exc
    evidence["dns"] = {"hostname": host, "addresses": addresses}

    subdomains, ct_error = _discover_ct_subdomains(host)
    evidence["subdomains"] = subdomains
    evidence["subdomain_source"] = "crt.sh Certificate Transparency (passive)"
    if ct_error:
        evidence["subdomain_lookup_note"] = ct_error
    if subdomains:
        findings.append(_finding(
            "Certificate Transparency names discovered", "INFO", "asset_inventory",
            f"Found {len(subdomains)} certificate names associated with the supplied domain. "
            "They are passive candidates and are not assumed to be live or in scope.",
            "Verify ownership and scope before testing any discovered hostname.",
            {"sample": subdomains[:20]},
        ))

    # Only the supplied hostname is actively probed. No discovered subdomain is scanned.
    ports = _probe_ports(host)
    evidence["port_scan"] = ports
    open_ports = [item for item in ports if item["state"] == "open"]
    for item in open_ports:
        port = item["port"]
        severity = "MEDIUM" if port in SENSITIVE_PORTS else "INFO"
        findings.append(_finding(
            f"Open TCP port {port} ({item['service']})", severity, "exposed_service",
            "A TCP connection was accepted on this common service port. An open port is not "
            "by itself proof of a vulnerability.",
            "Confirm that this service is required, restrict source networks, and harden its configuration.",
            {"port": port, "service": item["service"], "banner": item.get("banner")},
        ))
        if port == 22:
            banner = item.get("banner")
            evidence["ssh"] = {"port": 22, "reachable": True, "banner": banner}
            if banner and re.search(r"OpenSSH[_-]([0-6]\.|7\.[0-3])", banner, re.I):
                findings.append(_finding(
                    "SSH banner indicates an old OpenSSH release", "MEDIUM", "ssh_version_observation",
                    "The unauthenticated SSH identification banner resembles an old OpenSSH version. "
                    "Banner matching is indicative only and can be customized.",
                    "Verify the installed package version on the server and apply vendor security updates.",
                    {"banner": banner},
                ))
    if not open_ports:
        evidence["port_scan_note"] = "No open ports found in the bounded common-port list; this is not a full TCP/UDP scan."

    # Review HTTP response and security headers on the requested URL.
    try:
        status, final_url, headers = request_headers(url)
        evidence["http"] = {
            "status": status, "final_url": redact_url(final_url),
            "headers": {k: v for k, v in headers.items()
                        if k.lower() in {h.lower() for h in SECURITY_HEADERS}
                        or k.lower() in {"server", "content-type", "location"}},
        }
        lower_headers = {k.lower(): v for k, v in headers.items()}
        if urllib.parse.urlsplit(final_url).scheme.lower() != "https":
            findings.append(_finding(
                "HTTPS not used after request", "HIGH", "http_configuration",
                "The final response URL is not HTTPS.",
                "Configure HTTPS and redirect HTTP requests to HTTPS.",
            ))
        for header, (severity, meaning) in SECURITY_HEADERS.items():
            if header.lower() not in lower_headers:
                findings.append(_finding(
                    f"Missing {header}", severity, "http_security_header",
                    f"{meaning} The response did not include this header.",
                    f"Review and configure {header} where appropriate.",
                ))
        for cookie in [v for k, v in headers.items() if k.lower() == "set-cookie"]:
            cookie_name = cookie.split("=", 1)[0].strip() or "unnamed"
            low = cookie.lower()
            for attr, severity in (("secure", "MEDIUM"), ("httponly", "MEDIUM"), ("samesite", "LOW")):
                if not re.search(r"(?:^|;)\s*" + attr + r"(?:=|;|$)", low):
                    findings.append(_finding(
                        f"Cookie attribute not observed: {attr}", severity, "cookie_configuration",
                        f"Cookie '{cookie_name}' does not visibly include {attr}.",
                        f"Review whether the {attr} attribute should be set for this cookie.",
                    ))
        server = lower_headers.get("server", "")
        if server:
            evidence["http"]["server_header"] = server[:160]
            findings.append(_finding(
                "HTTP Server header discloses software metadata", "LOW", "information_disclosure",
                "The response exposes a Server header that may reveal implementation details.",
                "Consider minimizing version disclosure while retaining operational diagnostics.",
                {"server": server[:160]},
            ))
    except urllib.error.HTTPError as exc:
        evidence["http"] = {"status": exc.code, "error": "HTTP error response"}
        findings.append(_finding(
            "HTTP error response", "INFO", "observation",
            f"The server returned HTTP {exc.code}; this is not automatically a vulnerability.",
            "Review the response manually.",
        ))
    except Exception as exc:
        evidence["http"] = {"error": str(exc)}
        findings.append(_finding(
            "HTTP assessment could not complete", "INFO", "assessment_limit",
            str(exc), "Check reachability and review the target using an approved process.",
        ))

    # A CDN/WAF edge can terminate HTTP while port probes still reach provider infrastructure.
    response_headers = {str(key).lower(): str(value) for key, value in evidence.get("http", {}).get("headers", {}).items()}
    server_value = str(evidence.get("http", {}).get("server_header", "")).lower()
    edge_provider = None
    if "cloudflare" in server_value or "cf-ray" in response_headers:
        edge_provider = "cloudflare"
    elif "akamai" in server_value or any(key.startswith("x-akamai") for key in response_headers):
        edge_provider = "akamai"
    elif "cloudfront" in server_value or "x-amz-cf-id" in response_headers:
        edge_provider = "amazon_cloudfront"
    evidence["network_context"] = {
        "http_edge_provider_hint": edge_provider,
        "port_probe_attribution": "edge_or_origin_not_verified",
        "note": (
            "HTTP responses indicate a CDN/edge provider. Open-port observations may describe provider infrastructure, not the origin server; verify origin exposure from an authorized origin-side vantage point."
            if edge_provider else
            "Open-port observations are tied to the hostname's resolved network path; origin attribution is not independently verified."
        ),
    }
    if edge_provider:
        for item in findings:
            if item.get("type") == "exposed_service":
                original_severity = item.get("severity")
                item["severity"] = "INFO"
                item["description"] += (
                    f" The HTTP layer indicates {edge_provider}; this port may belong to edge infrastructure rather than the application origin."
                )
                item["recommendation"] = (
                    "Verify whether the port is exposed on the actual origin using an authorized origin-side inventory; do not infer origin exposure from a CDN edge response."
                )
                item["evidence"]["original_edge_observation_severity"] = original_severity
                item["evidence"]["edge_provider_hint"] = edge_provider

    # TLS review on the URL port and common HTTPS alternate port, only when TCP is open.
    open_set = {item["port"] for item in open_ports}
    tls_ports = set()
    if parsed.scheme == "https":
        tls_ports.add(parsed.port or 443)
    tls_ports.update(open_set.intersection({443, 8443}))
    for tls_port in sorted(tls_ports):
        try:
            tls_data = _inspect_tls(host, tls_port)
            evidence["tls"][str(tls_port)] = tls_data
            if tls_data["days_remaining"] < 0:
                findings.append(_finding(
                    "TLS certificate expired", "HIGH", "tls_configuration",
                    f"Certificate on port {tls_port} is expired.",
                    "Renew and correctly deploy the certificate.",
                    {"port": tls_port, "days_remaining": tls_data["days_remaining"]},
                ))
            elif tls_data["days_remaining"] <= 30:
                findings.append(_finding(
                    "TLS certificate expires soon", "MEDIUM", "tls_configuration",
                    f"Certificate on port {tls_port} expires in {tls_data['days_remaining']} days.",
                    "Renew the certificate before expiration.",
                    {"port": tls_port, "days_remaining": tls_data["days_remaining"]},
                ))
            if tls_data["protocol"] in ("TLSv1", "TLSv1.1"):
                findings.append(_finding(
                    "Legacy TLS protocol negotiated", "HIGH", "tls_configuration",
                    f"Server negotiated {tls_data['protocol']} on port {tls_port}.",
                    "Disable TLS 1.0/1.1 and require TLS 1.2 or later.",
                    {"port": tls_port, "protocol": tls_data["protocol"]},
                ))
        except Exception as exc:
            evidence["tls"][str(tls_port)] = {"verified": False, "error": str(exc)}
            if tls_port == (parsed.port or 443) and parsed.scheme == "https":
                findings.append(_finding(
                    "TLS verification failed", "HIGH", "tls_configuration",
                    str(exc), "Investigate certificate validity and hostname matching.",
                    {"port": tls_port},
                ))

    from .web_checks import run_safe_web_checks
    web_recon = run_safe_web_checks(url)
    evidence["web_recon"] = web_recon
    for item in web_recon.get("findings", []):
        findings.append(_finding(item["title"], item["severity"], item["type"],
            item["description"], item["recommendation"], item.get("evidence")))

    findings.sort(key=lambda item: SEVERITY_ORDER.get(item["severity"], 0), reverse=True)
    counts = {level: sum(1 for item in findings if item["severity"] == level)
              for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    return {
        "project": "CodyEgy", "version": "5.0.0",
        "scan_time_utc": utc_now(), "target": redact_url(url),
        "assessment_type": "authorized_bounded_surface_and_configuration_assessment",
        "scope": {
            "active_target": host, "port_profile": "25 common TCP ports",
            "subdomain_discovery": "passive Certificate Transparency only",
            "authorization_confirmed": True,
        },
        "summary": {
            "resolved_ips": addresses, "subdomain_candidates": len(subdomains),
            "open_tcp_ports": [item["port"] for item in open_ports],
            "findings_total": len(findings), "severity_counts": counts,
        },
        "findings": findings, "evidence": evidence,
        "limitations": [
            "This is a bounded defensive surface review, not a full penetration test.",
            "Only 25 common TCP ports are checked; UDP, full-range scans and service exploitation are not performed.",
            "Only the explicitly supplied hostname is actively probed. Certificate Transparency names are passive candidates.",
            "SSH review is limited to TCP reachability and an unauthenticated identification banner; no login or brute force is attempted.",
            "No exploit payloads, credential attacks, authenticated tests, crawling, or data extraction are performed.",
            "A port, banner, missing header, or version string is not proof of an exploitable vulnerability.",
            "When a CDN/WAF edge is detected, port findings are downgraded to informational until origin-side attribution is verified.",
            "CVSS scores are not fabricated; findings are severity-ranked observations with evidence and remediation.",
            "Use a dedicated, authorized penetration-testing engagement for authenticated validation and exploitability assessment.",
        ],
    }

def _search_url(base: str, query: str) -> str:
    return base.format(q=urllib.parse.quote(query, safe=""))


PUBLIC_OSINT_PLATFORMS = [
    ("Facebook", "facebook.com"),
    ("Instagram", "instagram.com"),
    ("TikTok", "tiktok.com"),
    ("Snapchat", "snapchat.com"),
    ("YouTube", "youtube.com"),
    ("X", "x.com"),
    ("LinkedIn", "linkedin.com"),
    ("Reddit", "reddit.com"),
    ("GitHub", "github.com"),
    ("GitLab", "gitlab.com"),
    ("Pinterest", "pinterest.com"),
    ("Tumblr", "tumblr.com"),
    ("Medium", "medium.com"),
    ("Substack", "substack.com"),
    ("Twitch", "twitch.tv"),
    ("Kick", "kick.com"),
    ("Discord", "discord.com"),
    ("Telegram", "t.me"),
    ("Mastodon", "mastodon.social"),
    ("Threads", "threads.net"),
    ("Bluesky", "bsky.app"),
    ("Quora", "quora.com"),
    ("Stack Overflow", "stackoverflow.com"),
    ("Hacker News", "news.ycombinator.com"),
    ("Product Hunt", "producthunt.com"),
    ("Behance", "behance.net"),
    ("Dribbble", "dribbble.com"),
    ("DeviantArt", "deviantart.com"),
    ("ArtStation", "artstation.com"),
    ("Flickr", "flickr.com"),
    ("Vimeo", "vimeo.com"),
    ("Dailymotion", "dailymotion.com"),
    ("SoundCloud", "soundcloud.com"),
    ("Spotify", "open.spotify.com"),
    ("Bandcamp", "bandcamp.com"),
    ("Last.fm", "last.fm"),
    ("Mixcloud", "mixcloud.com"),
    ("Goodreads", "goodreads.com"),
    ("Letterboxd", "letterboxd.com"),
    ("IMDb", "imdb.com"),
    ("Steam", "steamcommunity.com"),
    ("Xbox", "xbox.com"),
    ("PlayStation", "playstation.com"),
    ("Roblox", "roblox.com"),
    ("Minecraft", "minecraft.net"),
    ("Itch.io", "itch.io"),
    ("Keybase", "keybase.io"),
    ("ORCID", "orcid.org"),
    ("ResearchGate", "researchgate.net"),
    ("Academia", "academia.edu"),
    ("Google Groups", "groups.google.com"),
    ("Google Sites", "sites.google.com"),
    ("About.me", "about.me"),
    ("Gravatar", "gravatar.com"),
    ("Linktree", "linktr.ee"),
    ("Beacons", "beacons.ai"),
    ("Carrd", "carrd.co"),
    ("Wattpad", "wattpad.com"),
    ("Archive.org", "archive.org"),
    ("Pastebin", "pastebin.com"),
    ("Gist", "gist.github.com"),
    ("CodePen", "codepen.io"),
    ("Replit", "replit.com"),
    ("Glitch", "glitch.com"),
    ("npm", "npmjs.com"),
    ("PyPI", "pypi.org"),
    ("Docker Hub", "hub.docker.com"),
    ("Hugging Face", "huggingface.co"),
    ("Kaggle", "kaggle.com"),
    ("Tableau Public", "public.tableau.com"),
    ("Foursquare", "foursquare.com"),
    ("Yelp", "yelp.com"),
    ("Tripadvisor", "tripadvisor.com"),
    ("Etsy", "etsy.com"),
    ("eBay", "ebay.com"),
    ("Amazon", "amazon.com"),
    ("Mercari", "mercari.com"),
    ("Poshmark", "poshmark.com"),
    ("Depop", "depop.com"),
    ("Vinted", "vinted.com"),
    ("Strava", "strava.com"),
    ("Komoot", "komoot.com"),
    ("AllTrails", "alltrails.com"),
    ("MyFitnessPal", "myfitnesspal.com"),
    ("Duolingo", "duolingo.com"),
    ("Khan Academy", "khanacademy.org"),
    ("Coursera", "coursera.org"),
    ("Udemy", "udemy.com"),
    ("edX", "edx.org"),
    ("Prezi", "prezi.com"),
    ("Slideshare", "slideshare.net"),
    ("Scribd", "scribd.com"),
    ("Issuu", "issuu.com"),
    ("Research Square", "researchsquare.com"),
    ("Zenodo", "zenodo.org"),
    ("Figshare", "figshare.com"),
    ("OSF", "osf.io"),
    ("OpenStreetMap", "openstreetmap.org"),
    ("Buy Me a Coffee", "buymeacoffee.com"),
    ("Patreon", "patreon.com"),
]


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
    # Broad public-web index coverage: these are search leads, never verified account matches.
    for platform_name, domain in PUBLIC_OSINT_PLATFORMS:
        query = f"site:{domain} {quoted}"
        sources.append({
            "name": platform_name,
            "url": _search_url("https://www.google.com/search?q={q}", query),
            "status": "not_checked",
            "coverage_note": "Public search-engine query only; profile or identity not verified.",
        })
    return sources


def _github_username_check(username: str):
    """Check whether a public GitHub user profile exists via the official API."""
    endpoint = "https://api.github.com/users/" + urllib.parse.quote(username, safe="")
    req = urllib.request.Request(
        endpoint,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "CodyEgy-OSINT/4.1 (public profile existence check)",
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
        "user-agent": "CodyEgy-OSINT/4.1 (user-initiated email exposure lookup)",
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


def _search_with_tavily(query, api_key=None):
    body = {"query": query, "max_results": 8, "search_depth": "basic"}
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    req = urllib.request.Request(
        "https://api.tavily.com/search", data=json.dumps(body).encode(),
        headers=headers, method="POST"
    )
    with urllib.request.urlopen(req, timeout=18) as response:
        data = json.loads(response.read(1500000).decode("utf-8", "replace"))
    return [{"title": x.get("title"), "url": x.get("url"), "snippet": x.get("content")}
            for x in data.get("results", [])]


def _search_with_exa(query, api_key):
    body = {"query": query, "type": "auto", "numResults": 8}
    req = urllib.request.Request(
        "https://api.exa.ai/search", data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "x-api-key": api_key}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=18) as response:
        data = json.loads(response.read(1500000).decode("utf-8", "replace"))
    return [{"title": x.get("title"), "url": x.get("url"), "snippet": x.get("text")}
            for x in data.get("results", [])]


def _search_with_serper(query, api_key):
    body = {"q": query, "num": 8}
    req = urllib.request.Request(
        "https://google.serper.dev/search", data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "X-API-KEY": api_key}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=18) as response:
        data = json.loads(response.read(1500000).decode("utf-8", "replace"))
    return [{"title": x.get("title"), "url": x.get("link"), "snippet": x.get("snippet")}
            for x in data.get("organic", [])]


def _search_with_duckduckgo(query):
    from html import unescape
    url = "https://html.duckduckgo.com/html/?q=" + urllib.parse.quote(query)
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (compatible; CodyEgy/4.3; public search)",
        "Accept": "text/html",
    })
    with urllib.request.urlopen(req, timeout=15) as response:
        page = response.read(1200000).decode("utf-8", "replace")
    results = []
    for match in re.finditer(
        r'<a[^>]+class=["\'][^"\']*result__a[^"\']*["\'][^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
        page, re.I | re.S
    ):
        href, title = match.groups()
        title = re.sub(r"<[^>]+>", "", title)
        href = unescape(href)
        if href.startswith("//"):
            href = "https:" + href
        if href.startswith("http"):
            results.append({"title": unescape(title).strip(), "url": href, "snippet": None})
        if len(results) >= 8:
            break
    if not results and ("anomaly" in page.lower() or "captcha" in page.lower()):
        raise RuntimeError("DuckDuckGo returned an anti-bot challenge")
    return results


def _search_with_bing_rss(query):
    import xml.etree.ElementTree as ET
    url = "https://www.bing.com/search?format=rss&q=" + urllib.parse.quote(query)
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (compatible; CodyEgy/4.3; public search)",
        "Accept": "application/rss+xml, application/xml, text/xml",
    })
    with urllib.request.urlopen(req, timeout=15) as response:
        payload = response.read(1200000)
    root = ET.fromstring(payload)
    results = []
    for item in root.findall(".//item")[:8]:
        results.append({
            "title": item.findtext("title"),
            "url": item.findtext("link"),
            "snippet": item.findtext("description"),
        })
    return [x for x in results if x.get("url")]


def _phone_search_variants(value):
    """Return exact international and national digit forms for relevance checks."""
    digits = re.sub(r"\D", "", value)
    variants = {digits}
    if digits.startswith("00"):
        digits = digits[2:]
        variants.add(digits)
    if digits.startswith("20") and len(digits) > 2:
        variants.add("0" + digits[2:])
        variants.add("0020" + digits[2:])
    return variants


def _phone_result_matches(result, value):
    """Only retain phone-search results whose visible title/snippet contains the full number."""
    variants = _phone_search_variants(value)
    text = " ".join(str(result.get(key) or "") for key in ("title", "snippet"))
    for match in re.finditer(r"(?<!\w)\+?\d[\d\s().-]{5,}\d(?!\w)", text):
        candidate = re.sub(r"\D", "", match.group(0))
        if candidate in variants:
            return True
    return False


def _phone_search_queries(value):
    """Build bounded exact queries for international and common Egyptian national forms."""
    digits = re.sub(r"\D", "", value)
    if digits.startswith("00"):
        digits = digits[2:]
    international = "+" + digits if digits else value
    queries = [international]
    if digits.startswith("20") and len(digits) > 2:
        national = "0" + digits[2:]
        queries.extend([national, "0020" + digits[2:]])
    return list(dict.fromkeys('"' + item + '"' for item in queries))


def _public_web_search(kind, value):
    """Try public providers with bounded phone formats; retain only exact visible matches."""
    import os
    queries = _phone_search_queries(value) if kind == "phone" else ['"' + value + '"']
    configured = []
    for name, env_name, searcher in (
        ("Tavily", "TAVILY_API_KEY", _search_with_tavily),
        ("Exa", "EXA_API_KEY", _search_with_exa),
        ("Serper", "SERPER_API_KEY", _search_with_serper),
    ):
        key = os.environ.get(env_name, "").strip()
        if key:
            configured.append((name, lambda q, fn=searcher, k=key: fn(q, k)))
    providers = configured + [
        ("DuckDuckGo", _search_with_duckduckgo),
        ("Bing RSS", _search_with_bing_rss),
    ]
    failures = []
    saw_irrelevant_results = False
    for provider, searcher in providers:
        matched = []
        raw_count = 0
        provider_errors = []
        for query in queries:
            try:
                results = searcher(query) or []
                raw_count += len(results)
                if kind == "phone":
                    matched.extend(item for item in results if _phone_result_matches(item, value))
                else:
                    matched.extend(results)
            except urllib.error.HTTPError as exc:
                status = "rate_limited" if exc.code == 429 else (
                    "blocked" if exc.code in (401, 403, 503) else "provider_error"
                )
                provider_errors.append({"status": status, "http_status": exc.code})
            except Exception as exc:
                provider_errors.append({"status": "provider_error", "detail": type(exc).__name__})
        unique = []
        seen_urls = set()
        for item in matched:
            url = item.get("url")
            key = url or (item.get("title"), item.get("snippet"))
            if key not in seen_urls:
                seen_urls.add(key)
                unique.append(item)
        if unique:
            return {
                "provider": provider, "status": "found", "mode": "public_search",
                "results": unique[:8], "result_count": len(unique[:8]),
                "attempts": failures,
                "note": "Results are public-web leads only; a number match does not prove account ownership.",
                "query_variants_used": len(queries) if kind == "phone" else 1,
            }
        if raw_count:
            saw_irrelevant_results = True
            failures.append({"provider": provider, "status": "irrelevant_results",
                             "result_count": raw_count})
        elif provider_errors:
            failures.append({"provider": provider, **provider_errors[-1]})
        else:
            failures.append({"provider": provider, "status": "no_results"})
    final_status = "no_relevant_matches" if saw_irrelevant_results else (
        "all_providers_failed" if failures else "no_provider_available"
    )
    return {
        "provider": failures[-1]["provider"] if failures else "none",
        "status": final_status,
        "results": [], "result_count": 0, "attempts": failures,
        "note": ("Providers returned pages, but none visibly contained the full queried number."
                 if saw_irrelevant_results else
                 "No search results were retrieved. Search links below are not checked."),
    }

def osint_lookup(kind: str, value: str, allow_external_search: bool = False):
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
        if value.startswith("00"):
            value = "+" + value[2:]
        if not re.fullmatch(r"\+?\d{7,15}", value):
            raise ValueError("Use an international phone format, e.g. +201XXXXXXXXX")
    else:
        raise ValueError("Unsupported OSINT type")

    result = {
        "project": "CodyEgy", "version": "5.0.0", "type": kind, "query": value,
        "public_platform_catalog_count": len(PUBLIC_OSINT_PLATFORMS),
        "created_utc": utc_now(),
        "sources": [{**src, "status": "not_checked", "coverage_note": "Search link only; no automated account verification."}
                    for src in _public_sources(kind, value)],
        "provider_checks": [],
        "limitations": [
            "100 public-platform search queries are supplied; these are search leads, not 100 direct API integrations or a complete crawl.",
            "Search providers are queried only after explicit consent for email and phone searches; links listed below are not themselves checked.",
            "A search result or profile URL does not prove that an account belongs to the queried person.",
            "Private accounts, authentication barriers, credentials, and non-public data are not accessed.",
            "Deep-web and dark-web coverage is not comprehensive. Only explicitly configured, lawful threat-intelligence providers can be queried.",
            "No stolen passwords, credential dumps, or private personal records are collected or displayed."
        ]
    }
    if allow_external_search:
        result["public_web_search"] = _public_web_search(kind, value)
    else:
        result["public_web_search"] = {"provider": "not_started", "status": "consent_required", "results": []}
    if kind == "username":
        result["provider_checks"].append(_github_username_check(value))
    if kind == "email":
        result["provider_checks"].append(_hibp_email_check(value))
    if kind == "phone":
        try:
            import phonenumbers
            parse_value = "+" + value[2:] if value.startswith("00") else value
            number = phonenumbers.parse(parse_value, None)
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
