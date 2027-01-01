"""Low-impact HTTP reconnaissance for explicitly authorized web targets."""
from __future__ import annotations
import re
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "CodyEgy/4.2 (authorized defensive assessment)"
SENSITIVE_PATHS = ("/.env", "/.git/HEAD", "/.git/config", "/.DS_Store",
                   "/backup.zip", "/backup.tar.gz", "/phpinfo.php",
                   "/server-status", "/debug", "/actuator")
TECH_HEADERS = {"server": "Server", "x-powered-by": "X-Powered-By",
                "x-aspnet-version": "X-AspNet-Version", "x-generator": "X-Generator"}

def _request(url, method="HEAD", headers=None, timeout=5):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})}, method=method)
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as response:
            body = response.read(262144) if method == "GET" else b""
            return response.status, dict(response.headers.items()), body
    except urllib.error.HTTPError as exc:
        body = exc.read(262144) if method == "GET" else b""
        return exc.code, dict(exc.headers.items()) if exc.headers else {}, body
    except Exception:
        return None, {}, b""

def run_safe_web_checks(raw_url):
    """Metadata-only recon; sensitive paths are probed with HEAD and no body is read."""
    parsed = urllib.parse.urlsplit(raw_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    result = {"technology_hints": {}, "sensitive_path_status": [],
              "javascript_references": [], "public_metadata": {}, "cors": {},
              "findings": [], "methodology": "bounded homepage metadata; fixed status-only HEAD checks; public metadata; one OPTIONS request"}
    status, headers, body = _request(raw_url, "GET", timeout=7)
    if status is not None:
        lower = {k.lower(): v for k, v in headers.items()}
        result["public_metadata"].update({"homepage_status": status, "content_type": lower.get("content-type", "")})
        for key, label in TECH_HEADERS.items():
            if lower.get(key):
                result["technology_hints"][label] = lower[key][:120]
        if result["technology_hints"]:
            result["findings"].append({"title": "Technology metadata disclosed", "severity": "LOW",
                "type": "technology_fingerprint", "description": "HTTP headers disclose server/framework metadata.",
                "recommendation": "Review whether detailed version and framework headers are necessary.",
                "evidence": result["technology_hints"]})
        if "text/html" in lower.get("content-type", "").lower() and body:
            html = body.decode("utf-8", "replace")
            scripts = re.findall(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"'<>]+)["']""", html, re.I)
            result["javascript_references"] = sorted({urllib.parse.urljoin(raw_url, src) for src in scripts})[:30]
            result["public_metadata"]["js_reference_count"] = len(result["javascript_references"])
    for path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt"):
        code, rh, content = _request(origin + path, "GET", timeout=5)
        if code is not None:
            result["public_metadata"][path] = {"status": code, "bytes_sampled": len(content),
                "content_type": next((v for k, v in rh.items() if k.lower() == "content-type"), "")}
        time.sleep(0.15)
    for path in SENSITIVE_PATHS:
        code, _, _ = _request(origin + path, "HEAD", timeout=4)
        record = {"path": path, "status": code}
        result["sensitive_path_status"].append(record)
        if code == 200:
            result["findings"].append({"title": f"Potentially exposed sensitive path: {path}",
                "severity": "HIGH" if path in ("/.env", "/.git/HEAD", "/.git/config") else "MEDIUM",
                "type": "exposed_file_check",
                "description": "HEAD returned HTTP 200 for a commonly sensitive path; no response body was fetched.",
                "recommendation": "Restrict public access and verify the path does not expose secrets or internal diagnostics.",
                "evidence": record})
        time.sleep(0.15)
    cors_status, cors_headers, _ = _request(raw_url, "OPTIONS",
        headers={"Origin": "https://codyegy.invalid", "Access-Control-Request-Method": "GET"}, timeout=5)
    cors = {k.lower(): v for k, v in cors_headers.items()}
    result["cors"] = {"status": cors_status, "allow_origin": cors.get("access-control-allow-origin"),
        "allow_credentials": cors.get("access-control-allow-credentials"), "test_origin": "https://codyegy.invalid"}
    if result["cors"]["allow_origin"] == "https://codyegy.invalid":
        result["findings"].append({"title": "CORS reflects an arbitrary test origin", "severity": "MEDIUM",
            "type": "cors_configuration", "description": "The OPTIONS response reflected a synthetic origin; this alone does not prove data exposure.",
            "recommendation": "Use an explicit trusted-origin allowlist and review credentialed cross-origin access.",
            "evidence": result["cors"]})
    return result
