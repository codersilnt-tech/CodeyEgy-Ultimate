"""Local-first OSINT helpers: image metadata/search, domain/IP context and exposure checks.

External lookups are opt-in and are limited to public information. Search links are
leads, not verified matches. No face recognition, identity inference or account access.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import mimetypes
import os
import re
import socket
import struct
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

USER_AGENT = "CodyEgy-Ultimate/5.0 (+public-source-OSINT)"
IMAGE_SEARCH_ENGINES = {
    "Google Lens": "https://lens.google.com/upload",
    "Bing Visual Search": "https://www.bing.com/visualsearch",
    "TinEye": "https://tineye.com/",
    "Yandex Images": "https://yandex.com/images/",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _http_json(url: str, headers: dict[str, str] | None = None, timeout: int = 12) -> Any:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read(2_000_001)
    if len(raw) > 2_000_000:
        raise ValueError("Provider response exceeded the 2 MB safety limit.")
    return json.loads(raw.decode("utf-8"))


def _safe_file(path: str | Path, max_bytes: int = 20 * 1024 * 1024) -> Path:
    p = Path(path).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"Image/file not found: {p}")
    if p.stat().st_size > max_bytes:
        raise ValueError(f"File exceeds the {max_bytes // (1024 * 1024)} MB analysis limit.")
    return p


def image_intelligence(path: str | Path, run_ocr: bool = False) -> dict[str, Any]:
    """Analyze a local image without uploading it to a third-party service."""
    p = _safe_file(path)
    digest = hashlib.sha256()
    with p.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    result: dict[str, Any] = {
        "project": "CodyEgy", "module": "image_intelligence", "created_utc": _now(),
        "file": {"name": p.name, "size_bytes": p.stat().st_size,
                 "mime_type": mimetypes.guess_type(p.name)[0] or "application/octet-stream",
                 "sha256": digest.hexdigest()},
        "metadata": {}, "perceptual_hash": None, "ocr": {"status": "not_requested"},
        "limitations": ["Metadata may be absent, stripped or edited and is not proof of origin or location.",
                        "Perceptual hashes are similarity hints, not proof that two files are identical.",
                        "No face recognition or identity inference is performed."],
    }
    try:
        from PIL import Image, ExifTags
        with Image.open(p) as img:
            exif = img.getexif()
            tags = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif.items()}
            safe_tags = {}
            for key in ("Make", "Model", "Software", "DateTime", "DateTimeOriginal",
                        "DateTimeDigitized", "Orientation", "ImageDescription", "Artist"):
                if key in tags:
                    safe_tags[key] = str(tags[key])[:500]
            gps = exif.get_ifd(ExifTags.IFD.GPSInfo) if hasattr(ExifTags, "IFD") else {}
            if gps:
                safe_tags["GPS_metadata_present"] = True
            result["metadata"] = {"format": img.format, "mode": img.mode,
                                  "width": img.width, "height": img.height,
                                  "exif": safe_tags}
            gray = img.convert("L").resize((8, 8))
            pixels = list(gray.getdata())
            avg = sum(pixels) / len(pixels)
            bits = sum((1 << i) for i, value in enumerate(pixels) if value >= avg)
            result["perceptual_hash"] = f"{bits:016x}"
    except ImportError:
        result["metadata"] = {"status": "Pillow_not_installed",
                              "note": "Install the optional image extra for dimensions and EXIF parsing."}
    except Exception as exc:
        result["metadata"] = {"status": "unavailable", "note": str(exc)[:300]}
    if run_ocr:
        try:
            import pytesseract
            from PIL import Image
            result["ocr"] = {"status": "completed", "text": pytesseract.image_to_string(Image.open(p))[:12000]}
        except ImportError:
            result["ocr"] = {"status": "not_configured", "note": "Install pytesseract and the Tesseract system binary."}
        except Exception as exc:
            result["ocr"] = {"status": "error", "note": str(exc)[:300]}
    return result


def image_search_sources(path: str | Path) -> dict[str, Any]:
    """Return official/manual search entry points; this does not upload the image."""
    p = _safe_file(path)
    return {
        "project": "CodyEgy", "module": "reverse_image_search", "created_utc": _now(),
        "local_image": {"name": p.name, "size_bytes": p.stat().st_size,
                        "sha256": hashlib.sha256(p.read_bytes()).hexdigest()},
        "engines": [{"name": name, "url": url, "status": "manual_upload_required",
                     "note": "Open the official service and select the local image yourself."}
                    for name, url in IMAGE_SEARCH_ENGINES.items()],
        "limitations": ["No image is transmitted by CodyEgy.", "Provider APIs, quotas and upload workflows vary.",
                        "Search results are candidate matches and must be independently reviewed."],
    }



def _domain_dns_posture(domain: str) -> dict[str, Any]:
    """Collect bounded public DNS records useful for passive domain OSINT."""
    try:
        import dns.resolver
    except ImportError:
        return {"status": "optional_dependency_missing",
                "install": "pip install 'codyegy[osint]'",
                "note": "Install dnspython to query MX, NS, TXT, CAA and DMARC records."}
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2.0
    resolver.lifetime = 4.0
    records: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    for record_type, name in (
        ("A", domain), ("AAAA", domain), ("MX", domain), ("NS", domain),
        ("TXT", domain), ("CAA", domain), ("TXT", "_dmarc." + domain),
    ):
        key = "DMARC_TXT" if name.startswith("_dmarc.") else record_type
        try:
            answer = resolver.resolve(name, record_type, raise_on_no_answer=False)
            values = []
            if answer.rrset is not None:
                for item in answer:
                    values.append(item.to_text()[:500])
            records[key] = values[:30]
        except Exception as exc:
            errors[key] = type(exc).__name__
    root_txt = " ".join(records.get("TXT", [])).lower()
    dmarc_txt = " ".join(records.get("DMARC_TXT", [])).lower()
    spf_records = [item for item in records.get("TXT", []) if "v=spf1" in item.lower()]
    dmarc_records = [item for item in records.get("DMARC_TXT", []) if "v=dmarc1" in item.lower()]
    dmarc_policy = None
    if dmarc_records:
        match = re.search(r"(?:^|;)\\s*p\\s*=\\s*(none|quarantine|reject)", dmarc_txt)
        dmarc_policy = match.group(1) if match else "unspecified"
    return {
        "status": "completed",
        "records": records,
        "errors": errors,
        "email_security": {
            "spf_present": bool(spf_records),
            "spf_record_count": len(spf_records),
            "dmarc_present": bool(dmarc_records),
            "dmarc_policy": dmarc_policy,
            "mx_record_count": len(records.get("MX", [])),
            "note": "DNS posture observations only; SPF/DMARC absence or policy is not proof of compromise.",
        },
        "limitations": [
            "DNS answers may be cached, filtered, split-horizon, or provider-specific.",
            "DKIM selectors are not guessed or brute-forced; no mail is sent.",
        ],
    }

def domain_intelligence(domain: str) -> dict[str, Any]:
    host = domain.strip().lower().rstrip(".")
    if "://" in host:
        host = urllib.parse.urlsplit(host).hostname or ""
    if not host or len(host) > 253 or not re.fullmatch(r"[a-z0-9.-]+", host) or ".." in host:
        raise ValueError("Enter a valid domain name.")
    try:
        answers = sorted({item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
    except OSError as exc:
        answers = []
        dns_error = str(exc)
    else:
        dns_error = None
    rdap = None
    rdap_error = None
    try:
        rdap = _http_json("https://rdap.org/domain/" + urllib.parse.quote(host, safe="."))
    except Exception as exc:
        rdap_error = str(exc)[:300]
    return {"project": "CodyEgy", "module": "domain_intelligence", "created_utc": _now(),
            "domain": host, "resolved_addresses": answers, "dns_error": dns_error,
            "rdap": rdap, "rdap_error": rdap_error,
            "dns_posture": _domain_dns_posture(host),
            "limitations": ["RDAP data depends on registry publication and may omit fields.",
                            "This is passive/public inventory, not a security or ownership verification."]}


def ip_intelligence(value: str) -> dict[str, Any]:
    address = ipaddress.ip_address(value.strip())
    if address.is_global:
        data = None
        error = None
        try:
            data = _http_json(f"https://rdap.org/ip/{address}")
        except Exception as exc:
            error = str(exc)[:300]
    else:
        data, error = None, "RDAP lookup skipped for non-global address."
    return {"project": "CodyEgy", "module": "ip_intelligence", "created_utc": _now(),
            "ip": str(address), "version": address.version, "is_global": address.is_global,
            "is_private": address.is_private, "is_reserved": address.is_reserved,
            "rdap": data, "rdap_error": error,
            "limitations": ["RDAP registration data is not geolocation and does not identify an end user."]}


def email_exposure(email: str, allow_external: bool = False) -> dict[str, Any]:
    value = email.strip()
    if len(value) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
        raise ValueError("Enter a syntactically valid email address.")
    domain = value.rsplit("@", 1)[1].lower()
    result = {"project": "CodyEgy", "module": "email_exposure", "created_utc": _now(),
              "email": value, "provider": "Have I Been Pwned",
              "status": "not_checked", "breaches": [],
              "limitations": ["A breach listing does not prove current account compromise.",
                              "No password or authentication secret is requested or tested."]}
    if not allow_external:
        result["note"] = "External lookup requires explicit user confirmation."
        return result
    key = os.environ.get("HIBP_API_KEY", "").strip()
    if not key:
        result["status"] = "not_configured"
        result["note"] = "Set HIBP_API_KEY from your own Have I Been Pwned subscription."
        return result
    url = "https://haveibeenpwned.com/api/v3/breachedaccount/" + urllib.parse.quote(value, safe="")
    request = urllib.request.Request(url, headers={"hibp-api-key": key, "User-Agent": USER_AGENT,
                                                    "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            raw = response.read(1_000_000)
        breaches = json.loads(raw.decode("utf-8"))
        result.update(status="results_returned", breaches=[
            {k: item.get(k) for k in ("Name", "Title", "Domain", "BreachDate", "AddedDate", "DataClasses")}
            for item in breaches[:100]])
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            result["status"] = "no_breaches_returned"
        elif exc.code == 401:
            result["status"] = "authentication_failed"
        elif exc.code == 429:
            result["status"] = "rate_limited"
        else:
            result.update(status="provider_error", note=f"HTTP {exc.code}")
    except Exception as exc:
        result.update(status="provider_error", note=str(exc)[:300])
    return result


def username_sources(value: str) -> dict[str, Any]:
    from .core import osint_lookup
    return osint_lookup("username", value)


def phone_sources(value: str) -> dict[str, Any]:
    from .core import osint_lookup
    return osint_lookup("phone", value)


def save_intelligence_report(data: dict[str, Any], directory: str = "reports") -> str:
    from .core import save_report
    return save_report(data, directory)


def export_html_report(json_path: str | Path, output_path: str | Path | None = None) -> str:
    """Render a standalone, escaped HTML assessment report from local JSON."""
    import html

    source = _safe_file(json_path, max_bytes=10 * 1024 * 1024)
    data = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Report root must be a JSON object.")

    def esc(value: Any) -> str:
        if value is None:
            return "—"
        if isinstance(value, (dict, list)):
            value = json.dumps(value, indent=2, ensure_ascii=False)
        return html.escape(str(value), quote=True)

    def has_arabic(value: Any) -> bool:
        if isinstance(value, dict):
            return any(has_arabic(k) or has_arabic(v) for k, v in value.items())
        if isinstance(value, list):
            return any(has_arabic(item) for item in value)
        return isinstance(value, str) and any(0x0600 <= ord(char) <= 0x06ff for char in value)

    title_text = str(data.get("module") or data.get("assessment_type") or "CodyEgy report")
    title = esc(title_text)
    findings = data.get("findings", [])
    if not isinstance(findings, list):
        findings = []
    summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
    counts = summary.get("severity_counts") if isinstance(summary.get("severity_counts"), dict) else {}
    levels = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    cards = "".join(
        f'<section class="metric"><span>{level}</span><strong>{esc(counts.get(level, 0))}</strong></section>'
        for level in levels
    )
    rows = []
    for index, item in enumerate(findings, 1):
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity", "INFO")).upper()
        rows.append(
            '<article class="finding">'
            f'<div class="finding-head"><span class="pill {html.escape(severity.lower(), quote=True)}">{esc(severity)}</span>'
            f'<span class="finding-id">{esc(item.get("id", f"F-{index:03d}"))}</span></div>'
            f'<h2>{esc(item.get("title", "Untitled finding"))}</h2>'
            f'<p>{esc(item.get("description", ""))}</p>'
            f'<p><b>Status:</b> {esc(item.get("status", "not specified"))} '
            f'<b>Asset:</b> {esc(item.get("asset", "not specified"))}</p>'
            f'<details><summary>Evidence and remediation</summary>'
            f'<h3>Evidence</h3><pre dir="auto">{esc(item.get("evidence", "Not supplied"))}</pre>'
            f'<h3>Recommendation</h3><p>{esc(item.get("recommendation", "Not supplied"))}</p>'
            '</details></article>'
        )
    if not rows:
        rows.append('<p class="empty">No findings were recorded by the checks performed.</p>')
    limitations = data.get("limitations", [])
    limitation_html = "".join(f"<li>{esc(item)}</li>" for item in limitations) if isinstance(limitations, list) else ""
    rtl = has_arabic(data)
    direction = "rtl" if rtl else "ltr"
    language = "ar" if rtl else "en"
    target = esc(data.get("target") or data.get("domain") or data.get("ip") or "Not specified")
    created = esc(data.get("created_utc") or data.get("timestamp") or "Not supplied")
    total = esc(summary.get("total", len(findings)))
    document = f"""<!doctype html>
<html lang="{language}" dir="{direction}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — CodyEgy</title>
<style>
:root{{--bg:#0b1220;--panel:#132238;--line:#29425e;--text:#e7eef8;--muted:#a9bdd2;--accent:#54d6ff}}
*{{box-sizing:border-box}}body{{font:15px/1.65 system-ui,sans-serif;background:var(--bg);color:var(--text);margin:0;padding:28px}}
main{{max-width:1050px;margin:auto}}header,.panel,.finding{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:20px;margin-bottom:16px}}
h1{{color:var(--accent);margin:0 0 8px}}h2{{font-size:1.12rem;margin:12px 0 4px}}h3{{font-size:.95rem;color:var(--accent)}}
.meta{{color:var(--muted);overflow-wrap:anywhere}}.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(115px,1fr));gap:10px}}
.metric{{background:#0d192a;border:1px solid var(--line);border-radius:10px;padding:12px;display:flex;justify-content:space-between;gap:8px}}
.metric span{{font-size:.78rem;color:var(--muted)}}.metric strong{{font-size:1.2rem}}
.finding-head{{display:flex;justify-content:space-between;align-items:center;gap:10px}}.pill{{border-radius:20px;padding:2px 10px;font-size:.78rem;font-weight:700;background:#30445b}}
.pill.critical,.pill.high{{background:#652b35}}.pill.medium{{background:#66502a}}.pill.low{{background:#24516a}}
.finding-id{{color:var(--muted);font-family:monospace}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#0b1727;border:1px solid var(--line);border-radius:8px;padding:12px;max-height:360px;overflow:auto;text-align:start}}
summary{{cursor:pointer;color:var(--accent)}}.empty{{color:var(--muted)}}li{{margin:6px 0}}footer{{color:var(--muted);font-size:.8rem;text-align:center;margin-top:24px}}
@media print{{body{{background:#fff;color:#111;padding:0}}header,.panel,.finding{{background:#fff;color:#111;border:1px solid #bbb;break-inside:avoid}}.meta,footer{{color:#444}}pre{{background:#f4f4f4;color:#111}}details{{display:block}}}}
</style></head>
<body><main>
<header><h1>CodyEgy Security Assessment</h1><div class="meta">{title}</div>
<p><b>Target:</b> {target}</p><p><b>Generated:</b> {created}</p>
<p><b>Total findings:</b> {total}</p></header>
<section class="panel"><h2>Executive summary</h2><div class="metrics">{cards}</div></section>
<section><h2>Detailed findings</h2>{''.join(rows)}</section>
<section class="panel"><h2>Scope and limitations</h2><ul>{limitation_html}</ul></section>
<footer>Confidential — CodyEgy | Generated locally; validate findings before client delivery.</footer>
</main></body></html>"""
    destination = Path(output_path).expanduser() if output_path else source.with_suffix(".html")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(document, encoding="utf-8")
    return str(destination)
