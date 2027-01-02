"""Exact-host scope controls for authorized web assessments."""
from __future__ import annotations
import ipaddress
import json
import re
import socket
import urllib.parse
from pathlib import Path

def normalize_host(value: str) -> str:
    raw = value.strip().lower().rstrip(".")
    if not raw or any(c.isspace() for c in raw) or "/" in raw or "://" in raw or "*" in raw:
        raise ValueError("Scope entries must be exact hostnames or IP addresses.")
    try:
        return ipaddress.ip_address(raw).compressed
    except ValueError:
        try:
            hostname = raw.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Invalid hostname.") from exc
        if len(hostname) > 253 or not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*",
                hostname):
            raise ValueError("Invalid hostname syntax.")
        return hostname

def load_scope(path: str | Path) -> dict:
    data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    hosts = data.get("allowed_hosts") if isinstance(data, dict) else None
    if not isinstance(hosts, list) or not hosts:
        raise ValueError("Scope JSON must contain a non-empty allowed_hosts list.")
    if any(not isinstance(host, str) for host in hosts):
        raise ValueError("Every allowed_hosts entry must be a string.")
    normalized = sorted({normalize_host(host) for host in hosts})
    return {"project": str(data.get("project", "Authorized assessment")),
            "allowed_hosts": normalized,
            "authorization_reference": str(data.get("authorization_reference", ""))[:200]}

def validate_target(url: str, scope: dict) -> tuple[str, str]:
    parsed = urllib.parse.urlsplit(url if "://" in url else "https://" + url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Target must be a valid HTTP(S) URL without embedded credentials.")
    host = normalize_host(parsed.hostname)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid target port.") from exc
    expected_port = 443 if parsed.scheme == "https" else 80
    if port not in (None, expected_port):
        raise PermissionError("The URL scheme must use its standard port (HTTP 80 or HTTPS 443).")
    if host not in scope.get("allowed_hosts", []):
        raise PermissionError(f"Target {host} is not explicitly listed in the assessment scope.")
    return host, urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))

def resolve_public_addresses(host: str) -> list[str]:
    """Resolve once and reject non-public destinations before any active request."""
    try:
        ipaddress.ip_address(host)
        addresses = [host]
    except ValueError:
        addresses = sorted({item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
    if not addresses:
        raise ValueError("Target did not resolve to an address.")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global:
            raise PermissionError(f"Target resolves to a non-public address ({address}); active web audit blocked.")
    return addresses
