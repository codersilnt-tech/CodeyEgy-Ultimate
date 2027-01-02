from __future__ import annotations

"""Opt-in, bounded integrations for authorized security assessment.

Every active tool is pinned to the exact host in an explicit scope file.
No discovered hostname is added to scope automatically. Commands are passed
as argument arrays (never through a shell), have timeouts, and save local output.
"""
import json
import shutil
import subprocess
import time
import urllib.parse
from pathlib import Path

from .web_scope import resolve_public_addresses

TOOL_NAMES = ("nmap", "testssl", "whatweb", "nuclei", "zap-baseline")


def _load_scope(scope_file: str | Path) -> set[str]:
    path = Path(scope_file).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"Scope file not found: {path}")
    hosts = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip().lower()
        if not line or line.startswith("#"):
            continue
        if "://" in line or "/" in line or ":" in line or any(c.isspace() for c in line):
            raise ValueError(f"Scope entries must be bare hostnames, not URLs, paths, or ports: {line}")
        if line.startswith("*."):
            raise ValueError("Wildcards are not accepted; list each authorized hostname explicitly.")
        hosts.add(line.rstrip("."))
    if not hosts:
        raise ValueError("Scope file contains no authorized hostnames.")
    return hosts


def _tool_path(name: str) -> str | None:
    candidates = {
        "testssl": ("testssl.sh", "testssl"),
        "zap-baseline": ("zap-baseline.py", "zap-baseline"),
    }.get(name, (name,))
    return next((shutil.which(item) for item in candidates if shutil.which(item)), None)


def _commands(tool: str, executable: str, url: str, host: str, profile: str) -> tuple[list[str], int]:
    if tool == "nmap":
        if profile == "deep":
            return ([executable, "-sT", "-sV", "--version-light", "-Pn", "-n",
                     "-p-", "-T2", "--max-rate", "50", "--max-retries", "1",
                     "--host-timeout", "30m", "-oN", "-", host], 1860)
        return ([executable, "-sT", "-sV", "--version-light", "-Pn", "-n",
                 "--top-ports", "1000", "-T2", "--max-rate", "30",
                 "--max-retries", "1", "-oN", "-", host], 900)
    if tool == "testssl":
        return ([executable, "--fast", "--warnings", "batch", "--color", "0",
                 f"{host}:{urllib.parse.urlsplit(url).port or (443 if urllib.parse.urlsplit(url).scheme == 'https' else 80)}"], 600)
    if tool == "whatweb":
        return ([executable, "--no-errors", "--color=never", "--aggression=1", url], 180)
    if tool == "nuclei":
        # Curated HTTP checks only; no fuzzing, headless, code, network or DoS templates.
        return ([executable, "-u", url, "-tags", "misconfig,exposure,ssl,tech",
                 "-exclude-tags", "dos,fuzz,headless,code,network,workflow",
                 "-severity", "info,low,medium,high,critical", "-rl", "2",
                 "-c", "2", "-timeout", "5", "-retries", "1", "-silent", "-jsonl"], 900)
    if tool == "zap-baseline":
        return ([executable, "-t", url, "-m", "2", "-T", "10", "-I"], 900)
    raise ValueError(f"Unsupported tool: {tool}")



class _NoRedirect(__import__("urllib.request").request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def discover_api_descriptions(raw_url: str, timeout: int = 8, max_bytes: int = 1_000_000) -> dict:
    """Check conventional API-description URLs on the exact supplied origin."""
    import urllib.error
    import urllib.request

    parsed = urllib.parse.urlsplit(raw_url if "://" in raw_url else "https://" + raw_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Provide a valid HTTP(S) URL without embedded credentials.")
    # Apply the same public-destination preflight used by the scoped HTTP auditor.
    # This is a preflight guard, not IP pinning; DNS can still change before connect.
    resolve_public_addresses(parsed.hostname.lower().rstrip("."))
    origin = f"{parsed.scheme}://{parsed.netloc}"
    candidates = ("/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs",
                  "/v2/api-docs", "/swagger/v1/swagger.json")
    opener = urllib.request.build_opener(_NoRedirect)
    findings = []
    for path in candidates:
        request = urllib.request.Request(origin + path, headers={
            "User-Agent": "CodyEgy-Authorized-Audit/1.0",
            "Accept": "application/json"}, method="GET")
        try:
            with opener.open(request, timeout=timeout) as response:
                body = response.read(max_bytes + 1)
                if len(body) > max_bytes:
                    findings.append({"path": path, "status": response.status,
                                     "result": "response_too_large"})
                    continue
                item = {"path": path, "status": response.status,
                        "content_type": response.headers.get("Content-Type", "")}
                try:
                    spec = json.loads(body.decode("utf-8"))
                    if isinstance(spec, dict):
                        item["document_type"] = ("openapi" if "openapi" in spec else
                                                 "swagger" if "swagger" in spec else "json")
                        paths = spec.get("paths", {})
                        item["api_path_count"] = len(paths) if isinstance(paths, dict) else 0
                        components = spec.get("components", {})
                        schemes = components.get("securitySchemes", {}) if isinstance(components, dict) else {}
                        if not schemes:
                            schemes = spec.get("securityDefinitions", {})
                        item["security_scheme_names"] = sorted(schemes) if isinstance(schemes, dict) else []
                        global_security = bool(spec.get("security"))
                        item["global_security_declared"] = global_security
                        operations = []
                        for route, methods in (paths.items() if isinstance(paths, dict) else []):
                            if not isinstance(methods, dict):
                                continue
                            for method, operation in methods.items():
                                method_name = str(method).lower()
                                if method_name not in {"get", "post", "put", "patch", "delete", "head", "options", "trace"} or not isinstance(operation, dict):
                                    continue
                                secured = bool(operation["security"]) if "security" in operation else global_security
                                operations.append({"method": method_name.upper(),
                                                   "path": str(route)[:512],
                                                   "security_declared": secured,
                                                   "operation_id": str(operation.get("operationId", ""))[:160]})
                        item["operation_count"] = len(operations)
                        item["operations_without_declared_security"] = sum(
                            1 for operation in operations if not operation["security_declared"])
                        item["operation_inventory"] = operations[:250]
                except (UnicodeDecodeError, json.JSONDecodeError):
                    item["document_type"] = "non_json"
                findings.append(item)
        except urllib.error.HTTPError as exc:
            if exc.code not in (404, 405):
                findings.append({"path": path, "status": exc.code, "result": "http_response"})
        except (urllib.error.URLError, TimeoutError, OSError):
            continue
    return {"origin": origin, "checked_paths": list(candidates), "descriptions": findings,
            "limitations": ["Only conventional API-description locations on the exact supplied origin are checked.",
                            "No API operation is invoked and no authentication bypass is attempted.",
                            "Missing security declarations are observations, not proof of an authorization flaw."]}


def run_advanced_audit(raw_url: str, scope_file: str | Path, tools: list[str],
                       profile: str = "standard", authorized: bool = False,
                       output_dir: str | Path = "reports", api_discovery: bool = False) -> dict:
    """Run explicitly selected low-impact tools against one allowlisted hostname."""
    if not authorized:
        raise PermissionError("Advanced audit requires explicit authorization confirmation.")
    if profile not in {"standard", "deep"}:
        raise ValueError("Profile must be 'standard' or 'deep'.")
    parsed = urllib.parse.urlsplit(raw_url if "://" in raw_url else "https://" + raw_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Provide a valid HTTP(S) URL without embedded credentials.")
    host = parsed.hostname.lower().rstrip(".")
    allowed = _load_scope(scope_file)
    if host not in allowed:
        raise PermissionError(f"Target {host} is not an exact hostname in the supplied scope file.")
    # Refuse loopback/private/link-local/reserved destinations before invoking
    # any external scanner. This is deliberately a preflight check, not a claim
    # of complete DNS-rebinding protection (the subprocess resolves again).
    resolved_addresses = resolve_public_addresses(host)
    selected = list(dict.fromkeys(tools))
    if not selected or any(name not in TOOL_NAMES for name in selected):
        raise ValueError(f"Select one or more supported tools: {', '.join(TOOL_NAMES)}")

    folder = Path(output_dir)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
    results = []
    for name in selected:
        executable = _tool_path(name)
        if not executable:
            results.append({"tool": name, "status": "not_installed",
                            "note": "Install this tool using its official documentation; CodyEgy does not auto-install it."})
            continue
        command, timeout = _commands(name, executable, raw_url if "://" in raw_url else "https://" + raw_url, host, profile)
        started = time.monotonic()
        try:
            proc = subprocess.run(command, capture_output=True, text=True,
                                  errors="replace", timeout=timeout, check=False)
            output = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")
            status = "completed" if proc.returncode == 0 else "completed_with_tool_error"
            result = {"tool": name, "status": status, "return_code": proc.returncode,
                      "duration_seconds": round(time.monotonic() - started, 2),
                      "output_file": f"{name}_{stamp}.txt"}
            (folder / result["output_file"]).write_text(output[:2_000_000], encoding="utf-8")
        except subprocess.TimeoutExpired as exc:
            captured = exc.stdout or ""
            if isinstance(captured, bytes):
                captured = captured.decode("utf-8", "replace")
            result = {"tool": name, "status": "timeout",
                      "duration_seconds": round(time.monotonic() - started, 2),
                      "output_file": f"{name}_{stamp}.txt"}
            (folder / result["output_file"]).write_text(str(captured)[:2_000_000], encoding="utf-8")
        except OSError as exc:
            result = {"tool": name, "status": "execution_error", "error": str(exc)}
        results.append(result)

    api_inventory = discover_api_descriptions(raw_url) if api_discovery else None

    report = {
        "project": "CodyEgy", "assessment_type": "authorized_opt_in_toolchain",
        "target": host, "resolved_addresses": resolved_addresses,
        "profile": profile, "scope_file": str(scope_file),
        "selected_tools": selected, "results": results,
        "api_inventory": api_inventory,
        "limitations": [
            "Only the exact hostname listed in the supplied scope file is targeted.",
            "Non-public IP addresses returned by the preflight DNS lookup are blocked; external tools may resolve DNS again, so this is not complete DNS-rebinding protection.",
            "Discovered subdomains are never added to scope automatically.",
            "Nmap performs TCP checks only; UDP and all-protocol coverage are not included.",
            "Nuclei is restricted to selected HTTP tags and excludes DoS, fuzzing, headless, code, network and workflow templates.",
            "OWASP ZAP baseline is passive/baseline-oriented; it is not an authenticated active scan.",
            "Tool completion is not proof of absence or confirmation of exploitability; review findings manually.",
            "No brute force, credential stuffing, destructive payloads, data extraction or denial-of-service tests are run.",
        ],
    }
    report_path = folder / f"advanced_{host}_{stamp}.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    report["report_file"] = str(report_path)
    return report
