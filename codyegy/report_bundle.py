"""Combine local assessment JSON files into one normalized client report."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .web_findings import summarize


def _target_host(data: dict[str, Any]) -> str:
    scope = data.get("scope")
    if isinstance(scope, dict) and scope.get("active_host"):
        return str(scope["active_host"]).lower().rstrip(".")
    api_inventory = data.get("api_inventory")
    if isinstance(api_inventory, dict) and api_inventory.get("origin"):
        return _target_host({"target": api_inventory["origin"]})
    value = str(data.get("target") or data.get("domain") or data.get("ip") or data.get("origin") or "").strip()
    if not value:
        return ""
    parsed = urlsplit(value if "://" in value else "https://" + value)
    return (parsed.hostname or "").lower().rstrip(".")


def combine_assessment_files(paths: list[str | Path], output_path: str | Path) -> dict[str, Any]:
    if not isinstance(paths, list) or not 2 <= len(paths) <= 10:
        raise ValueError("Provide between 2 and 10 local assessment JSON files.")
    reports = []
    for raw_path in paths:
        path = Path(raw_path).expanduser()
        if not path.is_file() or path.stat().st_size > 10 * 1024 * 1024:
            raise ValueError(f"Assessment report is missing or exceeds 10 MB: {path.name}")
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Assessment report root must be a JSON object: {path.name}")
        host = _target_host(data)
        if not host:
            raise ValueError(f"Assessment report has no identifiable target: {path.name}")
        reports.append((path.name, host, data))
    hosts = {item[1] for item in reports}
    if len(hosts) != 1:
        raise ValueError("All reports must refer to the same exact hostname or IP address.")

    findings_by_key: dict[str, dict[str, Any]] = {}
    components = []
    limitations = []
    for filename, _, data in reports:
        assessment_type = str(data.get("assessment_type") or data.get("module") or "assessment")
        summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
        components.append({"file": filename, "assessment_type": assessment_type,
                           "coverage": data.get("coverage", {}),
                           "summary": summary})
        items = data.get("findings", [])
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                identity = str(item.get("id") or hashlib.sha256(
                    json.dumps({key: item.get(key) for key in ("category", "asset", "title")},
                               sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16])
                findings_by_key[identity] = item
        values = data.get("limitations", [])
        if isinstance(values, list):
            limitations.extend(str(value) for value in values if value)

    findings = list(findings_by_key.values())
    combined = {
        "project": "CodyEgy", "assessment_type": "combined_authorized_security_assessment",
        "target": next(iter(hosts)), "created_utc": datetime.now(timezone.utc).isoformat(),
        "components": components, "findings": findings, "summary": summarize(findings),
        "limitations": list(dict.fromkeys(limitations)),
        "reporting_note": "Combined findings preserve their original status and confidence. Review potential and needs_review items before client delivery.",
    }
    destination = Path(output_path).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=destination.name + ".", suffix=".tmp", dir=str(destination.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(combined, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        os.replace(temporary, destination)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    combined["report_file"] = str(destination)
    return combined
