"""Local, evidence-minimizing comparison of two CodyEgy assessment reports."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any


def _target(report: dict[str, Any]) -> str:
    scope = report.get("scope") if isinstance(report.get("scope"), dict) else {}
    value = report.get("target") or report.get("domain") or report.get("ip") or scope.get("active_target") or ""
    return str(value).strip().lower().rstrip("/")


def _normal(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip().casefold()


def _finding_map(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    findings = report.get("findings", [])
    if not isinstance(findings, list):
        raise ValueError("Report findings must be a list.")
    result: dict[str, dict[str, Any]] = {}
    for item in findings:
        if not isinstance(item, dict):
            continue
        title = _normal(item.get("title"))
        if not title:
            continue
        asset = _normal(item.get("asset") or item.get("url") or _target(report))
        category = _normal(item.get("type") or item.get("category"))
        seed = json.dumps([category, asset, title], ensure_ascii=False, separators=(",", ":"))
        finding_id = "F-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16].upper()
        if finding_id in result:
            raise ValueError("Duplicate finding identity; add distinct titles or asset values before comparing.")
        result[finding_id] = {
            "id": finding_id,
            "title": str(item.get("title", "")),
            "asset": str(item.get("asset") or item.get("url") or _target(report)),
            "severity": str(item.get("severity", "INFO")).upper(),
            "status": str(item.get("status", "not specified")),
            "description": str(item.get("description", "")),
            "recommendation": str(item.get("recommendation", "")),
        }
    return result


def compare_reports(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare reports without copying raw evidence, credentials, or request data."""
    if not isinstance(baseline, dict) or not isinstance(current, dict):
        raise ValueError("Both report roots must be JSON objects.")
    old_target, new_target = _target(baseline), _target(current)
    if old_target and new_target and old_target != new_target:
        raise ValueError("Reports target different assets; refusing cross-target comparison.")
    old, new = _finding_map(baseline), _finding_map(current)
    added, resolved, changed, unchanged = [], [], [], []
    for finding_id in sorted(new.keys() - old.keys()):
        added.append(new[finding_id])
    for finding_id in sorted(old.keys() - new.keys()):
        resolved.append(old[finding_id])
    fields = ("severity", "status", "description", "recommendation")
    for finding_id in sorted(old.keys() & new.keys()):
        before, after = old[finding_id], new[finding_id]
        differences = {field: {"before": before[field], "after": after[field]}
                       for field in fields if before[field] != after[field]}
        if differences:
            changed.append({"id": finding_id, "title": after["title"],
                            "asset": after["asset"], "changes": differences})
        else:
            unchanged.append({"id": finding_id, "title": after["title"], "asset": after["asset"]})
    return {
        "project": "CodyEgy",
        "module": "assessment_history_comparison",
        "target": new_target or old_target or "not specified",
        "baseline_created_utc": baseline.get("created_utc") or baseline.get("timestamp"),
        "current_created_utc": current.get("created_utc") or current.get("timestamp"),
        "summary": {"added": len(added), "resolved": len(resolved),
                    "changed": len(changed), "unchanged": len(unchanged)},
        "added": added,
        "resolved": resolved,
        "changed": changed,
        "unchanged": unchanged,
        "limitations": [
            "Finding identity is derived from category, asset and normalized title; title changes may appear as resolved plus added.",
            "Only report fields are compared; this is not proof that a vulnerability was exploited or fully remediated.",
            "Raw evidence and arbitrary report fields are intentionally excluded from comparison output.",
        ],
    }


def compare_report_files(baseline_path: str | Path, current_path: str | Path,
                         output_path: str | Path) -> str:
    """Load two local JSON reports and atomically write a minimized comparison."""
    baseline_file, current_file = Path(baseline_path).expanduser(), Path(current_path).expanduser()
    for path in (baseline_file, current_file):
        if not path.is_file():
            raise FileNotFoundError(f"Report not found: {path}")
        if path.stat().st_size > 10 * 1024 * 1024:
            raise ValueError("Report exceeds the 10 MB comparison limit.")
    baseline = json.loads(baseline_file.read_text(encoding="utf-8"))
    current = json.loads(current_file.read_text(encoding="utf-8"))
    result = compare_reports(baseline, current)
    destination = Path(output_path).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=destination.name + ".", suffix=".tmp",
                                     dir=str(destination.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        os.replace(temporary, destination)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return str(destination)
