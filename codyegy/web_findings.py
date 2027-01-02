"""Normalized, evidence-oriented web finding records."""
from __future__ import annotations
from datetime import datetime, timezone
import hashlib
import json

SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
STATUSES = {"confirmed", "potential", "needs_review", "false_positive", "fixed"}

def make_finding(*, title: str, severity: str, category: str, asset: str,
                 description: str, recommendation: str, evidence: dict | None = None,
                 status: str = "potential", confidence: str = "medium",
                 references: list[str] | None = None) -> dict:
    severity, status = severity.upper(), status.lower()
    if severity not in SEVERITIES:
        raise ValueError(f"Unsupported severity: {severity}")
    if status not in STATUSES:
        raise ValueError(f"Unsupported finding status: {status}")
    if confidence not in {"low", "medium", "high"}:
        raise ValueError("confidence must be low, medium, or high")
    payload = {"asset": asset.strip(), "category": category.strip(),
               "title": title.strip(), "evidence": evidence or {}}
    stable = hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:12]
    return {"id": f"WEB-{stable.upper()}", "title": title.strip(),
            "severity": severity, "status": status, "confidence": confidence,
            "category": category.strip(), "asset": asset.strip(),
            "description": description.strip(), "recommendation": recommendation.strip(),
            "evidence": evidence or {}, "references": references or [],
            "detected_at": datetime.now(timezone.utc).isoformat()}

def summarize(findings: list[dict]) -> dict:
    counts = {level: sum(1 for item in findings if item.get("severity") == level)
              for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    return {"total": len(findings), "severity_counts": counts,
            "confirmed": sum(item.get("status") == "confirmed" for item in findings),
            "potential": sum(item.get("status") == "potential" for item in findings),
            "needs_review": sum(item.get("status") == "needs_review" for item in findings)}
