"""Portable HTML and SARIF 2.1.0 exporters for CodyEgy JSON reports."""
from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

_SEVERITY_LEVEL = {"INFO": "note", "LOW": "note", "MEDIUM": "warning",
                   "HIGH": "error", "CRITICAL": "error"}


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    findings = report.get("findings", [])
    rules = {}
    results = []
    for item in findings:
        rule_id = str(item.get("rule_id") or item.get("type") or "codyegy.observation")
        severity = str(item.get("severity", "INFO")).upper()
        rules.setdefault(rule_id, {
            "id": rule_id,
            "shortDescription": {"text": str(item.get("title", rule_id))[:200]},
            "help": {"text": str(item.get("recommendation", "Review this observation."))[:4000]},
            "properties": {"codyegySeverity": severity},
        })
        evidence = item.get("evidence") or {}
        results.append({
            "ruleId": rule_id,
            "level": _SEVERITY_LEVEL.get(severity, "note"),
            "message": {"text": str(item.get("description") or item.get("title") or rule_id)[:4000]},
            "properties": {"severity": severity, "evidence": evidence},
        })
    target = report.get("scope", {}).get("active_target") or report.get("target") or ""
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "CodyEgy", "informationUri": "https://github.com/codersilnt-tech/CodeyEgy-Ultimate",
                     "rules": list(rules.values())}},
            "results": results,
            "properties": {"target": str(target), "reportVersion": str(report.get("version", "4.2.0"))},
        }],
    }


def export_sarif(report: dict[str, Any], output: str | Path) -> str:
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(to_sarif(report), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return str(path)


def export_html(report: dict[str, Any], output: str | Path) -> str:
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    findings = report.get("findings", [])
    rows = []
    for item in findings:
        severity = html.escape(str(item.get("severity", "INFO")))
        title = html.escape(str(item.get("title", "Observation")))
        desc = html.escape(str(item.get("description", "")))
        recommendation = html.escape(str(item.get("recommendation", "")))
        evidence = html.escape(json.dumps(item.get("evidence") or {}, ensure_ascii=False, indent=2))
        rows.append(f"<article><h2>[{severity}] {title}</h2><p>{desc}</p><p><b>Remediation:</b> {recommendation}</p><pre>{evidence}</pre></article>")
    target = html.escape(str(report.get("scope", {}).get("active_target") or report.get("target") or ""))
    document = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CodyEgy Security Assessment</title><style>
body{font:16px system-ui;max-width:1000px;margin:2rem auto;padding:0 1rem;background:#101827;color:#e8eef8}
article{border:1px solid #34445d;border-radius:12px;padding:1rem;margin:1rem 0}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#0b1220;padding:1rem;border-radius:8px}
h1{color:#8cc8ff}h2{font-size:1.1rem}
</style><body><h1>CodyEgy Security Assessment</h1><p>Target: """ + target + "</p>" + "".join(rows) + "</body></html>"
    path.write_text(document, encoding="utf-8")
    return str(path)
