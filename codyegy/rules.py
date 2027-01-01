"""External YAML-compatible rule loading with a JSON/YAML-safe subset."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_rules(path: str | Path) -> list[dict[str, Any]]:
    """Load a list of rule objects. JSON is accepted as a strict YAML subset.

    PyYAML is optional; if installed, safe_load is used for ordinary YAML.
    """
    source = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(source)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError as exc:
            raise RuntimeError("This rules file uses YAML syntax; install PyYAML or use JSON-compatible YAML.") from exc
        data = yaml.safe_load(source)
    if not isinstance(data, list):
        raise ValueError("Rules document must contain a list")
    for index, rule in enumerate(data):
        if not isinstance(rule, dict) or not isinstance(rule.get("id"), str):
            raise ValueError(f"Rule {index} must be an object with a string id")
        if not isinstance(rule.get("title"), str) or not isinstance(rule.get("severity"), str):
            raise ValueError(f"Rule {index} requires title and severity")
        if rule["severity"].upper() not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ValueError(f"Rule {rule['id']} has unsupported severity")
    return data
