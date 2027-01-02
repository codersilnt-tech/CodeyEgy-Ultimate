"""Offline Android APK static metadata and manifest review.

This module never installs, executes, decompiles DEX bytecode, or uploads APKs.
The optional Androguard dependency is imported only when this feature is invoked.
"""
from __future__ import annotations

import hashlib
import importlib
import zipfile
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")


def _attr(element: ET.Element, name: str, default: str = "") -> str:
    return element.attrib.get(ANDROID_NS + name, default)


def _bool(value: str) -> bool | None:
    if value.lower() == "true":
        return True
    if value.lower() == "false":
        return False
    return None


def _finding(severity: str, title: str, description: str, recommendation: str,
             evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"severity": severity, "title": title, "description": description,
            "recommendation": recommendation, "evidence": evidence or {}}


def _certificate_metadata(apk: Any) -> list[dict[str, str]]:
    """Return public certificate identity/fingerprint only, never private key material."""
    result: list[dict[str, str]] = []
    try:
        certificates = apk.get_certificates()
    except Exception:
        return result
    for cert in certificates or []:
        item: dict[str, str] = {}
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            item["sha256"] = cert.fingerprint(hashes.SHA256()).hex()
            item["subject"] = cert.subject.rfc4514_string()
            item["issuer"] = cert.issuer.rfc4514_string()
            item["not_before"] = cert.not_valid_before_utc.isoformat()
            item["not_after"] = cert.not_valid_after_utc.isoformat()
            item["serial_number"] = format(cert.serial_number, "x")
            result.append(item)
        except Exception:
            # Certificate parsing is supplemental; do not fail the manifest audit.
            continue
    return result


def analyze_apk(path: str | Path) -> dict[str, Any]:
    """Analyze APK metadata and manifest locally using optional Androguard."""
    apk_path = Path(path).expanduser()
    if not apk_path.is_file():
        raise FileNotFoundError(f"APK not found: {apk_path}")
    if apk_path.stat().st_size > 512 * 1024 * 1024:
        raise ValueError("APK exceeds the 512 MB analysis limit.")
    if not zipfile.is_zipfile(apk_path):
        raise ValueError("Input is not a valid APK/ZIP archive.")
    try:
        apk_module = importlib.import_module("androguard.core.apk")
        APK = apk_module.APK
    except ImportError as exc:
        raise RuntimeError(
            "APK analysis requires the optional dependency. Install with: pip install 'codyegy[android]'"
        ) from exc

    digest = hashlib.sha256()
    with apk_path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)

    try:
        parsed = APK(str(apk_path), skip_analysis=True)
        manifest = parsed.get_android_manifest_xml()
    except Exception as exc:
        raise ValueError(f"Unable to parse APK AndroidManifest.xml: {exc}") from exc
    if manifest is None:
        raise ValueError("APK does not contain a readable AndroidManifest.xml.")

    package_name = parsed.get_package() or ""
    version_name = parsed.get_android_version_name() or ""
    version_code = parsed.get_android_version_code() or ""
    min_sdk = parsed.get_min_sdk_version() or ""
    target_sdk = parsed.get_target_sdk_version() or ""
    application = manifest.find("application")
    if application is None:
        raise ValueError("AndroidManifest.xml has no application element.")

    debuggable = _bool(_attr(application, "debuggable"))
    allow_backup = _bool(_attr(application, "allowBackup"))
    uses_cleartext = _bool(_attr(application, "usesCleartextTraffic"))
    network_config = _attr(application, "networkSecurityConfig")
    permissions = sorted(set(parsed.get_permissions() or []))

    components: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for tag in COMPONENT_TAGS:
        for element in application.findall(tag):
            exported_raw = _attr(element, "exported")
            intent_filters = len(element.findall("intent-filter"))
            permission = _attr(element, "permission") or _attr(application, "permission")
            item = {
                "type": tag,
                "name": _attr(element, "name"),
                "exported": _bool(exported_raw),
                "exported_declared": bool(exported_raw),
                "permission": permission or None,
                "intent_filter_count": intent_filters,
                "enabled": _bool(_attr(element, "enabled")),
            }
            components.append(item)
            if item["exported"] is True and not permission:
                findings.append(_finding(
                    "MEDIUM", f"Exported {tag} without an explicit permission",
                    "The component is externally reachable and does not declare an access permission. This may be intentional; review its entry points and input validation.",
                    "Restrict exported components where possible and enforce authorization inside every externally reachable operation.",
                    {"component": item["name"], "intent_filters": intent_filters},
                ))

    if debuggable is True:
        findings.append(_finding(
            "HIGH", "Application is debuggable",
            "The manifest explicitly enables android:debuggable, which is generally inappropriate for production builds.",
            "Disable debuggable in production release variants and verify the final packaged manifest.",
        ))
    if uses_cleartext is True:
        findings.append(_finding(
            "HIGH", "Cleartext traffic is enabled",
            "The manifest explicitly permits cleartext network traffic, which can expose data to interception on untrusted networks.",
            "Disable cleartext traffic and configure narrowly scoped exceptions only when essential.",
        ))
    if allow_backup is True:
        findings.append(_finding(
            "LOW", "Application backup is enabled",
            "The manifest allows application backup. Whether sensitive data is included depends on backup rules and Android version.",
            "Review data sensitivity and backup/data-extraction rules; exclude secrets and sensitive local state.",
        ))
    if target_sdk and target_sdk.isdigit() and int(target_sdk) < 28:
        findings.append(_finding(
            "MEDIUM", "Legacy target Android SDK",
            "The application targets an older Android API level and may miss newer platform security defaults.",
            "Upgrade targetSdkVersion to a currently supported API after compatibility testing.",
            {"target_sdk": target_sdk},
        ))
    if network_config:
        findings.append(_finding(
            "INFO", "Custom network security configuration referenced",
            "The manifest references a network security configuration resource. This report records the reference but does not fully resolve compiled Android resources.",
            "Review the referenced XML resource for trust anchors, certificate pinning, and cleartext exceptions.",
            {"resource": network_config},
        ))

    certs = _certificate_metadata(parsed)
    if not certs:
        findings.append(_finding(
            "INFO", "Signing certificate metadata unavailable",
            "The parser did not expose a readable signing certificate through the optional certificate API.",
            "Verify APK signing independently with Android build-tools apksigner before distribution.",
        ))

    return {
        "project": "CodyEgy",
        "module": "android_apk_static_analysis",
        "target": package_name or apk_path.name,
        "file": {"name": apk_path.name, "size_bytes": apk_path.stat().st_size,
                 "sha256": digest.hexdigest()},
        "application": {
            "package": package_name, "version_name": version_name,
            "version_code": str(version_code), "min_sdk": str(min_sdk),
            "target_sdk": str(target_sdk), "debuggable": debuggable,
            "allow_backup": allow_backup, "uses_cleartext_traffic": uses_cleartext,
            "network_security_config": network_config or None,
        },
        "permissions": permissions,
        "components": components,
        "signing_certificates": certs,
        "findings": findings,
        "summary": {"permissions": len(permissions), "components": len(components),
                    "findings": len(findings)},
        "limitations": [
            "Static manifest and signing metadata review only; no APK execution or dynamic testing.",
            "Compiled resource contents, DEX behavior, native libraries and runtime traffic are not fully analyzed.",
            "Exported components and permissions require application-context review; findings are indicators, not proof of exploitability.",
            "APK is processed locally and is not uploaded by CodyEgy.",
        ],
    }
