"""Offline, bounded static triage for iOS IPA archives.

This module inspects the IPA ZIP and its Info.plist locally. It does not install,
execute, decrypt, attach to, or modify an iOS application.
"""
from __future__ import annotations

import hashlib
import plistlib
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce": (">", 32), b"\xce\xfa\xed\xfe": ("<", 32),
    b"\xfe\xed\xfa\xcf": (">", 64), b"\xcf\xfa\xed\xfe": ("<", 64),
}
PIE_FLAG = 0x200000


def _finding(severity: str, title: str, description: str, recommendation: str,
             evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"severity": severity, "title": title, "description": description,
            "recommendation": recommendation, "evidence": evidence or {}}


def _macho_review(binary: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {"recognized_macho": False, "pie": None,
                              "stack_canary_symbol_indicators": None}
    if len(binary) < 28 or binary[:4] not in MACHO_MAGICS:
        return result
    endian, bits = MACHO_MAGICS[binary[:4]]
    header_size = 32 if bits == 64 else 28
    if len(binary) < header_size:
        return result
    try:
        flags = struct.unpack(endian + "I", binary[24:28])[0]
    except struct.error:
        return result
    result.update({"recognized_macho": True, "bitness": bits, "pie": bool(flags & PIE_FLAG),
                   "stack_canary_symbol_indicators":
                       (b"_stack_chk_guard" in binary or b"_stack_chk_fail" in binary)})
    return result


def analyze_ipa(path: str | Path) -> dict[str, Any]:
    ipa_path = Path(path).expanduser()
    if not ipa_path.is_file():
        raise FileNotFoundError(f"IPA not found: {ipa_path}")
    size = ipa_path.stat().st_size
    if size > MAX_ARCHIVE_BYTES:
        raise ValueError("IPA exceeds the 512 MB analysis limit.")
    if not zipfile.is_zipfile(ipa_path):
        raise ValueError("Input is not a valid IPA/ZIP archive.")

    digest = hashlib.sha256()
    with ipa_path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)

    try:
        with zipfile.ZipFile(ipa_path) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ENTRIES:
                raise ValueError("IPA contains too many archive entries.")
            if sum(item.file_size for item in infos) > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("IPA uncompressed contents exceed the 256 MB analysis limit.")
            app_plists = [item for item in infos
                          if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", item.filename)]
            if len(app_plists) != 1:
                raise ValueError("Expected exactly one Payload/*.app/Info.plist file.")
            info = plistlib.loads(archive.read(app_plists[0]))
            if not isinstance(info, dict):
                raise ValueError("Info.plist root is not a dictionary.")
            executable_name = info.get("CFBundleExecutable", "")
            app_prefix = app_plists[0].filename.rsplit("/", 1)[0] + "/"
            executable_path = app_prefix + executable_name if isinstance(executable_name, str) else ""
            binary = archive.read(executable_path) if executable_path and executable_path in archive.namelist() else b""
    except (zipfile.BadZipFile, plistlib.InvalidFileException, KeyError, OSError) as exc:
        raise ValueError(f"Unable to safely parse IPA: {type(exc).__name__}") from exc

    ats = info.get("NSAppTransportSecurity", {})
    if not isinstance(ats, dict):
        ats = {}
    arbitrary_loads = ats.get("NSAllowsArbitraryLoads") is True
    local_network = ats.get("NSAllowsLocalNetworking") is True
    exceptions = ats.get("NSExceptionDomains", {})
    exception_domains = sorted(str(key)[:253] for key in exceptions) if isinstance(exceptions, dict) else []
    findings: list[dict[str, Any]] = []
    if arbitrary_loads:
        findings.append(_finding("HIGH", "App Transport Security arbitrary loads enabled",
            "Info.plist explicitly enables NSAllowsArbitraryLoads, weakening ATS transport protections.",
            "Remove the global exception and use narrowly scoped, justified domain exceptions with secure transport."))
    insecure_domains = []
    if isinstance(exceptions, dict):
        for domain, settings in exceptions.items():
            if isinstance(settings, dict) and settings.get("NSExceptionAllowsInsecureHTTPLoads") is True:
                insecure_domains.append(str(domain)[:253])
    if insecure_domains:
        findings.append(_finding("MEDIUM", "ATS permits insecure HTTP for exception domains",
            "One or more ATS exception domains explicitly allow insecure HTTP loads.",
            "Remove insecure HTTP exceptions or document and isolate a temporary business-critical exception.",
            {"domains": sorted(insecure_domains)[:100]}))
    if local_network:
        findings.append(_finding("INFO", "ATS local networking exception enabled",
            "The app opts into local-network transport behavior; this may be intentional.",
            "Review local-network communication and ensure sensitive traffic remains protected."))

    schemes = info.get("CFBundleURLTypes", [])
    url_schemes = []
    if isinstance(schemes, list):
        for item in schemes:
            if isinstance(item, dict):
                values = item.get("CFBundleURLSchemes", [])
                if isinstance(values, list):
                    url_schemes.extend(str(value)[:128] for value in values if isinstance(value, str))
    if url_schemes:
        findings.append(_finding("INFO", "Custom URL schemes declared",
            "The application registers custom URL schemes. Their handlers should validate all input and avoid trusting caller-supplied destinations.",
            "Review deep-link handlers for authentication, authorization, URL validation, and safe navigation.",
            {"schemes": sorted(set(url_schemes))[:100]}))

    binary_review = _macho_review(binary)
    if binary_review.get("recognized_macho") and binary_review.get("pie") is False:
        findings.append(_finding("MEDIUM", "Mach-O PIE flag not present",
            "The main executable's Mach-O header does not advertise the PIE flag.",
            "Verify the release build settings and inspect every shipped architecture slice."))
    if not binary:
        findings.append(_finding("INFO", "Main executable unavailable for binary review",
            "The declared CFBundleExecutable could not be read from the IPA archive.",
            "Verify the archive layout and inspect the signed app bundle with Apple tooling."))
    elif not binary_review.get("recognized_macho"):
        findings.append(_finding("INFO", "Main executable format not recognized",
            "The executable was present but did not match a supported thin Mach-O header format.",
            "Review universal/fat binary slices with Apple otool or another trusted Mach-O parser."))

    return {
        "project": "CodyEgy", "module": "ios_ipa_static_analysis",
        "target": str(info.get("CFBundleIdentifier") or ipa_path.name),
        "file": {"name": ipa_path.name, "size_bytes": size, "sha256": digest.hexdigest()},
        "application": {
            "bundle_identifier": info.get("CFBundleIdentifier", ""),
            "bundle_name": info.get("CFBundleName", ""),
            "executable": executable_name if isinstance(executable_name, str) else "",
            "short_version": info.get("CFBundleShortVersionString", ""),
            "build_version": str(info.get("CFBundleVersion", "")),
            "minimum_os_version": str(info.get("MinimumOSVersion", "")),
            "url_schemes": sorted(set(url_schemes)),
            "ats": {"allows_arbitrary_loads": arbitrary_loads,
                    "allows_local_networking": local_network,
                    "exception_domains": exception_domains[:100]},
            "binary": binary_review,
        },
        "findings": findings,
        "summary": {"findings": len(findings), "url_schemes": len(set(url_schemes))},
        "limitations": [
            "Static IPA archive and Info.plist review only; the app is never installed or executed.",
            "Only the main executable's basic thin Mach-O header flags are inspected; fat binaries and all architecture slices are not fully parsed.",
            "Stack-canary symbol presence is an indicator, not proof of complete compiler hardening.",
            "Keychain contents, sandbox data, runtime traffic, SSL pinning, jailbreak behavior, and dynamic authorization are not inspected.",
            "ATS and custom URL scheme observations require application-context review; they are not automatically exploitable findings.",
            "The IPA is processed locally and is not uploaded by CodyEgy.",
        ],
    }
