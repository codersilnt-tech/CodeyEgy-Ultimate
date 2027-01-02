"""Structured review of web authentication, forms, uploads, and API inventory.

This module turns crawler/API metadata into explicit review findings and a
repeatable test plan. It does not submit forms, replay credentials, or invoke
API operations.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit
from .web_findings import make_finding, summarize


def review_web_inventory(crawl: dict[str, Any], api_inventory: dict[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(crawl, dict) or not isinstance(crawl.get("scope"), dict):
        raise ValueError("A CodyEgy scoped web-crawl report is required.")
    host = str(crawl["scope"].get("active_host") or "").lower().rstrip(".")
    if not host:
        raise ValueError("Crawl report has no active scoped hostname.")
    if isinstance(api_inventory, dict) and isinstance(api_inventory.get("api_inventory"), dict):
        api_inventory = api_inventory["api_inventory"]
    if api_inventory is not None and not isinstance(api_inventory, dict):
        raise ValueError("API inventory report root must be an object.")
    if api_inventory is not None:
        parsed_origin = urlsplit(str(api_inventory.get("origin", "")))
        origin_host = (parsed_origin.hostname or "").lower().rstrip(".")
        if origin_host and origin_host != host:
            raise ValueError("API inventory and crawl report must refer to the same hostname.")

    findings: list[dict[str, Any]] = []
    forms = crawl.get("forms", [])
    if not isinstance(forms, list):
        forms = []
    login_forms = []
    upload_forms = []
    post_forms = []
    business_logic_forms = []
    personal_data_forms = []
    duplicate_parameter_forms = []
    for form in forms:
        if not isinstance(form, dict):
            continue
        page = str(form.get("page") or crawl.get("target") or host)
        if form.get("has_password_field"):
            login_forms.append(page)
            if not page.lower().startswith("https://"):
                findings.append(make_finding(
                    title="Authentication form is not served over HTTPS", severity="HIGH",
                    category="authentication_transport", asset=page,
                    description="A password field was inventoried on a page without HTTPS.",
                    recommendation="Serve authentication exclusively over HTTPS and enforce HSTS after deployment validation.",
                    evidence={"page": page}, status="confirmed", confidence="high"))
            else:
                findings.append(make_finding(
                    title="Authentication flow requires session-lifecycle validation", severity="INFO",
                    category="authentication_review", asset=page,
                    description="A password form was found. Static crawling cannot verify credential handling, MFA, rate limits, session rotation, or logout invalidation.",
                    recommendation="Using client-owned test accounts, verify MFA and throttling, rotate session identifiers after login and privilege changes, invalidate sessions on logout, and test expiry.",
                    evidence={"page": page, "method": form.get("method", "unknown")},
                    status="needs_review", confidence="low"))
        raw_inputs = form.get("inputs", [])
        inputs = [item for item in raw_inputs if isinstance(item, dict)] if isinstance(raw_inputs, list) else []
        hidden_inputs = [item for item in inputs if str(item.get("type", "")).lower() == "hidden"]
        business_tokens = ("commission", "fee", "course", "rate", "price", "total",
                           "amount", "balance", "discount", "tax", "transfer",
                           "result", "credit", "wallet", "quantity")
        business_fields = sorted({
            str(item.get("name", ""))[:100] for item in hidden_inputs
            if any(token in str(item.get("name", "")).lower() for token in business_tokens)
        } - {""})
        if business_fields:
            business_logic_forms.append(page)
            findings.append(make_finding(
                title="Client-side hidden financial or business-rule fields discovered",
                severity="MEDIUM", category="business_logic_review", asset=page,
                description="The form contains hidden fields whose names suggest prices, fees, exchange rates, totals, balances, or transaction amounts. Hidden inputs are controlled by the client and their presence does not prove tampering is possible.",
                recommendation="In a dedicated test environment, verify the server independently recalculates authoritative prices, commissions, exchange rates, totals, balances, and transaction state; never trust hidden-field values from the browser.",
                evidence={"page": page, "method": form.get("method", "unknown"),
                          "hidden_business_fields": business_fields[:40]},
                status="needs_review", confidence="medium"))
        personal_tokens = ("passport", "birthday", "birth_date", "full_name", "national_id",
                           "identity", "email", "phone", "address", "date_of_birth")
        personal_fields = sorted({
            str(item.get("name", ""))[:100] for item in inputs
            if any(token in str(item.get("name", "")).lower() for token in personal_tokens)
        } - {""})
        if personal_fields:
            personal_data_forms.append(page)
            findings.append(make_finding(
                title="Personal-data collection form discovered",
                severity="INFO", category="personal_data_review", asset=page,
                description="The form requests fields that appear to contain personal or identity data. This is an inventory observation, not evidence of exposure.",
                recommendation="Review data minimization, transport security, server-side validation, access controls, retention, logging redaction, and privacy notice coverage for these fields.",
                evidence={"page": page, "fields": personal_fields[:40]},
                status="needs_review", confidence="medium"))
        names = [str(item.get("name", "")).strip() for item in inputs]
        duplicates = sorted({name for name in names if name and names.count(name) > 1})
        if duplicates:
            duplicate_parameter_forms.append(page)
            findings.append(make_finding(
                title="Repeated form parameter names require server-side parsing review",
                severity="INFO", category="form_parameter_review", asset=page,
                description="The same named parameter appears more than once in the form. This may be intentional, but frameworks can interpret repeated values differently.",
                recommendation="Confirm the server's handling of duplicate parameters and ensure security-sensitive values cannot be overridden by parameter ordering or ambiguous parsing.",
                evidence={"page": page, "duplicate_names": duplicates[:40]},
                status="needs_review", confidence="low"))

        if form.get("method") == "post":
            post_forms.append(page)
            if not form.get("has_csrf_named_field"):
                findings.append(make_finding(
                    title="POST form needs CSRF protection review", severity="INFO",
                    category="csrf_review", asset=page,
                    description="No commonly named CSRF field was inventoried. Protection may be supplied by cookies, headers, or framework middleware.",
                    recommendation="Verify server-side CSRF tokens or equivalent origin-bound protections for every state-changing action.",
                    evidence={"page": page, "action": form.get("action")},
                    status="needs_review", confidence="low"))
        input_types = form.get("inputs", [])
        file_inputs = [item for item in input_types if isinstance(item, dict) and item.get("type") == "file"] if isinstance(input_types, list) else []
        if file_inputs:
            upload_forms.append(page)
            upload_evidence = {"page": page, "action": form.get("action"),
                               "enctype": form.get("enctype", "not recorded"),
                               "file_fields": [{"name": item.get("name", ""),
                                                "accept": item.get("accept", ""),
                                                "required": bool(item.get("required")),
                                                "multiple": bool(item.get("multiple"))}
                                               for item in file_inputs[:20]]}
            findings.append(make_finding(
                title="File upload surface discovered", severity="INFO",
                category="file_upload_review", asset=page,
                description="A file input was found; the upload handler and stored-file access controls were not exercised.",
                recommendation="In a dedicated staging environment, validate extension and MIME allowlists, content inspection, size limits, randomized storage names, malware handling, and non-executable storage. The HTML accept attribute is not server-side validation. Use a harmless test file only with explicit approval.",
                evidence=upload_evidence,
                status="needs_review", confidence="low"))
            if str(form.get("enctype", "")).lower() != "multipart/form-data":
                findings.append(make_finding(
                    title="File form does not declare multipart encoding", severity="INFO",
                    category="file_upload_review", asset=page,
                    description="The form containing a file input does not declare multipart/form-data; a JavaScript upload flow may still be used.",
                    recommendation="Verify the actual upload request and enforce server-side content and size validation independently of HTML form attributes.",
                    evidence={"page": page, "enctype": form.get("enctype", "not recorded")},
                    status="needs_review", confidence="low"))

    api_summary = {"descriptions_found": 0, "documented_paths": 0, "operations": 0, "operations_without_declared_security": 0, "security_schemes": []}
    if isinstance(api_inventory, dict):
        descriptions = api_inventory.get("descriptions", [])
        if isinstance(descriptions, list):
            api_summary["descriptions_found"] = len(descriptions)
            for item in descriptions:
                if not isinstance(item, dict):
                    continue
                api_summary["documented_paths"] += int(item.get("api_path_count", 0) or 0)
                api_summary["operations"] += int(item.get("operation_count", 0) or 0)
                api_summary["operations_without_declared_security"] += int(
                    item.get("operations_without_declared_security", 0) or 0)
                api_summary["security_schemes"].extend(
                    value for value in item.get("security_scheme_names", []) if isinstance(value, str))
        api_summary["security_schemes"] = sorted(set(api_summary["security_schemes"]))
        if api_summary["operations_without_declared_security"]:
            findings.append(make_finding(
                title="API operations lack declared security requirements", severity="MEDIUM",
                category="api_authentication_review", asset=host,
                description="The API description contains operations without an operation-level or global security declaration. Authentication may be enforced outside the document, so this is a review indicator rather than proof of public access.",
                recommendation="Confirm intended public operations and document security requirements. Verify every protected operation server-side using anonymous and role-specific client test sessions.",
                evidence={"operations": api_summary["operations"],
                          "operations_without_declared_security": api_summary["operations_without_declared_security"]},
                status="needs_review", confidence="low"))

    plan = [
        {"area": "authentication", "test": "Anonymous and invalid-session access", "method": "GET-only checks against explicitly approved protected test routes", "requires_test_accounts": False, "status": "not_run"},
        {"area": "authentication", "test": "Session rotation after login and privilege change", "method": "Compare session identifiers before and after state transitions without recording token values", "requires_test_accounts": True, "status": "not_run"},
        {"area": "session", "test": "Logout and expiry invalidation", "method": "Verify a previously issued test session is rejected after logout/expiry", "requires_test_accounts": True, "status": "not_run"},
        {"area": "authorization", "test": "Role-based access matrix", "method": "Compare allowed/denied outcomes for client-provided roles on the same approved routes", "requires_test_accounts": True, "status": "not_run"},
        {"area": "authorization", "test": "Cross-account object access", "method": "Use two client-owned test accounts and synthetic objects; verify one account cannot read or change the other's object", "requires_test_accounts": True, "status": "not_run"},
        {"area": "injection_xss", "test": "Input handling and output encoding", "method": "Begin with inert unique reflection markers; do not execute script or destructive payloads", "requires_test_accounts": False, "status": "not_run"},
        {"area": "file_upload", "test": "Upload validation and stored-file access", "method": "Only a harmless file in an approved staging environment; no executable or oversized content", "requires_test_accounts": True, "status": "not_run"},
        {"area": "api", "test": "Per-operation authentication and authorization", "method": "Review each documented operation with anonymous and role-specific test sessions", "requires_test_accounts": True, "status": "not_run"},
    ]
    return {
        "project": "CodyEgy", "assessment_type": "authorized_web_security_review",
        "target": crawl.get("target", host), "scope": crawl["scope"],
        "coverage": {"forms_reviewed": len(forms), "authentication_forms": len(set(login_forms)),
                     "post_forms": len(set(post_forms)), "upload_forms": len(set(upload_forms)),
                     "business_logic_forms": len(set(business_logic_forms)),
                     "personal_data_forms": len(set(personal_data_forms)),
                     "duplicate_parameter_forms": len(set(duplicate_parameter_forms)),
                     "api": api_summary},
        "findings": findings, "summary": summarize(findings), "test_plan": plan,
        "limitations": [
            "This report reviews crawler and API-description metadata; it does not authenticate or submit forms.",
            "Session rotation, logout invalidation, role authorization, and cross-account access remain untested until approved test sessions and synthetic objects are supplied.",
            "No SQL, template, command, or executable XSS payload is sent; inert reflection checks are a separate bounded test stage.",
            "File upload handlers are inventoried only; no file is uploaded.",
            "Hidden financial fields and personal-data fields are heuristic inventory signals; they are not confirmed vulnerabilities.",
            "API documentation security declarations may be incomplete or intentionally external to the document; validate server behavior.",
        ],
    }
