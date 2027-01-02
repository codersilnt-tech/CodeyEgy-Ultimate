from __future__ import annotations
import argparse
import json
from .core import assess_website, osint_lookup, save_report
from .intelligence import (image_intelligence, image_search_sources, domain_intelligence,
                          ip_intelligence, email_exposure, export_html_report)
from .history import compare_report_files

def show(data):
    if "findings" in data:
        summary = data.get("summary", {})
        print("\n=== CODYEGY AUTHORIZED SURFACE ASSESSMENT ===")
        print("Target:", data.get("scope", {}).get("active_target", data.get("target")))
        print("Resolved IPs:", ", ".join(summary.get("resolved_ips", [])) or "None")
        print("Passive subdomain candidates:", summary.get("subdomain_candidates", 0))
        print("Candidate names:", ", ".join(data.get("evidence", {}).get("subdomains", [])[:30]) or "None")
        http = data.get("evidence", {}).get("http", {})
        print("HTTP status:", http.get("status", "Not available"))
        print("Server header:", http.get("server_header", "Not disclosed"))
        print("Open TCP ports:", ", ".join(map(str, summary.get("open_tcp_ports", []))) or "None in checked list")
        recon = data.get("evidence", {}).get("web_recon", {})
        print("Technology hints:", json.dumps(recon.get("technology_hints", {}), ensure_ascii=False))
        print("JavaScript references:", len(recon.get("javascript_references", [])))
        print("Sensitive-path status checks:", len(recon.get("sensitive_path_status", [])))
        print("CORS observation:", recon.get("cors", {}).get("allow_origin", "Not observed"))
        print("\n--- OPEN PORTS / SERVICES ---")
        for port in data.get("evidence", {}).get("port_scan", []):
            if port.get("state") == "open":
                print(f"{port['port']:>5}/tcp  OPEN  {port['service']}  {port.get('banner') or ''}")
        for port, tls in data.get("evidence", {}).get("tls", {}).items():
            print(f"TLS {port}: {tls.get('protocol', 'unverified')} | {tls.get('cipher', '-')} | expires in {tls.get('days_remaining', '-')} days")
        ssh = data.get("evidence", {}).get("ssh", {})
        if ssh:
            print("SSH:", ssh.get("banner") or "reachable; banner not disclosed")
        print("\n--- RANKED FINDINGS ---")
        for i, item in enumerate(data["findings"], 1):
            print(f"{i}. [{item['severity']}] {item['title']}")
            print(f"   {item['description']}")
            print(f"   Recommendation: {item['recommendation']}")
            if item.get("evidence"):
                print("   Evidence:", json.dumps(item["evidence"], ensure_ascii=False))
        if not data["findings"]:
            print("No findings from the checks performed.")
        print("Severity totals:", summary.get("severity_counts", {}))
    else:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    print("\nLimitations:")
    for item in data.get("limitations", []):
        print(f"- {item}")

def main():
    parser = argparse.ArgumentParser(prog="codyegy", description="CodyEgy Security & OSINT")
    sub = parser.add_subparsers(dest="command")
    scan = sub.add_parser("scan", help="Authorized bounded network surface assessment")
    scan.add_argument("url")
    scan.add_argument("--authorized", action="store_true")
    sub.add_parser("methodology", help="Show safe assessment methodology")
    advanced = sub.add_parser("advanced", help="Run selected tools against an exact authorized hostname")
    advanced.add_argument("url")
    advanced.add_argument("--scope-file", required=True)
    advanced.add_argument("--profile", choices=("standard", "deep"), default="standard")
    advanced.add_argument("--tools", default="nmap,testssl,whatweb,nuclei,zap-baseline")
    advanced.add_argument("--authorized", action="store_true")
    advanced.add_argument("--api-discovery", action="store_true")
    for kind in ("username", "email", "phone"):
        p = sub.add_parser(kind, help=f"Generate public {kind} OSINT search sources")
        p.add_argument("value")
    image = sub.add_parser("image", help="Analyze a local image's metadata and hashes")
    image.add_argument("path")
    image.add_argument("--ocr", action="store_true", help="Run optional local Tesseract OCR")
    reverse = sub.add_parser("image-search", help="Show official reverse-image search entry points")
    reverse.add_argument("path")
    domain = sub.add_parser("domain", help="Public DNS and RDAP domain inventory")
    domain.add_argument("value")
    ip = sub.add_parser("ip", help="Public IP classification and RDAP inventory")
    ip.add_argument("value")
    exposure = sub.add_parser("exposure", help="Optional HIBP email breach lookup")
    exposure.add_argument("email")
    exposure.add_argument("--allow-external", action="store_true",
                          help="Confirm sending this email address to Have I Been Pwned")
    html_report = sub.add_parser("report-html", help="Export a saved JSON report as standalone HTML")
    html_report.add_argument("json_path")
    html_report.add_argument("--output")
    compare = sub.add_parser("compare", help="Compare two local assessment JSON reports")
    compare.add_argument("baseline_json")
    compare.add_argument("current_json")
    compare.add_argument("--output", default="comparison.json")
    apk = sub.add_parser("apk", help="Analyze an Android APK locally (optional android extra)")
    apk.add_argument("path", help="Path to a local APK file")
    web_crawl = sub.add_parser("web-crawl", help="Crawl an exact authorized hostname and inventory pages/forms")
    web_crawl.add_argument("url")
    web_crawl.add_argument("--scope-file", required=True)
    web_crawl.add_argument("--authorized", action="store_true")
    web_crawl.add_argument("--max-pages", type=int, default=50)
    web_crawl.add_argument("--max-depth", type=int, default=3)
    web_crawl.add_argument("--delay", type=float, default=0.25)
    web_full = sub.add_parser("web-full", help="Run the unified web configuration, crawl, and API inventory assessment")
    web_full.add_argument("url")
    web_full.add_argument("--scope-file", required=True)
    web_full.add_argument("--authorized", action="store_true")
    web_full.add_argument("--max-pages", type=int, default=50)
    web_full.add_argument("--max-depth", type=int, default=3)
    web_full.add_argument("--delay", type=float, default=0.25)
    web_audit = sub.add_parser("web-audit", help="Run an exact-scope low-impact web configuration assessment")
    web_audit.add_argument("url")
    web_audit.add_argument("--scope-file", required=True)
    web_audit.add_argument("--authorized", action="store_true")
    input_probe = sub.add_parser("input-canary", help="Run inert GET-only reflection and database-error canaries")
    input_probe.add_argument("url")
    input_probe.add_argument("--scope-file", required=True)
    input_probe.add_argument("--param", action="append", required=True, help="Explicit query parameter name; repeat up to 10 times")
    input_probe.add_argument("--authorized", action="store_true")
    plate = sub.add_parser("plate-egypt", help="Validate the format of an Egyptian vehicle plate (no registry lookup)")
    plate.add_argument("value", help="Plate characters as printed on the plate")
    session = sub.add_parser("session-audit", help="Test login, session cookie rotation, protected access and logout invalidation")
    session.add_argument("config_json", help="Local JSON config; credentials are read only from environment variables")
    session.add_argument("--authorized", action="store_true")
    authz = sub.add_parser("authz-matrix", help="Run GET-only access-control checks with client test sessions")
    authz.add_argument("config_json", help="Local JSON config; session values must be environment variables")
    authz.add_argument("--authorized", action="store_true")
    object_access = sub.add_parser("object-access-audit", help="Run GET-only cross-account checks against configured synthetic objects")
    object_access.add_argument("config_json", help="JSON config with synthetic object IDs and test-account environment variables")
    object_access.add_argument("--authorized", action="store_true")
    web_review = sub.add_parser("web-review", help="Review authentication, upload and API inventory from saved JSON")
    web_review.add_argument("crawl_json", help="JSON report produced by web-crawl")
    web_review.add_argument("--api-json", help="Optional API inventory JSON report")
    combine = sub.add_parser("report-combine", help="Combine same-target assessment JSON reports")
    combine.add_argument("json_paths", nargs="+", help="Two or more local JSON assessment reports")
    combine.add_argument("--output", default="reports/combined_assessment.json")
    pdf_report = sub.add_parser("report-pdf", help="Export a saved assessment JSON as branded PDF")
    pdf_report.add_argument("json_path")
    pdf_report.add_argument("--output", required=True)
    pdf_report.add_argument("--client", default="")
    pdf_report.add_argument("--company", default="CodyEgy")
    args = parser.parse_args()
    if not args.command:
        from .terminal_ui import interactive_menu
        interactive_menu()
        return
    if args.command == "methodology":
        print("""CodyEgy 5.0 — defensive assessment and public-source OSINT
Website: codyegy scan https://your-domain.example --authorized
APK: codyegy apk ./application.apk (install the optional android extra)
Image: codyegy image ./photo.jpg [--ocr]
Reverse image: codyegy image-search ./photo.jpg (manual upload at official providers)
Domain/IP: codyegy domain example.org | codyegy ip 8.8.8.8
OSINT: codyegy username USER | codyegy email ADDRESS | codyegy phone +201...
Exposure: codyegy exposure ADDRESS --allow-external (requires HIBP_API_KEY)
Only assess systems and data you own or are authorized to review.
No face recognition, password testing, credential attacks, exploitation or data extraction.
""")
        return
    if args.command == "web-crawl":
        from .web_crawler import crawl_web_target
        if not args.authorized:
            parser.error("Web crawl requires --authorized confirmation.")
        data = crawl_web_target(args.url, args.scope_file, authorized=True,
                                max_pages=args.max_pages, max_depth=args.max_depth,
                                delay=args.delay)
        print(json.dumps(data, indent=2, ensure_ascii=False))
        print("\n[+] Report:", save_report(data))
        return
    if args.command == "web-full":
        from .web_full_scan import run_web_full_scan
        if not args.authorized:
            parser.error("Full web scan requires --authorized confirmation.")
        data = run_web_full_scan(args.url, args.scope_file, authorized=True,
                                 max_pages=args.max_pages, max_depth=args.max_depth,
                                 delay=args.delay)
        print(json.dumps(data, indent=2, ensure_ascii=False))
        print("\n[+] Report:", save_report(data))
        return
    if args.command == "web-audit":
        from .web_assessment import audit_web_target
        if not args.authorized:
            parser.error("Web audit requires --authorized confirmation.")
        data = audit_web_target(args.url, args.scope_file, authorized=True)
        print(json.dumps(data, indent=2, ensure_ascii=False))
        print("\n[+] Report:", save_report(data))
        return
    if args.command == "compare":
        print("[+] Comparison report:", compare_report_files(
              args.baseline_json, args.current_json, args.output))
        return
    if args.command == "apk":
        from .apk_analyzer import analyze_apk
        data = analyze_apk(args.path)
        print(json.dumps(data, indent=2, ensure_ascii=False))
        print("\n[+] Report:", save_report(data))
        return
    if args.command == "input-canary":
        from .input_canary import probe_get_parameters
        if not args.authorized:
            parser.error("Input canary checks require --authorized confirmation.")
        data = probe_get_parameters(args.url, args.scope_file, args.param, authorized=True)
        print(json.dumps(data, indent=2, ensure_ascii=False))
        print("[+] Report:", save_report(data))
        return
    if args.command == "plate-egypt":
        from .egyptian_plate import validate_egyptian_plate
        data = validate_egyptian_plate(args.value)
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return
    if args.command == "session-audit":
        from .session_audit import run_session_audit
        if not args.authorized:
            parser.error("Session audit requires --authorized confirmation.")
        data = run_session_audit(args.config_json, authorized=True)
        print(json.dumps(data, indent=2, ensure_ascii=False))
        print("\n[+] Report:", save_report(data))
        return
    if args.command == "authz-matrix":
        from .authz_matrix import run_authorization_matrix
        if not args.authorized:
            parser.error("Authorization matrix requires --authorized confirmation.")
        data = run_authorization_matrix(args.config_json, authorized=True)
        print(json.dumps(data, indent=2, ensure_ascii=False))
        print("\n[+] Report:", save_report(data))
        return
    if args.command == "object-access-audit":
        from .object_access_audit import run_object_access_audit
        if not args.authorized:
            parser.error("Object-access audit requires --authorized confirmation.")
        data = run_object_access_audit(args.config_json, authorized=True)
        print(json.dumps(data, indent=2, ensure_ascii=False))
        print("\n[+] Report:", save_report(data))
        return
    if args.command == "web-review":
        from pathlib import Path
        from .web_review import review_web_inventory
        crawl_data = json.loads(Path(args.crawl_json).read_text(encoding="utf-8"))
        api_data = json.loads(Path(args.api_json).read_text(encoding="utf-8")) if args.api_json else None
        data = review_web_inventory(crawl_data, api_data)
        print(json.dumps(data, indent=2, ensure_ascii=False))
        print("\n[+] Report:", save_report(data))
        return
    if args.command == "report-combine":
        from .report_bundle import combine_assessment_files
        data = combine_assessment_files(args.json_paths, args.output)
        print("[+] Combined report:", data["report_file"])
        print("Findings:", data["summary"])
        return
    if args.command == "report-pdf":
        from .report_pdf import export_pdf_report
        print("[+] PDF report:", export_pdf_report(args.json_path, args.output,
              client_name=args.client, company_name=args.company))
        return
    if args.command == "advanced":
        from .advanced import run_advanced_audit
        selected = [item.strip() for item in args.tools.split(",") if item.strip()]
        show(run_advanced_audit(args.url, args.scope_file, selected, profile=args.profile,
                                authorized=args.authorized, api_discovery=args.api_discovery))
        return
    if args.command == "scan":
        if not args.authorized:
            parser.error("Website assessment requires --authorized confirmation.")
        from .gui_engine import run_authorized_web_assessment
        data = run_authorized_web_assessment(args.url, "reports", authorized=True)
        print(json.dumps(data, indent=2, ensure_ascii=False))
        print("\\n[+] Report:", save_report(data))
        return
    elif args.command == "image":
        data = image_intelligence(args.path, run_ocr=args.ocr)
    elif args.command == "image-search":
        data = image_search_sources(args.path)
    elif args.command == "domain":
        data = domain_intelligence(args.value)
    elif args.command == "ip":
        data = ip_intelligence(args.value)
    elif args.command == "exposure":
        data = email_exposure(args.email, allow_external=args.allow_external)
    elif args.command == "report-html":
        print("[+] HTML report:", export_html_report(args.json_path, args.output))
        return
    else:
        allow_search = True
        if args.command in ("email", "phone"):
            answer = input("This query will be sent to a public search provider. Continue? Type YES: ").strip()
            allow_search = answer == "YES"
        data = osint_lookup(args.command, args.value, allow_external_search=allow_search)
    show(data)
    print("\n[+] Report:", save_report(data))

if __name__ == "__main__":
    main()
