from __future__ import annotations
import argparse
import json
from pathlib import Path
from .core import assess_website, osint_lookup, save_report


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
    scan.add_argument("--authorized", action="store_true", help="Confirm ownership or written authorization")
    sub.add_parser("methodology", help="Show the safe assessment methodology and tool boundaries")
    advanced = sub.add_parser("advanced", help="Run explicitly selected advanced tools against an exact allowlisted hostname")
    advanced.add_argument("url")
    advanced.add_argument("--scope-file", required=True, help="Text file containing one explicitly authorized hostname per line")
    advanced.add_argument("--profile", choices=("standard", "deep"), default="standard")
    advanced.add_argument("--tools", default="nmap,testssl,whatweb,nuclei,zap-baseline", help="Comma-separated installed tools")
    advanced.add_argument("--authorized", action="store_true", help="Confirm written authorization and approved scan window")
    advanced.add_argument("--api-discovery", action="store_true", help="Check conventional OpenAPI/Swagger description locations on the exact in-scope origin")
    for kind in ("username", "email", "phone"):
        p = sub.add_parser(kind, help=f"Generate public {kind} OSINT search sources")
        p.add_argument("value")
    for export_kind in ("export-sarif", "export-html"):
        p = sub.add_parser(export_kind, help=f"Export an existing JSON report as {export_kind.split('-')[1].upper()}")
        p.add_argument("input", help="Path to an existing CodyEgy JSON report")
        p.add_argument("--output", required=True, help="Output file path")
    args = parser.parse_args()
    if not args.command:
        from .terminal_ui import interactive_menu
        interactive_menu()
        return
    if args.command in ("export-sarif", "export-html"):
        source = Path(args.input)
        report = json.loads(source.read_text(encoding="utf-8"))
        from .reporting import export_html, export_sarif
        writer = export_sarif if args.command == "export-sarif" else export_html
        print("[+] Exported:", writer(report, args.output))
        return
    if args.command == "methodology":
        print("""CodyEgy 4.2 — Authorized assessment methodology

BUILT-IN SAFE CHECKS
  codyegy scan https://your-domain.example --authorized
  DNS/IP inventory, passive CT subdomain candidates, 25 common TCP ports,
  HTTP security headers/cookies, TLS certificate/protocol, SSH banner,
  technology response headers, homepage JavaScript URL references,
  robots/sitemap/security.txt metadata, fixed sensitive-path HEAD checks,
  and one synthetic-origin CORS OPTIONS observation.
  Reports are saved locally as JSON.

NEW REPORT EXPORTS
  codyegy export-sarif reports/website_report.json --output reports/results.sarif
  codyegy export-html reports/website_report.json --output reports/results.html

ASYNC FOUNDATION (optional dependency)
  python -m pip install -e ".[assessment]"
  Provides bounded async HTTP transport, adaptive token-bucket pacing,
  and the plugin contract for future scanner modules. It is not yet the
  default scan engine.

Only test systems covered by written authorization. Checks do not
constitute a full penetration test or prove that a vulnerability is absent.
""")
        return
    if args.command == "advanced":
        from .advanced import run_advanced_audit
        selected = [item.strip() for item in args.tools.split(",") if item.strip()]
        result = run_advanced_audit(args.url, args.scope_file, selected,
                                    profile=args.profile, authorized=args.authorized,
                                    api_discovery=args.api_discovery)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return
    if args.command == "scan":
        if not args.authorized:
            parser.error("Website assessment requires --authorized confirmation.")
        data = assess_website(args.url, authorized=True)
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
