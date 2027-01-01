from __future__ import annotations
import argparse
import json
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
    for kind in ("username", "email", "phone"):
        p = sub.add_parser(kind, help=f"Generate public {kind} OSINT search sources")
        p.add_argument("value")
    args = parser.parse_args()
    if not args.command:
        from .terminal_ui import interactive_menu
        interactive_menu()
        return
    if args.command == "scan":
        if not args.authorized:
            parser.error("Website assessment requires --authorized confirmation.")
        data = assess_website(args.url, authorized=True)
    else:
        data = osint_lookup(args.command, args.value)
    show(data)
    print("\n[+] Report:", save_report(data))

if __name__ == "__main__":
    main()
