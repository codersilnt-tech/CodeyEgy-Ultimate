"""Branded interactive terminal workspace for Termux and Linux."""
from __future__ import annotations

import json
from pathlib import Path

from .core import osint_lookup, save_report
from .gui_engine import run_authorized_web_assessment

try:
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.prompt import Confirm, Prompt
    from rich.table import Table
    from rich.text import Text
    RICH = True
    console = Console()
except ImportError:  # graceful fallback for minimal Python installations
    RICH = False
    console = None

WOLF = r"""
        /\_/\\
   ____/ o o \\____
  /  __   ^   __  \\
 /__/  \\_____/  \\__\\
      /_/   \\_\\
"""

def _plain_header():
    print("\033[96m" + WOLF + "\033[0m")
    print("\033[1;97m CODY EGY ULTIMATE 5.0  |  coder4silnt\033[0m")
    print("\033[90m Security assessment • Public-source OSINT • Local reports\033[0m")
    print("─" * 68)

def header():
    if not RICH:
        _plain_header()
        return
    console.print(Panel.fit(
        Text(WOLF, style="bold bright_cyan") +
        Text("\n  CODYEGY ULTIMATE 5.0", style="bold white") +
        Text("\n  coder4silnt  •  Security & Intelligence", style="bright_blue"),
        border_style="bright_cyan", box=box.DOUBLE, padding=(0, 2)
    ))
    console.print("[dim]Termux + Linux | Shared assessment engine | Local-first reports[/dim]\n")

def _render_result(data: dict, report_path: str):
    network = data.get("modules", {}).get("network_surface", {})
    evidence = data.get("evidence") or network.get("evidence", {})
    summary = data.get("summary", {})
    network_summary = network.get("summary", {})
    resolved_ips = summary.get("resolved_ips") or (network_summary["resolved_ips"] if "resolved_ips" in network_summary else [])
    subdomain_count = summary["subdomain_candidates"] if "subdomain_candidates" in summary else (network_summary["subdomain_candidates"] if "subdomain_candidates" in network_summary else 0)
    open_ports = summary.get("open_tcp_ports") or (network_summary["open_tcp_ports"] if "open_tcp_ports" in network_summary else [])
    if not RICH:
        if "findings" in data:
            print("\n=== AUTHORIZED SURFACE ASSESSMENT ===")
            print("Target:", data.get("scope", {}).get("active_target", data.get("target")))
            print("Resolved IPs:", ", ".join(resolved_ips) or "None")
            print("Subdomain candidates:", subdomain_count)
            print("Candidate names:", ", ".join(evidence.get("subdomains", [])[:30]) or "None")
            print("HTTP status:", evidence.get("http", {}).get("status", "Not available"))
            print("Open TCP ports:", ", ".join(map(str, open_ports)) or "None in checked list")
            recon = evidence.get("web_recon", {})
            print("Technology hints:", json.dumps(recon.get("technology_hints", {}), ensure_ascii=False))
            print("JavaScript references:", len(recon.get("javascript_references", [])))
            print("Sensitive path status checks:", len(recon.get("sensitive_path_status", [])))
            print("CORS allow-origin:", recon.get("cors", {}).get("allow_origin", "Not observed"))
            print("\nPORT / SERVICE INVENTORY")
            for item in evidence.get("port_scan", []):
                if item.get("state") == "open":
                    print(f"  {item['port']:>5}/tcp  OPEN  {item['service']}  {item.get('banner') or ''}")
            print("\nFINDINGS (highest severity first)")
            for i, item in enumerate(data.get("findings", []), 1):
                print(f"{i:>2}. [{item['severity']}] {item['title']}")
                print("    " + item["description"])
                print("    Fix: " + item["recommendation"])
            print("\nSEVERITY COUNTS:", summary.get("severity_counts", {}))
        else:
            print(json.dumps(data, indent=2, ensure_ascii=False))
        print(f"\n[+] Saved: {report_path}")
        return
    console.print(f"\n[bold green]✓ Report saved:[/bold green] {report_path}")
    if "findings" in data:
        summary = data.get("summary", {})
        target_label = data.get("scope", {}).get("active_target", data.get("target"))
        http_info = evidence.get("http", {})
        panel_lines = [
            "Target: " + str(target_label),
            "Resolved IPs: " + (", ".join(resolved_ips) or "None"),
            "Passive subdomain candidates: " + str(subdomain_count),
            "Open TCP ports: " + (", ".join(map(str, open_ports)) or "None in checked list"),
            "HTTP status: " + str(http_info.get("status", "Not available")),
            "Server header: " + str(http_info.get("server_header", "Not disclosed")),
            "Severity counts: " + str(summary.get("severity_counts", {})),
            "Findings: " + str(summary.get("total", summary.get("findings_total", len(data.get("findings", []))))),
        ]
        console.print(Panel("\\n".join(panel_lines),
                            title="Target overview", border_style="bright_cyan"))
        recon = evidence.get("web_recon", {})
        recon_table = Table(title="HTTP reconnaissance", box=box.SIMPLE)
        recon_table.add_column("Check", style="cyan")
        recon_table.add_column("Observation", overflow="fold")
        recon_table.add_row("Technology hints", json.dumps(recon.get("technology_hints", {}), ensure_ascii=False) or "None")
        recon_table.add_row("JavaScript references", str(len(recon.get("javascript_references", []))))
        recon_table.add_row("Sensitive path status checks", str(len(recon.get("sensitive_path_status", []))))
        recon_table.add_row("CORS allow-origin", str(recon.get("cors", {}).get("allow_origin", "Not observed")))
        console.print(recon_table)
        ports_table = Table(title="Open TCP ports", box=box.ROUNDED, expand=True)
        ports_table.add_column("Port", justify="right", style="cyan")
        ports_table.add_column("Service")
        ports_table.add_column("State", style="green")
        ports_table.add_column("SSH banner / Evidence", overflow="fold")
        for item in evidence.get("port_scan", []):
            if item.get("state") == "open":
                ports_table.add_row(str(item["port"]), item["service"], "OPEN", item.get("banner") or "")
        if ports_table.row_count:
            console.print(ports_table)
        dns_table = Table(title="DNS / IP inventory", box=box.SIMPLE)
        dns_table.add_column("Hostname", style="cyan")
        dns_table.add_column("IP address")
        for address in evidence.get("dns", {}).get("addresses", []):
            dns_table.add_row(data.get("scope", {}).get("active_target", ""), address)
        if dns_table.row_count:
            console.print(dns_table)
        subdomains = evidence.get("subdomains", [])
        if subdomains:
            console.print(Panel("\n".join(subdomains[:80]), title="Passive subdomain candidates (CT logs)", border_style="dim"))
        tls_table = Table(title="TLS review", box=box.SIMPLE)
        tls_table.add_column("Port")
        tls_table.add_column("Protocol")
        tls_table.add_column("Cipher")
        tls_table.add_column("Days to expiry", justify="right")
        for port, tls in evidence.get("tls", {}).items():
            tls_table.add_row(port, str(tls.get("protocol", "unverified")), str(tls.get("cipher", "-")), str(tls.get("days_remaining", "-")))
        if tls_table.row_count:
            console.print(tls_table)
        ssh = evidence.get("ssh", {})
        if ssh:
            console.print(Panel(f"SSH reachable: {ssh.get('reachable')}\nBanner: {ssh.get('banner') or 'Not disclosed'}", title="SSH review", border_style="dim"))
        table = Table(title="Ranked security findings", box=box.ROUNDED, expand=True)
        table.add_column("#", style="dim", width=4)
        table.add_column("Severity", width=10)
        table.add_column("Finding", style="bold")
        table.add_column("Recommendation")
        table.add_column("Evidence", overflow="fold")
        for i, item in enumerate(data.get("findings", []), 1):
            sev = item.get("severity", "INFO")
            color = {"CRITICAL":"red", "HIGH":"bright_red", "MEDIUM":"yellow", "LOW":"cyan"}.get(sev, "dim")
            table.add_row(str(i), f"[{color}]{sev}[/{color}]", item.get("title", ""), item.get("recommendation", ""), json.dumps(item.get("evidence", {}), ensure_ascii=False))
        console.print(table)
        console.print(Panel("\n".join(data.get("limitations", [])) or "No additional limitations.", title="Scope & limitations", border_style="dim"))
    elif "sources" not in data:
        if RICH: console.print_json(data=json.dumps(data, ensure_ascii=False))
        else: print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        table = Table(title="Unqueried search links (leads only)", box=box.ROUNDED, expand=True)
        table.add_column("Platform", style="cyan")
        table.add_column("Status", style="yellow")
        table.add_column("Search URL", overflow="fold")
        for item in data.get("sources", []):
            table.add_row(item.get("name", ""), "link_only_not_checked", item.get("url", ""))
        console.print(table)
        search = data.get('public_web_search', {})
        status_style = "green" if search.get("status") == "found" else "yellow"
        console.print(f"[bold]Actual web search:[/bold] [{status_style}]{search.get('provider')} — {search.get('status')}[/{status_style}]")
        for item in search.get('results', [])[:8]:
            console.print('• ' + str(item.get('title') or item.get('url')) + ' — ' + str(item.get('url')))
            if item.get('snippet'): console.print('  ' + str(item['snippet']))
        for attempt in search.get('attempts', []):
            console.print(f"[dim]Fallback {attempt.get('provider')}: {attempt.get('status')}[/dim]")
        if search.get('note'): console.print('[dim]' + str(search['note']) + '[/dim]')
        for check in data.get("provider_checks", []):
            console.print(f"[bold]Provider:[/bold] {check.get('provider')} — {check.get('status')}")
            if check.get("profile_url"): console.print(f"[link={check['profile_url']}]Profile: {check['profile_url']}[/link]")
            if check.get("breach_count") is not None: console.print(f"Breaches reported: {check['breach_count']}")
            if check.get("note"): console.print(check["note"])
            if check.get("detail"): console.print(f"[dim]{check['detail']}[/dim]")
            for breach in check.get("breaches", [])[:10]:
                console.print(f"• {breach.get('name', 'Unknown breach')} ({breach.get('breach_date', 'date unavailable')})")
        if data.get("phone_metadata"):
            console.print_json(data=json.dumps(data["phone_metadata"], ensure_ascii=False))
        console.print(Panel("\n".join(data.get("limitations", [])), title="OSINT limitations", border_style="dim"))

def _reports():
    folder = Path("reports")
    files = sorted(folder.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True) if folder.exists() else []
    if not files:
        print("No saved reports yet.")
        return
    if RICH:
        table = Table(title="Saved reports", box=box.SIMPLE)
        table.add_column("#", style="dim")
        table.add_column("File")
        for i, path in enumerate(files[:50], 1):
            table.add_row(str(i), path.name)
        console.print(table)
    else:
        for i, path in enumerate(files[:50], 1):
            print(f"{i:>2}. {path.name}")
    choice = input("Open report number (Enter to return): ").strip()
    if choice.isdigit() and 1 <= int(choice) <= min(len(files), 50):
        path = files[int(choice)-1]
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if RICH:
                console.print_json(data=json.dumps(data, ensure_ascii=False))
            else:
                print(json.dumps(data, indent=2, ensure_ascii=False))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"Could not read report: {exc}")

def interactive_menu():
    while True:
        header()
        if RICH:
            menu = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
            menu.add_column("Key", style="bold bright_cyan", width=5)
            menu.add_column("Workspace", style="white")
            menu.add_row("1", "Authorized network surface assessment")
            menu.add_row("2", "Username OSINT")
            menu.add_row("3", "Email OSINT")
            menu.add_row("4", "Phone OSINT")
            menu.add_row("5", "Reverse image search")
            menu.add_row("6", "Image metadata / OCR")
            menu.add_row("7", "Domain intelligence")
            menu.add_row("8", "IP intelligence")
            menu.add_row("9", "Saved reports")
            menu.add_row("10", "Offline Android APK analysis")
            menu.add_row("0", "Exit")
            console.print(menu)
            choice = Prompt.ask("\n[bold cyan]Select an operation[/bold cyan]", choices=["1","2","3","4","5","6","7","8","9","10","0"], default="1")
        else:
            print("  1  Authorized network surface assessment\n  2  Username OSINT\n  3  Email OSINT\n  4  Phone OSINT\n  5  Reverse image search\n  6  Image metadata / OCR\n  7  Domain intelligence\n  8  IP intelligence\n  9  Saved reports\n  0  Exit")
            choice = input("\nSelect an operation [1]: ").strip() or "1"
        if choice == "0":
            if RICH: console.print("[bright_cyan]Stay sharp, coder4silnt. The wolf is offline.[/bright_cyan]")
            else: print("Stay sharp, coder4silnt.")
            return
        if choice == "9":
            _reports()
            input("\nPress Enter to continue...")
            continue
        try:
            if choice == "1":
                target = Prompt.ask("Authorized website URL") if RICH else input("Authorized website URL: ").strip()
                consent = Confirm.ask("Do you own this target or have written authorization?", default=False) if RICH else input("Confirm authorization? Type YES: ").strip() == "YES"
                if not consent:
                    print("Authorization confirmation is required; no request was sent.")
                    input("Press Enter to continue...")
                    continue
                data = run_authorized_web_assessment(target, "reports", authorized=True)
            elif choice in ("2", "3", "4"):
                kind = {"2":"username", "3":"email", "4":"phone"}[choice]
                value = Prompt.ask(f"{kind.title()} to search") if RICH else input(f"{kind.title()} to search: ").strip()
                allow_search = True
                if kind in ('email', 'phone'):
                    allow_search = Confirm.ask('Send this value to a public search provider?', default=False) if RICH else input('Send this value to a public search provider? Type YES: ').strip() == 'YES'
                data = osint_lookup(kind, value, allow_external_search=allow_search)
            elif choice == "10":
                value = Prompt.ask("Local APK file path") if RICH else input("Local APK file path: ").strip()
                from .apk_analyzer import analyze_apk
                data = analyze_apk(value)
            elif choice in ("5", "6", "7", "8"):
                from .intelligence import image_search_sources, image_intelligence, domain_intelligence, ip_intelligence
                prompts = {"5": "Local image path", "6": "Local image path", "7": "Domain name", "8": "IP address"}
                value = Prompt.ask(prompts[choice]) if RICH else input(prompts[choice] + ": ").strip()
                if choice == "5": data = image_search_sources(value)
                elif choice == "6": data = image_intelligence(value, run_ocr=False)
                elif choice == "7": data = domain_intelligence(value)
                else: data = ip_intelligence(value)
            else:
                print("Unknown selection.")
                input("Press Enter to continue...")
                continue
            path = save_report(data)
            _render_result(data, path)
        except (ValueError, PermissionError, RuntimeError, OSError) as exc:
            if RICH: console.print(f"[bold red]Operation failed:[/bold red] {exc}")
            else: print(f"Operation failed: {exc}")
        input("\nPress Enter to return to the main menu...")
