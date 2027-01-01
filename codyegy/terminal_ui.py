"""Branded interactive terminal workspace for Termux and Linux."""
from __future__ import annotations

import json
from pathlib import Path

from .core import assess_website, osint_lookup, save_report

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
    print("\033[1;97m CODY EGY ULTIMATE 4.0  |  coder4silnt\033[0m")
    print("\033[90m Security assessment • Public-source OSINT • Local reports\033[0m")
    print("─" * 68)

def header():
    if not RICH:
        _plain_header()
        return
    console.print(Panel.fit(
        Text(WOLF, style="bold bright_cyan") +
        Text("\n  CODYEGY ULTIMATE 4.0", style="bold white") +
        Text("\n  coder4silnt  •  Security & Intelligence", style="bright_blue"),
        border_style="bright_cyan", box=box.DOUBLE, padding=(0, 2)
    ))
    console.print("[dim]Termux + Linux | Shared assessment engine | Local-first reports[/dim]\n")

def _render_result(data: dict, report_path: str):
    if not RICH:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        print(f"\n[+] Saved: {report_path}")
        return
    console.print(f"\n[bold green]✓ Report saved:[/bold green] {report_path}")
    if "findings" in data:
        table = Table(title="Assessment findings", box=box.ROUNDED, expand=True)
        table.add_column("#", style="dim", width=4)
        table.add_column("Severity", width=10)
        table.add_column("Finding", style="bold")
        table.add_column("Recommendation")
        for i, item in enumerate(data.get("findings", []), 1):
            sev = item.get("severity", "INFO")
            color = {"CRITICAL":"red", "HIGH":"bright_red", "MEDIUM":"yellow", "LOW":"cyan"}.get(sev, "dim")
            table.add_row(str(i), f"[{color}]{sev}[/{color}]", item.get("title", ""), item.get("recommendation", ""))
        console.print(table)
        console.print(Panel("\n".join(data.get("limitations", [])) or "No additional limitations.", title="Scope & limitations", border_style="dim"))
    else:
        table = Table(title="Public search sources", box=box.ROUNDED, expand=True)
        table.add_column("Source", style="cyan")
        table.add_column("Status", style="yellow")
        table.add_column("URL", overflow="fold")
        for item in data.get("sources", []):
            table.add_row(item.get("name", ""), item.get("status", "not_checked"), item.get("url", ""))
        console.print(table)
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
            menu.add_row("1", "Website security assessment")
            menu.add_row("2", "Username OSINT")
            menu.add_row("3", "Email OSINT")
            menu.add_row("4", "Phone OSINT")
            menu.add_row("5", "Saved reports")
            menu.add_row("0", "Exit")
            console.print(menu)
            choice = Prompt.ask("\n[bold cyan]Select an operation[/bold cyan]", choices=["1","2","3","4","5","0"], default="1")
        else:
            print("  1  Website security assessment\n  2  Username OSINT\n  3  Email OSINT\n  4  Phone OSINT\n  5  Saved reports\n  0  Exit")
            choice = input("\nSelect an operation [1]: ").strip() or "1"
        if choice == "0":
            if RICH: console.print("[bright_cyan]Stay sharp, coder4silnt. The wolf is offline.[/bright_cyan]")
            else: print("Stay sharp, coder4silnt.")
            return
        if choice == "5":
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
                data = assess_website(target, authorized=True)
            elif choice in ("2", "3", "4"):
                kind = {"2":"username", "3":"email", "4":"phone"}[choice]
                value = Prompt.ask(f"{kind.title()} to search") if RICH else input(f"{kind.title()} to search: ").strip()
                data = osint_lookup(kind, value)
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
