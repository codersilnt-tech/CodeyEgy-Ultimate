from __future__ import annotations
import argparse
import json
from .core import assess_website, osint_lookup, save_report


def show(data):
    if "findings" in data:
        print("\n=== CodyEgy Assessment ===")
        for i, item in enumerate(data["findings"], 1):
            print(f"{i}. [{item['severity']}] {item['title']}")
            print(f"   {item['description']}")
            print(f"   Recommendation: {item['recommendation']}")
        if not data["findings"]:
            print("No findings from the checks performed.")
    else:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    print("\nLimitations:")
    for item in data.get("limitations", []):
        print(f"- {item}")


def main():
    parser = argparse.ArgumentParser(prog="codyegy", description="CodyEgy Security & OSINT")
    sub = parser.add_subparsers(dest="command")
    scan = sub.add_parser("scan", help="Passive website configuration assessment")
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
