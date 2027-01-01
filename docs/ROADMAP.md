# Roadmap and validation

## CodyEgy 4.2 — current project scope

CodyEgy is maintained for **Termux, Linux, and Debian** only.

- Branded interactive terminal workspace using Rich, with a plain-terminal fallback.
- Glowing coder4silnt wolf identity in the terminal and graphical interfaces.
- Shared Python assessment and OSINT engine across the CLI, Linux desktop GUI, and Kivy GUI hosted through Termux:X11/Debian.
- Direct CLI commands and an interactive terminal menu.
- Authorized bounded network surface review: DNS/IP inventory, passive CT subdomain candidates, 25 common TCP ports, HTTP headers/cookies, TLS certificate/protocol review, and SSH reachability/banner.
- Safe web reconnaissance and optional explicitly scoped advanced tool orchestration.
- Public-source search leads across 100 named platforms for username/email/phone queries; these are search-engine queries, not 100 direct API integrations.
- Live GitHub public-profile existence check for usernames through the official API; other platform links remain search leads unless a provider adapter is configured.
- Optional Have I Been Pwned API lookup for email when the user supplies a valid API key.
- Optional phone numbering-plan metadata; this does not identify the subscriber.
- Local JSON reports, report browsing, and export support.
- PySide6 Linux desktop GUI and Kivy GUI through Termux:X11/Debian.
- CI coverage for supported Python versions, entry-point compilation, and Linux desktop GUI smoke tests.

## Validation status

- Automated tests and the Linux desktop GUI smoke test run in GitHub Actions.
- Termux and Termux:X11 behavior must be confirmed on a real device and the user's installed environment.
- Debian package availability can vary by architecture and release; use the documented package checks before installing the optional graphical runtime.

## Explicitly out of scope

- Native Android packaging and distribution.
- Exhaustive internet, deep-web, or dark-web coverage; 100-platform links are not exhaustive coverage.
- Full crawler, authenticated testing, exploit validation, brute force, credential stuffing, or destructive penetration testing.
- Access to private accounts, credentials, stolen-password dumps, or non-public personal records.
- Automatic proof that a public account belongs to the person named in a query.

Additional provider adapters may be added only when lawful, publicly documented, and supported by provider terms. A feature is not production-ready merely because code exists: it must pass automated tests, platform smoke tests, and documentation review.
