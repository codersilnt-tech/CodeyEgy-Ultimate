# Roadmap

## CodyEgy 4.1 implemented bounded baseline
- Branded interactive terminal workspace for Termux/Linux using Rich, with a plain-terminal fallback.
- Glowing coder4silnt wolf SVG identity in the Linux desktop GUI and wolf-branded Android workspace.
- Shared Python assessment/OSINT core retained across CLI, desktop GUI, and Android front end.
- Direct CLI commands remain available alongside the interactive menu.
- Authorized bounded network surface review: DNS/IP inventory, passive CT subdomain candidates, 25 common TCP ports, HTTP headers/cookies, TLS certificate/protocol review, and SSH reachability/banner.
- Public-source search leads across 100 named platforms for username/email/phone queries; these are search-engine queries, not 100 direct API integrations.
- Live GitHub public-profile existence check for usernames through the official API; other platform links remain search leads unless a provider adapter is configured.
- Optional Have I Been Pwned API lookup for email when the user supplies a valid API key.
- Optional phone numbering-plan metadata; this does not identify the subscriber.
- Local JSON reports, report browsing, and export support.
- PySide6 Linux desktop GUI and Kivy Android front end.
- CI coverage for Python versions, Python entry-point compilation, desktop GUI smoke tests, and Android debug APK packaging.

## Release gates still required
- A successful Android Actions run with an uploaded APK artifact.
- Installation and launch test of the APK on a physical Android device.
- Real-device smoke tests on Termux and a Linux desktop session.
- Release signing, SBOM, and reproducible release artifacts before a production release.

## Explicitly out of scope
- Exhaustive internet, deep-web, or dark-web coverage; 100-platform links are not exhaustive coverage.
- Full crawler, authenticated testing, exploit validation, brute force, credential stuffing, or destructive penetration testing.
- Access to private accounts, credentials, stolen-password dumps, or non-public personal records.
- Automatic proof that a public account belongs to the person named in a query.

Additional provider adapters may be added only when lawful, publicly documented, and supported by provider terms. A feature is not production-ready merely because code exists: it must pass automated tests, platform smoke tests, documentation review, and release checks.
