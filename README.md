# CodyEgy Ultimate

**Security Assessment • Public-Source OSINT • Exposure Intelligence**

CodyEgy is a Python toolkit with a Termux/Linux CLI, a PySide6 desktop GUI, JSON reporting, passive website configuration checks, and public-source OSINT search helpers. The project is structured for GitHub and contribution.

> Important: CodyEgy does not and cannot search every website, every social platform, or the entire deep/dark web. It uses listed public search endpoints and optional provider APIs. Provider coverage, availability, and licensing vary. A search result is not identity verification.

## Features

- **Website assessment:** DNS resolution, HTTP response observations, security-header presence, cookie attribute observations, and TLS certificate checks.
- **Risk ordering:** findings are sorted Critical → High → Medium → Low → Info. Current passive checks do not claim validated exploitable vulnerabilities and do not assign CVSS scores.
- **Username OSINT:** public search links for major search engines and selected public platforms (GitHub, Reddit, Instagram-indexed pages, TikTok-indexed pages, X, YouTube, Twitch, Pinterest, Medium).
- **Email OSINT:** public search links and optional official Have I Been Pwned breach lookup when the user configures their own API key.
- **Phone OSINT:** public search links and optional numbering-plan metadata via `phonenumbers`. Metadata does not identify a subscriber.
- **Reports:** local JSON reports; no report is uploaded automatically.
- **GUI:** PySide6 desktop interface (`gui.py`).

## What is not included

- No guarantee of exhaustive coverage of the public internet, deep web, or dark web.
- No scraping behind logins, access-control bypass, credential stuffing, password collection, or stolen credential dumps.
- No exploitation, destructive testing, brute force, or data extraction.
- No automatic claim that a profile belongs to a particular person.
- No Android APK binary is included in this repository yet. Android packaging is a separate build target and must be built and tested before release.

## Requirements

- Python 3.10+
- Termux: Python package from the Termux repositories.
- Desktop GUI: PySide6 on a supported desktop OS.
- Optional phone metadata: `phonenumbers`.

## Termux installation

```bash
pkg update && pkg upgrade -y
pkg install python git -y
git clone https://github.com/codersilnt-tech/CodeyEgy-Ultimate.git
cd CodyEgy
python codyegy.py --help
```

Run OSINT helpers:

```bash
python codyegy.py username example_user
python codyegy.py email test@example.com
python codyegy.py phone +201000000000
```

Website configuration review (only a site you own or are explicitly authorized to assess):

```bash
python codyegy.py scan https://your-authorized-domain.example --authorized
```

## Android APK (initial build foundation)

The Kivy Android interface shares the existing `codyegy.core` engine. Build instructions
and the GitHub Actions artifact workflow are documented in [mobile/README.md](mobile/README.md).
A debug APK is produced by CI only after a successful Android build; no prebuilt APK is committed.

## Desktop GUI

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python gui.py
```

## Optional breach exposure lookup (email)

CodyEgy can call the official Have I Been Pwned API for an email address if you supply your own API key. Obtain a key from the provider directly. Never commit the key.

Linux/macOS/Termux session:

```bash
export HIBP_API_KEY='YOUR_PERSONAL_API_KEY'
python codyegy.py email you@example.com
```

PowerShell:

```powershell
$env:HIBP_API_KEY = 'YOUR_PERSONAL_API_KEY'
python codyegy.py email you@example.com
```

If the key is not configured, the provider status is `not_configured`; the program does not pretend a breach search occurred. Provider terms, rate limits, and API pricing/eligibility apply.

## Reports

JSON reports are saved in `reports/`. Reports may contain the queried username, email, phone number, or target URL. Treat them as sensitive local files and do not commit them. The default `.gitignore` excludes report JSON files.

## Security and authorization

Only assess websites you own or have explicit written permission to assess. The current website module is a passive configuration review, not a full penetration test. A missing header is an observation, not automatically a vulnerability. Validate findings manually before remediation or severity escalation.

See [SECURITY.md](SECURITY.md), [docs/SOURCES.md](docs/SOURCES.md), and [docs/ROADMAP.md](docs/ROADMAP.md).

## Development

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs the unit tests on Python 3.10–3.12.

## License

MIT. See [LICENSE](LICENSE). Third-party services remain subject to their own terms and policies.
