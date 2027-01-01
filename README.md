# CodyEgy Ultimate 4.2

**coder4silnt • Security Assessment • Public-Source OSINT**

![coder4silnt glowing wolf](assets/coder4silnt-wolf.svg)

CodyEgy is a shared Python engine with three front ends: an interactive, branded terminal workspace for Termux/Linux, a PySide6 desktop GUI for Linux, and a Kivy Android application. Reports are stored locally.

> **Scope:** this is a defensive assessment and public-source research toolkit. It does not guarantee exhaustive coverage of the internet, deep web, or dark web. Search links are leads, not verified identities. Only assess websites and data you own or are explicitly authorized to assess.

## Brand identity

The project uses the glowing blue wolf with a red/blue eye treatment and the **coder4silnt** signature. The source artwork is `assets/coder4silnt-wolf.svg`; the terminal uses a compact wolf banner, and the Linux GUI displays the SVG mark.

## Current capabilities

- Safe HTTP reconnaissance: technology-header hints, linked JavaScript URL inventory, public robots/sitemap/security.txt metadata, status-only checks for common exposed-file paths (without sensitive body retrieval), and a synthetic-origin CORS preflight observation.
- Authorized bounded surface assessment: DNS/IP inventory, passive Certificate Transparency subdomain candidates, 25 common TCP port checks, HTTP headers/cookies, TLS certificate/protocol review, and SSH reachability/banner review.
- Findings ordered by severity, with evidence and remediation guidance. Missing headers are observations, not automatically exploitable vulnerabilities.
- Public-source OSINT search coverage across a curated catalog of 100 platforms, including Facebook, Instagram, TikTok, Snapchat, YouTube, X, LinkedIn, Reddit, GitHub and others. These are public search queries, not 100 direct API integrations.
- Live GitHub public-profile existence check for usernames through the official API; other platform entries remain clearly labeled search leads unless a provider integration is configured.
- Optional Have I Been Pwned API check for an email address when the user configures their own API key.
- Optional phone numbering-plan metadata; this does not identify a subscriber.
- Local JSON reports and report browsing in the terminal and desktop GUI.
- Interactive terminal menu with colored panels, tables, prompts, and graceful plain-terminal fallback.
- Linux desktop GUI and Android Kivy front end share the same `codyegy.core` engine.

## Advanced authorized toolchain

CodyEgy also provides an opt-in orchestration command for installed Nmap, testssl.sh,
WhatWeb, Nuclei (curated HTTP tags only), and OWASP ZAP Baseline. Each active target
must be listed as an exact hostname in a scope file; wildcard entries and automatic
scope expansion are rejected. The tools are not auto-installed.

See [docs/ADVANCED_AUDIT.md](docs/ADVANCED_AUDIT.md) for installation and use.
Example:

```bash
codyegy advanced https://app.your-domain.example --scope-file scope.txt \
  --profile standard --tools nmap,testssl,whatweb,nuclei,zap-baseline --authorized
```

Use `--profile deep --tools nmap` for the full TCP port range with a conservative
timing profile. UDP is not included. Tool outputs and a JSON orchestration report
are saved locally under `reports/`.

## Explicit limitations

- No full web crawler, authenticated testing, exploit validation, brute force, credential stuffing, or data extraction. Only the supplied hostname is actively checked; discovered subdomains remain passive candidates.
- No collection or display of stolen passwords or private personal records.
- No claim of complete dark-web/deep-web visibility.
- No automatic proof that an online profile belongs to a named person.
- The website module is a bounded, non-exploitative assessment, not a full penetration test. It does not scan all TCP/UDP ports, exploit services, perform authenticated tests, or validate CVEs/CVSS.

## Web assessment methodology

Run `codyegy methodology` to display the built-in scope, safe optional inventory commands, and manual-only test boundaries. The detailed guide is [docs/MANUAL_PENTEST_CHECKLIST.md](docs/MANUAL_PENTEST_CHECKLIST.md).

## Requirements

- Python 3.10+
- Termux or Linux for the CLI.
- Linux desktop GUI: PySide6.
- Optional: `phonenumbers` for phone numbering-plan metadata.
- Android APK: built through the documented Buildozer workflow; a debug build must pass CI before it is considered available.

## Termux

```bash
pkg update && pkg upgrade -y
pkg install python git -y
git clone https://github.com/codersilnt-tech/CodeyEgy-Ultimate.git
cd CodeyEgy-Ultimate
python -m pip install -e .
python -m pip install phonenumbers
codyegy
```

The interactive menu offers authorized network surface assessment, username/email/phone OSINT, and saved reports. Website output is grouped into target/IPs, passive subdomains, open TCP ports, TLS/SSH evidence, severity-ranked findings, and remediation.

Direct commands remain available:

```bash
codyegy --help
codyegy username example_user
codyegy email test@example.com
codyegy phone +201000000000
codyegy scan https://your-authorized-domain.example --authorized
```

The `--authorized` flag is an explicit confirmation gate, not a substitute for permission. The scan checks 25 common TCP ports only; it does not perform a full-range or UDP scan.

## Termux graphical GUI (Termux:X11)

The existing Kivy interface can also be displayed through Termux:X11. The
recommended setup uses Debian proot with Debian's `python3-kivy` package;
Termux:X11 itself is only the display server and does not install Kivy.
Follow [docs/TERMUX_GUI.md](docs/TERMUX_GUI.md). Once Kivy and `DISPLAY=:1`
are available, run:

```bash
bash scripts/termux-x11-gui.sh
```

This is a Linux-style GUI session on Android, separate from the native APK.
Both use the same `codyegy.core` assessment engine.

## Linux desktop GUI

```bash
git clone https://github.com/codersilnt-tech/CodeyEgy-Ultimate.git
cd CodeyEgy-Ultimate
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[desktop,osint]"
python gui.py
```

## Android APK

The Kivy front end is in `main.py`; the Buildozer configuration is `mobile/buildozer.spec`. See [mobile/README.md](mobile/README.md). The APK is not considered released until the Android Actions workflow completes successfully and its artifact is checked on a real Android device.

## Optional email exposure lookup

Obtain an API key directly from Have I Been Pwned and keep it private:

```bash
export HIBP_API_KEY='YOUR_PERSONAL_API_KEY'
codyegy email you@example.com
```

Without the key, the provider is reported as `not_configured`; no breach search is claimed.

## Reports and privacy

Reports are saved under `reports/` and may contain the query or target URL. Treat them as sensitive local files. They are not uploaded automatically; do not commit them.

## Tests

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs the unit tests on supported Python versions. GUI rendering and Android packaging also require platform-specific smoke tests.

## Security

Read [SECURITY.md](SECURITY.md) before reporting a suspected issue. Use only authorized targets and lawful public sources.

## License

MIT. See [LICENSE](LICENSE). Third-party services remain subject to their own terms and policies.
