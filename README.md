# CodyEgy Ultimate 4.2

<p align="center">

![coder4silnt glowing wolf](assets/coder4silnt-wolf.svg)

**CODER4SILNT • SECURITY ASSESSMENT • PUBLIC-SOURCE OSINT**

A local-first security assessment workspace for **Termux, Linux, and Debian**.

</p>

CodyEgy combines a polished interactive terminal interface, a native Linux desktop GUI, and an optional Kivy GUI displayed through Termux:X11 with Debian. All interfaces use the same assessment engine and save reports locally.

> **Authorized use only:** assess systems you own or are explicitly authorized to test. The built-in checks are bounded and non-destructive. They do not guarantee exhaustive coverage of the internet, deep web, or dark web; public OSINT search links are leads, not verified identities.

## Project identity

The visual identity is the glowing blue wolf and the **coder4silnt** signature. The terminal workspace uses a compact wolf banner and Rich-powered panels and tables; the desktop and Kivy interfaces use the same dark blue visual theme.

## Features

- **Safe web reconnaissance:** technology-header hints, linked JavaScript URL inventory, public robots/sitemap/security.txt metadata, status-only checks for common exposed-file paths, and a synthetic-origin CORS preflight observation.
- **Bounded authorized surface assessment:** DNS/IP inventory, passive Certificate Transparency subdomain candidates, 25 common TCP port checks, HTTP headers/cookies, TLS certificate/protocol review, and SSH reachability/banner review.
- **Advanced optional toolchain:** explicitly selected Nmap, testssl.sh, WhatWeb, Nuclei with curated HTTP tags, and OWASP ZAP Baseline. Tools must already be installed.
- **Public-source OSINT:** curated search sources for usernames, email addresses, and phone numbers; live public GitHub username check; optional Have I Been Pwned lookup with your own API key; optional phone numbering-plan metadata.
- **Local reporting:** severity-ranked findings, evidence, remediation guidance, JSON reports, and report browsing.
- **Three interfaces:** interactive terminal UI for Termux/Linux/Debian, Linux desktop GUI, and Kivy GUI through Termux:X11/Debian.

## Quick start — Termux

~~~bash
pkg update && pkg upgrade -y
pkg install python git -y
git clone https://github.com/codersilnt-tech/CodeyEgy-Ultimate.git
cd CodeyEgy-Ultimate
python -m pip install -e .
python -m pip install phonenumbers
codyegy
~~~

The terminal opens the interactive CodyEgy workspace. Choose an assessment or OSINT task from the numbered menu.

## Linux and Debian — terminal

~~~bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git
git clone https://github.com/codersilnt-tech/CodeyEgy-Ultimate.git
cd CodeyEgy-Ultimate
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
python -m pip install phonenumbers
codyegy
~~~

## Linux desktop GUI

~~~bash
git clone https://github.com/codersilnt-tech/CodeyEgy-Ultimate.git
cd CodeyEgy-Ultimate
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[desktop,osint]"
python gui.py
~~~

## Termux graphical interface — Termux:X11 + Debian

Termux:X11 provides the display server; the Kivy application runs inside Debian proot. Install the Termux:X11 companion app and Termux packages as described in [docs/TERMUX_GUI.md](docs/TERMUX_GUI.md). Then install Debian and Kivy:

~~~bash
pkg update && pkg install x11-repo termux-x11-nightly proot-distro git -y
termux-x11 :1 &
proot-distro install debian
proot-distro login --shared-tmp debian
~~~

Inside Debian:

~~~bash
apt update
apt install -y python3 python3-kivy python3-venv git
git clone https://github.com/codersilnt-tech/CodeyEgy-Ultimate.git
cd CodeyEgy-Ultimate
export DISPLAY=:1
bash scripts/termux-x11-gui.sh
~~~

See [docs/TERMUX_GUI.md](docs/TERMUX_GUI.md) for setup and troubleshooting.

## Direct commands

~~~bash
codyegy --help
codyegy methodology
codyegy username example_user
codyegy email test@example.com
codyegy phone +201000000000
codyegy scan https://your-authorized-domain.example --authorized
~~~

The --authorized flag is an explicit confirmation gate, not a substitute for permission. Website assessment checks 25 common TCP ports only; it does not perform a full-range or UDP scan.

## Advanced authorized assessment

Each active target must be listed as an exact hostname in a scope file. Wildcards and automatic scope expansion are rejected.

~~~bash
codyegy advanced https://app.your-domain.example \
  --scope-file scope.txt --profile standard \
  --tools nmap,testssl,whatweb,nuclei,zap-baseline --authorized
~~~

Use --profile deep --tools nmap for the full TCP port range with conservative timing. UDP is not included. Tool outputs and a JSON orchestration report are saved locally under reports/.

Read [docs/ADVANCED_AUDIT.md](docs/ADVANCED_AUDIT.md) before using optional external tools.

## Live public OSINT search (free start)

CodyEgy can use Tavily's documented keyless search mode for an initial local allowance of up to 20 successful searches. This is a CodyEgy-side cap, not a guaranteed Tavily quota; Tavily may rate-limit anonymous traffic earlier. No API key or payment card is entered for this initial attempt. Search availability depends on the provider and network connection.

After the keyless allowance, configure one provider key to continue. CodyEgy supports Tavily, Exa, and Serper; it selects the first configured provider in that order. Free plan limits are controlled by each provider and can change. Email and phone searches ask for confirmation before sending the value to an external search provider.

~~~bash
export TAVILY_API_KEY='YOUR_TAVILY_KEY'
# or, alternatively:
export EXA_API_KEY='YOUR_EXA_KEY'
# or:
export SERPER_API_KEY='YOUR_SERPER_KEY'
~~~

Keys are read from environment variables and are never written into reports. Do not commit keys to GitHub. Public search results are leads only and do not establish identity or account ownership. Provider documentation: [Tavily keyless mode](https://tavilyai.mintlify.app/documentation/keyless), [Tavily pricing](https://www.tavily.com/pricing), [Exa pricing](https://exa.ai/pricing/), [Serper](https://serper.dev/).

## Optional email exposure lookup

Get an API key directly from Have I Been Pwned and keep it private:

~~~bash
export HIBP_API_KEY='YOUR_PERSONAL_API_KEY'
codyegy email you@example.com
~~~

Without the key, the provider is reported as not_configured; no breach search is claimed.

## Scope and limitations

- No brute force, credential stuffing, exploit payloads, destructive tests, or data extraction.
- No authenticated testing, full web crawler, or automatic validation of CVEs.
- Only the supplied hostname is actively checked; discovered subdomains remain passive candidates.
- The advanced toolchain is opt-in, uses exact allowlisted hosts, and does not auto-install external tools.
- OSINT search links are public-source leads, not proof of identity or ownership.
- No claim of complete internet, deep-web, or dark-web coverage.

## Privacy and reports

Reports are saved under reports/ and may contain target URLs or submitted queries. Treat them as sensitive local files. Reports are not uploaded automatically; do not commit them.

## Tests

~~~bash
python -m unittest discover -s tests -v
~~~

GitHub Actions tests supported Python versions and smoke-tests the Linux desktop GUI. Actual Termux/X11 display compatibility remains device/environment dependent.

## Security and license

Read [SECURITY.md](SECURITY.md) before reporting a suspected issue. Use only authorized targets and lawful public sources.

MIT License — see [LICENSE](LICENSE). Third-party services remain subject to their own terms and policies.
