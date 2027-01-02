# CodyEgy Ultimate 5.0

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
- **Image intelligence:** local SHA-256, optional Pillow EXIF/dimensions and perceptual hash, optional local Tesseract OCR, and official manual reverse-image search entry points (Google Lens, Bing Visual Search, TinEye and Yandex). Images are not uploaded automatically.
- **Domain/IP intelligence:** DNS resolution and public RDAP registration context, with private IP lookups kept local.
- **Exposure checks:** optional Have I Been Pwned email breach lookup with an explicit confirmation flag and the user's own API key.
- **Local reporting:** JSON reports plus self-contained escaped HTML export via `codyegy report-html reports/report.json`.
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

### Optional APK analysis in Debian / Termux:X11

The Kivy interface exposes **Android APK analysis** only when the optional Androguard parser is installed in the Python environment running the GUI. Inside Debian, install the extra from the project directory:

~~~bash
python3 -m pip install -e ".[android]"
~~~

The standalone Android debug APK does not bundle Androguard, so this analysis mode is intentionally hidden there. Use the Termux/Linux CLI with the same optional extra, or run the Kivy GUI inside Debian, to analyze local APK files. Analysis is static and does not install or execute the APK.

## Direct commands

~~~bash
codyegy --help
codyegy methodology
codyegy username example_user
codyegy email test@example.com
codyegy phone +201000000000
codyegy image ./photo.jpg --ocr
codyegy image-search ./photo.jpg
codyegy domain example.org
codyegy ip 8.8.8.8
codyegy exposure you@example.org --allow-external
codyegy report-html reports/report.json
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

## Live public OSINT search (keyless fallback)

CodyEgy first tries any configured Tavily, Exa, or Serper API key, then attempts public no-key search through DuckDuckGo HTML and Bing RSS. It automatically tries the next provider when one is blocked, rate-limited, or returns no results. These public endpoints can also impose anti-bot challenges or temporary limits; no provider or number of free searches is guaranteed. The report records each attempted provider and clearly reports when no results were retrieved. The 100 platform URLs are search links only and are never described as completed checks. Email and phone searches require explicit confirmation before the value is sent to an external search provider.

~~~bash
export TAVILY_API_KEY='YOUR_TAVILY_KEY'
# or, alternatively:
export EXA_API_KEY='YOUR_EXA_KEY'
# or:
export SERPER_API_KEY='YOUR_SERPER_KEY'
~~~

Keys are read from environment variables and are never written into reports. Do not commit keys to GitHub. Public search results are leads only and do not establish identity or account ownership. Provider documentation: [Tavily keyless mode](https://tavilyai.mintlify.app/documentation/keyless), [Tavily pricing](https://www.tavily.com/pricing), [Exa pricing](https://exa.ai/pricing/), [Serper](https://serper.dev/).


## Android APK build

The Kivy interface can be packaged as an Android debug APK with Buildozer. The repository includes `buildozer.spec` and a GitHub Actions workflow. Open **Actions → Android APK → Run workflow** to build an unsigned debug APK, then download the `codyegy-android-debug-apk` artifact from the completed run. A tagged push beginning with `v` also triggers this build. The debug APK is for testing; a Play Store or production release requires a separately managed signing key and release configuration.

## Python packages

GitHub Actions builds a wheel and source distribution and publishes them as a downloadable workflow artifact. Termux and Linux can also install directly from the repository with `python -m pip install .` (Termux) or `python -m pip install -e .` (Linux development install).

## Optional email exposure lookup

Get an API key directly from Have I Been Pwned and keep it private:

~~~bash
export HIBP_API_KEY='YOUR_PERSONAL_API_KEY'
codyegy email you@example.com
~~~

Without the key, the provider is reported as not_configured; no breach search is claimed.


### Authentication, session and API review

After a bounded crawl, generate a structured review report:

```bash
codyegy web-review reports/web_crawl_report.json --api-json reports/advanced_api_report.json
```

The review inventories password forms, POST/CSRF review needs, upload fields, and OpenAPI operation-level security declarations. It also records the session lifecycle, role matrix, cross-account access, injection/XSS and upload checks that remain to be performed. Inventory-only observations are not reported as confirmed vulnerabilities.

For a limited GET-only authorization matrix, create a local JSON configuration. Put only environment-variable names in the file; never place session tokens in JSON:

```json
{
  "base_url": "https://example.com/",
  "scope_file": "scope.txt",
  "accounts": {
    "customer": {
      "env": "CODYEGY_CUSTOMER_SESSION",
      "header": "Cookie",
      "prefix": ""
    },
    "admin": {
      "env": "CODYEGY_ADMIN_SESSION",
      "header": "Authorization",
      "prefix": "Bearer "
    }
  },
  "routes": [
    {
      "name": "profile",
      "path": "/api/me",
      "expected_status_by_role": {
        "anonymous": [401, 403],
        "customer": [200],
        "admin": [200]
      }
    },
    {
      "name": "admin-dashboard",
      "path": "/api/admin/dashboard",
      "expected_status_by_role": {
        "anonymous": [401, 403],
        "customer": [403],
        "admin": [200]
      }
    }
  ]
}
```

Set the test sessions in the local shell, then run:

```bash
export CODYEGY_CUSTOMER_SESSION='test-session-value'
export CODYEGY_ADMIN_SESSION='test-admin-session-value'
codyegy authz-matrix matrix.json --authorized
```

The matrix performs bounded GET requests only, checks the exact allowlisted hostname, does not retain response bodies, and never writes session values to reports. Use client-owned test accounts and synthetic data. A status mismatch is a review lead, not proof of an authorization flaw. It does not test POST/PUT/DELETE, login, logout, session rotation, or CSRF.

For a narrow, non-destructive input review, specify parameter names explicitly:

```bash
codyegy input-canary https://example.com/search --scope-file scope.txt --param q --param category --authorized
```

This sends only an inert reflection marker and a single-quote syntax canary through GET parameters. It does not execute JavaScript or SQL, submit forms, or extract data. Reflection and database error signatures are reported as review leads, not confirmed XSS or SQL injection.

Combine outputs from the same target into one client report, then export that combined JSON to HTML or PDF:

```bash
codyegy report-combine reports/web_audit.json reports/web_crawl.json reports/web_review.json reports/authz_matrix.json --output reports/client_assessment.json
codyegy report-html reports/client_assessment.json
codyegy report-pdf reports/client_assessment.json --output reports/client_assessment.pdf --client "Client Name"
```

The combiner rejects mixed targets, deduplicates findings by stable finding ID, preserves source coverage and limitations, and retains each finding's original confidence/status.

## Scope and limitations

- No brute force, credential stuffing, exploit payloads, destructive tests, or data extraction.
- Authenticated access checks are limited to the opt-in GET-only matrix with client test sessions; login/logout, session rotation, write operations and full dynamic penetration tests are not automated.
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

## Image and intelligence modules (5.0)

The image module analyzes local files without uploading them:
- `codyegy image ./photo.jpg` — SHA-256, image dimensions/EXIF when Pillow is installed.
- `codyegy image ./photo.jpg --ocr` — optional local OCR (requires Pillow, pytesseract and the Tesseract system binary).
- `codyegy image-search ./photo.jpg` — opens official provider entry-point URLs; you manually upload the image at the provider. CodyEgy does not automate provider uploads or bypass service controls.
- Linux and Termux graphical interfaces expose image, reverse-image, domain and IP actions in the Public OSINT selector.

Additional public context:
- `codyegy domain example.org` — local DNS resolution plus RDAP registration response.
- `codyegy ip 8.8.8.8` — IP classification and RDAP for global addresses; private/reserved addresses are not sent to RDAP.
- `codyegy exposure you@example.org --allow-external` — optional HIBP breach lookup. Configure `HIBP_API_KEY` first. The flag is explicit consent to send the email address to HIBP.

These features provide public-source leads and metadata, not identity proof, geolocation certainty, account ownership or evidence of current compromise. No face recognition, password testing, credential attacks or automatic image uploads are performed.

## Offline Android APK analysis

Install the optional parser on the computer that will inspect APKs:

~~~bash
python -m pip install -e ".[android]"
codyegy apk ./application.apk
~~~

The analyzer reads APKs locally and never uploads or executes them. It reports manifest permissions, exported activities/services/receivers/providers, debuggable/backup/cleartext settings, package/version metadata, APK SHA-256, and signing certificate fingerprints when exposed by the parser. This is static triage, not a full dynamic assessment; compiled resources, DEX behavior, native code, and runtime traffic are not fully analyzed. An exported component is not automatically a vulnerability. Androguard is not included in the default Termux, Linux GUI, or Buildozer Android dependencies.


### Authorized web crawling

CodyEgy can inventory pages, same-host links, forms, and script references within an exact-host scope. It uses bounded GET-only requests, strips query strings, blocks redirects and cross-host links, and never submits forms or executes exploit payloads.

```bash
codyegy web-crawl https://example.com --scope-file scope.json --authorized --max-pages 50 --max-depth 3 --delay 0.25
```

The crawl is an attack-surface inventory and safe review aid, not a claim of complete penetration testing. Findings such as a POST form without an obvious CSRF-named field require manual validation.


### Active session lifecycle audit

Run the bounded session workflow against a client-owned test account. The command performs a pre-login GET, configured login POST, protected GET, logout POST, then replays the same session against the protected endpoint. Credentials are read from environment variables and are not written to reports. Cookie values are never stored in output.

Example configuration (`session-test.json`):

```json
{
  "base_url": "https://staging.example.test/",
  "scope_file": "scope.txt",
  "endpoints": {"prelogin": "/login", "login": "/api/login", "protected": "/api/me", "logout": "/api/logout"},
  "credentials": {"username_env": "CODYEGY_TEST_USERNAME", "password_env": "CODYEGY_TEST_PASSWORD"},
  "username_field": "email",
  "password_field": "password",
  "login_encoding": "json",
  "expected_status": {"protected": [200], "invalidated": [401, 403]}
}
```

Set test-account credentials in the shell, then run:

```bash
export CODYEGY_TEST_USERNAME='test-user'
export CODYEGY_TEST_PASSWORD='test-password'
codyegy session-audit session-test.json --authorized
```

This initial implementation supports cookie-based sessions and form or JSON login bodies. CSRF token discovery, MFA, bearer tokens returned in JSON, privilege-change rotation, and expiry timing are explicitly reported as limitations. HTTP is refused unless `allow_http_for_staging` is enabled for isolated staging.


### Unified website scan

Run the core exact-host web checks from one command:

```bash
codyegy web-full https://staging.example.test --scope-file scope.json --authorized
```

The orchestrator runs DNS and passive Certificate Transparency inventory, bounded common TCP-port checks, HTTP/TLS and security-header checks, a same-host GET crawl that inventories pages/forms/scripts, conventional OpenAPI/Swagger discovery, CORS preflight checks, discovery-file status checks, and sensitive-path HEAD checks. It combines findings and preserves partial results if one module fails. It does not submit forms, download suspected sensitive files, or invoke discovered API operations.

### Egyptian vehicle plate format

```bash
codyegy plate-egypt '١٢٣ س د ر'
```

This validates common standard plate shapes and normalizes Arabic digits. It does not verify registration or query an official registry. No owner identity or personal data is accessed. A live lookup requires an authorized official service integration; CodyEgy does not invent or scrape a private registry.

### Session lifecycle

```bash
codyegy session-audit session-test.json --authorized
```

Uses client test-account credentials from environment variables and checks login, protected access, logout, and replay of the same session after logout.


### Expanded domain OSINT

The existing `domain` command now also reports public DNS records (A/AAAA, MX, NS, TXT, CAA and DMARC TXT) and summarizes whether SPF/DMARC records were observed. Install the optional DNS dependency with:

```bash
pip install -e '.[osint]'
codyegy domain example.com
```

This is passive DNS metadata only: it does not enumerate guessed DKIM selectors, send mail, or identify domain users. If dnspython is not installed, the command reports that the optional enrichment is unavailable while retaining the existing DNS/RDAP result.


### Synthetic cross-account object access review (BOLA/IDOR)

Use `codyegy object-access-audit object-access-test.json --authorized` with two or more client-owned test accounts and synthetic objects created for the assessment. This performs GET-only owner/non-owner status comparisons, retains no response bodies or session values, and reports non-owner 2xx responses as high-priority review leads. See [docs/OBJECT_ACCESS_AUDIT.md](docs/OBJECT_ACCESS_AUDIT.md) for the configuration format and safety limits.
