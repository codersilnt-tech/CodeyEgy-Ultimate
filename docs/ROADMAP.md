# Roadmap and validation

## CodyEgy 4.2 — current project scope

CodyEgy is maintained for **Termux, Linux, and Debian** only. The current built-in scanner remains a bounded, synchronous, non-destructive assessment.

- Shared engine across Terminal, Linux desktop GUI, and Kivy GUI through Termux:X11/Debian.
- Authorized bounded DNS, passive CT candidates, common TCP ports, HTTP headers/cookies, TLS, SSH, web metadata and CORS observations.
- Public-source OSINT leads; search links are not direct integrations or proof of identity.
- Local JSON reports and report browsing.

## Security Assessment Suite — staged implementation

### Foundation added in this branch
- Optional httpx async transport with bounded concurrency, response-size limits and redirect-following disabled.
- Async token bucket with automatic rate reduction on HTTP 429/503.
- BasePlugin, PluginContext, and PluginRegistry; plugin execution requires explicit authorization.
- External rule loading from JSON-compatible YAML; ordinary YAML can use optional PyYAML.
- SARIF 2.1.0 and standalone HTML report exporters.
- CLI export commands: codyegy export-sarif and codyegy export-html.

Install the optional async transport with python -m pip install -e ".[assessment]". The async transport and plugin framework are foundations and are not yet wired into the default scanner.

### Follow-on modules (not yet implemented)
1. Integrate async transport and plugin execution into scan orchestration, preserving exact-host scope and safe-by-default controls.
2. Multi-source passive subdomain discovery (CT, public DNS datasets, and web archives), then optional DNS validation without automatically scanning discovered hosts.
3. Technology fingerprinting from headers, HTML metadata, cookies and public JS/CSS references; bounded JS endpoint inventory without authentication or secret exfiltration.
4. Expand security-header, cookie, CORS and TLS configuration observations. Legacy TLS/cipher probes remain opt-in and rate-limited.
5. Passive CVE correlation through NVD/OSV with version-confidence labels; no exploit validation.
6. security.txt, robots and sitemap policy review; redacted secret-pattern/entropy findings that never print or transmit secret values.
7. CVSS v4.0 only when a defensible vector and documented calculator are available; otherwise report severity as an observation and do not fabricate a score.
8. Optional local/API LLM summaries, disabled by default, with explicit consent and redaction before any external transmission.
9. PDF output and richer HTML visualizations, plus CI/SARIF examples.
10. Pure-Python-friendly installation and ARM/Termux smoke tests; optional dependencies must not break the base CLI.

## Safety and validation gates

- Default checks are passive or bounded metadata requests; no brute force, exploit payloads, fuzzing, destructive tests, credential use or data extraction.
- Discovered hosts remain candidates and are never added to active scope automatically.
- Any high-volume or legacy-protocol test requires a separate explicit opt-in and exact authorized scope.
- Treat 429/503 as throttling signals; never attempt to evade WAF controls.
- Reports must redact secrets, preserve evidence provenance and distinguish confirmed observations from leads.
- A feature is complete only after unit tests, CI, Termux/Linux smoke tests and documentation review.

## Platform validation

Automated CI is necessary but not sufficient. Termux, ARM and Termux:X11 behavior must be checked on real supported devices. No claim of exhaustive internet, deep-web or dark-web coverage is made.
