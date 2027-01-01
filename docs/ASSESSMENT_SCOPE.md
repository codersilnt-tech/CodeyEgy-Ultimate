# CodyEgy 4.2 — assessment and OSINT scope

## Authorized website surface review

The CLI and terminal menu require an explicit authorization confirmation. The current bounded scan:

- Resolves the supplied hostname and reports its IP addresses.
- Queries public Certificate Transparency records for candidate subdomains. Candidate names are passive intelligence only; they are not actively scanned.
- Tests 25 common TCP service ports on the supplied hostname using bounded connection attempts.
- Reports open ports and service labels. SSH is limited to TCP reachability and the unauthenticated SSH identification banner; no login attempts are made.
- Reviews the requested HTTP response, selected security headers, cookie attributes, and server-header disclosure.
- Reviews TLS certificate validation, negotiated protocol/cipher, expiry, and certificate DNS names on the requested HTTPS port and open common HTTPS alternate ports.
- Ranks observations by severity and records evidence and remediation suggestions in the same structured JSON report shown in the terminal.

An open port, software banner, missing header, or certificate observation is not automatically an exploitable vulnerability. The tool does not assign invented CVSS scores. It does not exploit, authenticate, brute-force, crawl, extract data, scan UDP, or run a full TCP port range. It is not a substitute for a scoped professional penetration test.

## Public OSINT coverage

The catalog contains 100 named public websites/platforms, including Facebook, Instagram, TikTok, Snapchat, YouTube, X, LinkedIn, Reddit, GitHub, and developer, creator, media, and community platforms. These entries produce public search-engine queries. They are not direct integrations with all 100 providers and do not guarantee that a profile exists or belongs to the queried person.

The GitHub public-profile check is an official API lookup. Have I Been Pwned is optional and requires the user's own API key. Phone metadata describes numbering-plan validity/region only; it does not identify a subscriber. Search terms are sent to a search engine only if the user opens a generated search link.

## Deep web and dark web

There is no complete or authoritative index of the deep web or dark web. CodyEgy does not claim full coverage and does not search stolen credential dumps, private records, or access-controlled markets. Future integrations must use documented lawful threat-intelligence APIs, explicit user configuration, and provider terms.

## Release and test criteria

A code change is not a completed release until the CI test matrix passes, the Termux and Linux entry points are smoke-tested, and any platform-specific packaging is built and tested on a real device.\n\n## Additional safe reconnaissance\n\nCodyEgy 4.2 collects homepage technology-header hints, lists linked JavaScript URLs without downloading those scripts for secret extraction, checks robots.txt/sitemap.xml/security.txt metadata, sends a single synthetic-origin CORS OPTIONS request, and probes a fixed list of common sensitive paths using HEAD only. It never fetches bodies from .env or .git paths, performs wordlist fuzzing, or extracts secrets. A 200 response is a lead requiring manual verification, not proof of exposure.\n\n## Authentication, sessions, access control, injection, and business logic\n\nThese remain guided/manual test areas. The scanner does not submit login attempts, brute-force passwords, alter password-reset flows or JWT signatures, replay authenticated sessions, change object identifiers, attempt privilege escalation, modify prices/orders/coupons, upload executable files, or send SQLi/XSS/SSRF/LFI/command-injection payloads. Validate these only in a dedicated staging environment with test accounts, explicit written scope, and an approved test plan. Burp Suite can support controlled manual review.\n\nExternal tools such as Nmap, WhatWeb, Subfinder, Amass, FFUF, Gobuster, Katana, Nuclei, Nikto, SQLmap, Dalfox, and Burp Suite are not bundled or silently invoked; listing them in a methodology does not imply integration or execution.\n