# CodyEgy advanced authorized audit

This opt-in toolchain adds integrations for established assessment tools. It does not silently install tools or run them against hosts discovered during reconnaissance.

## 1. Define the written scope

Create a UTF-8 text file with one exact authorized hostname per line. Do not use wildcard entries.

```text
# Exact hosts named in the signed authorization
app.your-domain.example
api.your-domain.example
```

Every hostname passed to the command must exactly match an entry. A discovered subdomain is not in scope unless it is explicitly listed.

## 2. Install tools separately

Install from each project's official documentation and verify the executable is available in PATH:

- Nmap — TCP port and service inventory.
- testssl.sh — TLS configuration assessment.
- WhatWeb — technology fingerprinting.
- Nuclei — curated HTTP misconfiguration, exposure, TLS and technology templates.
- OWASP ZAP Baseline — passive/baseline web checks.

CodyEgy does not download binaries, templates, Docker images or wordlists automatically. Follow each tool's license and operational guidance.

## 3. Run the standard profile

```bash
codyegy advanced https://app.your-domain.example \
  --scope-file scope.txt --profile standard \
  --tools nmap,testssl,whatweb,nuclei,zap-baseline --authorized
```

The standard Nmap profile checks the top 1,000 TCP ports with light service detection. Nuclei is limited to `misconfig,exposure,ssl,tech` tags and excludes DoS, fuzzing, headless, code, network and workflow templates. ZAP uses its baseline mode.

## 4. Deep TCP inventory

```bash
codyegy advanced https://app.your-domain.example \
  --scope-file scope.txt --profile deep --tools nmap --authorized
```

The deep profile checks the full TCP port range using a conservative timing profile and a 30-minute host timeout. It does not scan UDP. Schedule it with the asset owner because a full TCP inventory creates more traffic than the standard profile.

## Output and interpretation

Each tool's output and a JSON orchestration report are saved locally under `reports/`. Missing tools are reported as `not_installed`; they are not silently skipped. Timeouts and non-zero exit codes are retained in the report.

A tool's completion is not proof that a target is secure. Review results for false positives, confirm affected versions and configurations with the owner, and validate only in the approved scope and window. This integration does not perform brute force, credential stuffing, destructive exploit tests, database extraction, denial-of-service testing or authenticated application testing.

For authenticated testing, business logic, access control/IDOR and exploitability validation, use dedicated test accounts and a staging environment with explicit written approval.

## API description inventory

Add `--api-discovery` to check six conventional OpenAPI/Swagger description
locations on the exact in-scope origin:

```bash
codyegy advanced https://api.your-domain.example --scope-file scope.txt \
  --tools whatweb --api-discovery --authorized
```

This makes only bounded GET requests for API documentation metadata. Redirects
are not followed; response bodies are capped at 1 MB. If a document is found,
the report records its declared API path count and security-scheme names.
This does not invoke API operations, test IDOR, bypass authentication, or prove
that endpoints enforce authorization correctly. Those checks require approved
test identities and a controlled test plan.
