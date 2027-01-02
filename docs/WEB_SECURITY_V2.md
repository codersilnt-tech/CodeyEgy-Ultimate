# CodyEgy Web Security Core — development milestone

This branch introduces the first isolated 2.0 web-assessment foundation without replacing the existing scan or OSINT workflows.

## Scope file

Create a JSON scope file containing exact hostnames only:

```json
{
  "project": "Client assessment",
  "authorization_reference": "Written authorization reference",
  "allowed_hosts": ["www.client.example", "api.client.example"]
}
```

Wildcards, URL paths, ports, and implicit subdomains are rejected. The new low-impact web audit requires both an exact scope entry and an explicit authorization flag. It resolves the target and blocks non-public IP destinations before its HTTP request. Cross-host redirects are rejected.

## Initial capability

- Exact-host scope validation.
- Bounded HTTP response sampling.
- HTTPS final-URL observation.
- Missing security-header observations.
- Stable finding identifiers and normalized severity/status fields.
- Executive summary counts.
- Branded PDF export through an optional ReportLab dependency.

Missing headers are reported as potential configuration findings, not confirmed exploitable vulnerabilities. This milestone is not a full penetration test and does not test authentication, authorization, injection, business logic, or exploitability.

## CLI usage

Create `scope.json` as shown above, then run:

```bash
codyegy web-audit https://www.client.example --scope-file scope.json --authorized
```

The JSON result is saved in the existing local reports directory. Install the optional PDF dependency and export a branded report:

```bash
python -m pip install 'codyegy[reports]'
codyegy report-pdf reports/ASSESSMENT.json --output reports/client-assessment.pdf --client "Client Name" --company "Your Company"
```

Use the actual JSON path printed by the web-audit command. PDF output uses ReportLab and is intentionally not included in the Android APK dependencies.

## Platform strategy

Core modules use the Python standard library. ReportLab is optional and should not be included in the Android APK dependency set. The existing Termux/Linux/APK entry points remain unchanged in this milestone.
