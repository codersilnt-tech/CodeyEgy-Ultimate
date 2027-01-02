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

## Local usage (after CLI integration)

The next integration step will expose the new engine through the CLI and connect report generation to saved assessments. Until then, these modules are importable APIs and the test suite is their validation surface.

## Platform strategy

Core modules use the Python standard library. ReportLab is optional and should not be included in the Android APK dependency set. The existing Termux/Linux/APK entry points remain unchanged in this milestone.
