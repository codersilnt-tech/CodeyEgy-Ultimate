# CodyEgy object-level authorization review

This module performs a bounded, GET-only authorization comparison using **synthetic records created by the service owner** and at least two client-owned test accounts. It is designed to identify high-priority BOLA/IDOR review leads without enumerating production identifiers or retrieving response bodies.

## Configuration

Save as `object-access-test.json`:

```json
{
  "base_url": "https://staging.example.test/",
  "scope_file": "scope.json",
  "accounts": {
    "owner_a": {
      "env": "CODYEGY_OWNER_A_SESSION",
      "header": "Authorization",
      "prefix": "Bearer "
    },
    "user_b": {
      "env": "CODYEGY_USER_B_SESSION",
      "header": "Authorization",
      "prefix": "Bearer "
    }
  },
  "objects": [
    {
      "name": "synthetic-invoice-a",
      "path_template": "/api/invoices/{object_id}",
      "object_id": "TEST-INVOICE-1001",
      "owner_role": "owner_a",
      "other_roles": ["user_b"],
      "expected_owner_statuses": [200],
      "expected_other_statuses": [401, 403, 404]
    }
  ]
}
```

Create the object using the application's normal test workflow so it belongs only to `owner_a`. Never use a production customer ID or a guessed identifier.

## Run

```bash
export CODYEGY_OWNER_A_SESSION='test-session-value'
export CODYEGY_USER_B_SESSION='test-session-value'
codyegy object-access-audit object-access-test.json --authorized
```

The tool requests the configured object once as its owner and once for each configured non-owner role. It records HTTP status and sampled byte count only; response bodies and session values are not retained. A non-owner 2xx response is reported as a **HIGH, needs-review** BOLA/IDOR lead, not as a confirmed data leak.

## Limits

- GET only; no create, update, delete, transfer, or other state-changing request is sent.
- Maximum 30 explicitly configured synthetic objects and four test roles.
- Exact-host scope validation and public-DNS preflight are required.
- Redirects are not followed.
- The check does not enumerate object IDs, inspect production records, or prove the contents returned by a 2xx response.
- Confirm every lead with the application owner and synthetic data before final classification.
