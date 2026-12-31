# Security Policy

## Reporting
Report vulnerabilities privately via GitHub Security Advisories on this repository (do not open a public issue with exploit details). Include reproduction steps, affected version/commit, and impact.

## Scope guarantees
- HTTPS-only, port-443-only fetching with DNS pinning and SSRF blocking (private, loopback, link-local, CGNAT, metadata, and non-canonical IP forms are rejected before any egress).
- `robots.txt` (RFC 9309) is honored by default; bot walls and CAPTCHA challenges are skipped, never bypassed.
- No PII collection: customer emails, phones, names, addresses, cookies, and tokens are never stored; sensitive query parameters are redacted.
- No secrets are required at build or run time beyond the Apify platform's own actor-run context.
