# Security Policy

## Supported Versions

Security fixes are released on the latest minor version on `main`:

| Version | Supported |
| --- | --- |
| `0.7.x` | Yes |
| `< 0.7.0` | No |

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via one of the following channels:

1. **GitHub Security Advisories:** Open a private vulnerability report in the Security tab of `daveymason/the-guardian`.
2. **Email:** Send details (reproduction steps, affected version, and impact) to `security@cyberdog.ie`.

Reports are acknowledged within 3 business days. Once a fix is verified, a patched release and advisory will be published.

## Hardening Defaults

- Production deployments enforce authentication (`GUARDIAN_AUTH_TOKEN` or user accounts) unless `GUARDIAN_ALLOW_UNAUTHENTICATED=true` is explicitly set.
- Manifest uploads enforce size limits (`GUARDIAN_MAX_UPLOAD_BYTES`, default 5 MB), null-byte binary rejection, and per-IP rate limits.
- Set `GUARDIAN_OFFLINE_ONLY=true` or `GUARDIAN_PRIVATE_SCOPES` to prevent private package names from leaving your network.
