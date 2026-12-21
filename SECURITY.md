# Security Policy

## Supported Versions

Security fixes are released on the latest minor version on `main`:

| Version | Supported |
| --- | --- |
| `0.6.x` | Yes |
| `< 0.6.0` | No |

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via one of the following channels:

1. **GitHub Security Advisories:** Open a private vulnerability report in the Security tab of `daveymason/ruby-dog`.
2. **Email:** Send details (reproduction steps, affected version, and impact) to `security@cyberdog.ie`.

Reports are acknowledged within 3 business days. Once a fix is verified, a patched release and advisory will be published.

## Hardening Defaults

- Production deployments enforce authentication (`RUBY_DOG_AUTH_TOKEN` or user accounts) unless `RUBY_DOG_ALLOW_UNAUTHENTICATED=true` is explicitly set.
- Manifest uploads enforce size limits (`RUBY_DOG_MAX_UPLOAD_BYTES`, default 5 MB), null-byte binary rejection, and per-IP rate limits.
- Set `RUBY_DOG_OFFLINE_ONLY=true` or `RUBY_DOG_PRIVATE_SCOPES` to prevent private package names from leaving your network.
