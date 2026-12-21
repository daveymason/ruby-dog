# Roadmap

Planned improvements for upcoming Ruby Dog releases:

## Next (`v0.7.x`)
- **Expanded Lockfile Coverage:** Add `poetry.lock`, `uv.lock`, `composer.lock`, and `pom.xml` parsers alongside existing Ruby, JavaScript, Python, Go, and Rust lockfiles.
- **Automated PR Remediation Suggestions:** Generate copyable patch diffs or PR comment summaries directly from `bin/ruby-dog-scan` in standalone mode.
- **Compliance Snapshots & Drift Alerts:** Scheduled compliance posture diffs and webhook notifications (Slack, Teams, generic JSON) when a CISA KEV advisory lands on an existing project dependency.

## Later (`v0.8.x`)
- **Multi-Repo Portfolio Views:** Roll up NIS2/CRA control pass rates across multiple services with exportable quarterly compliance summaries.
- **License Policy Gates:** Flag disallowed SPDX license expressions alongside vulnerability gates in CycloneDX SBOM exports.
