# The Guardian — Roadmap

Planned improvements for **The Guardian** (*Dependency & Compliance Gate* by [cyberdog.ie](https://cyberdog.ie)).

## Shipped in `v0.7.0` — Brand & Release Cut
- [x] **Tag `v0.7.0` & Publish GHCR Image:** Push `v0.7.0` tag to build and publish `ghcr.io/daveymason/the-guardian:0.7.0` and `latest` via `.github/workflows/release.yml`, and publish the updated GitHub Pages Integrations Hub (`https://daveymason.github.io/the-guardian/`).
- [x] **Dark-Mode Toggle & Cyberdog Theme Polish:** Wired a CSP-strict light/dark toggle in the Rails dashboard masthead using vendored `Fathead UI v0.7.0` + `cyberdog_theme.css` Obsidian & Gold tokens and theme-aware Guardian icons.
- [ ] **GitHub Action Marketplace Listing:** Publish `daveymason/the-guardian` to the GitHub Marketplace under Security & Dependency Management (via the GitHub Release UI).

## Next (`v0.7.x` — Ecosystem Expansion)
- **Gradle & Maven Lockfile Support:** Add `gradle.lockfile`, `build.gradle.kts` / `libs.versions.toml`, and `pom.xml` parsers so JVM & Android repos (including **The Leash**) can replace bespoke OSV scripts with `daveymason/the-guardian`.
- **Expanded Python & PHP Coverage:** Add `poetry.lock`, `uv.lock`, and `composer.lock` parsers alongside existing Ruby, JavaScript, Python, Go, and Rust lockfiles.
- **Automated PR Remediation Comments:** Emit copyable patch diffs or sticky GitHub/GitLab PR comments directly from `bin/guardian-scan` in standalone mode.
- **Compliance Snapshots & Drift Alerts:** Scheduled compliance posture diffs and webhook notifications (Slack, Teams, generic JSON) when a CISA KEV advisory lands on an existing project dependency.

## Later (`v0.8.x` — Platform & Commercial Scale)
- **Push to The Kennel (Central Vault Sync):** Optional webhook/API publisher sending CycloneDX 1.5 SBOMs, VEX decisions, and 6-control NIS2/CRA snapshots straight into **The Kennel** multi-tenant compliance vault.
- **Multi-Repo Portfolio Views & License Policy Gates:** Roll up NIS2/CRA pass rates across services and enforce SPDX license allow/deny policies (e.g., flag AGPL/copyleft drift) alongside vulnerability gates.
- **EU CRA Technical File Export:** One-click signed Annex VII technical documentation bundle combining SBOM, VEX history, Patroller agent audit, and remediation SLA logs.
