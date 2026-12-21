# Changelog

All notable changes to The Guardian *(formerly Ruby Dog)* are documented in this file.

## [0.7.0] - 2026-12-21

### Changed
- **Full rebrand to The Guardian (`the-guardian`)** — Dependency & Compliance Gate in the [cyberdog.ie](https://cyberdog.ie) security suite.
- Renamed Rails module (`TheGuardian`), CLI scanner (`bin/guardian-scan`), GitLab CI component (`templates/the-guardian.yml`), container image (`ghcr.io/daveymason/the-guardian`), SARIF/SBOM/PDF/Evidence Pack filenames (`the-guardian-*`), and primary environment variables (`GUARDIAN_*`, retaining `RUBY_DOG_*` and `GUARDRAIL_*` fallbacks for zero-downtime upgrades).
- Updated UI, PDF reports, and Integrations Hub (`docs/index.html`) to the cyberdog.ie Obsidian & Gold brand identity with official Guardian icons.

## [0.6.0] - 2026-12-21

### Added
- Standalone zero-server CLI scanner (`bin/ruby-dog-scan`) running against an ephemeral `/tmp` SQLite database inside `ghcr.io/daveymason/ruby-dog:0.6.0`.
- Dual-mode GitHub Action (`action.yml`): runs standalone via container when `url` is omitted, or posts to a hosted Ruby Dog server when `url` is provided.
- GitLab CI/CD component (`templates/ruby-dog.yml`) and multi-CI Integrations Hub published to GitHub Pages (`docs/index.html`).
- Release workflow (`.github/workflows/release.yml`) publishing versioned GHCR images with optional Docker Hub mirroring.
- Self-audit CI job running Ruby Dog and The Patroller on every push and pull request.

## [0.5.1] - 2026-12-20

### Changed
- Added GitHub Action Marketplace metadata (`branding`, concise description) and verified full test, RuboCop, and Brakeman gates.
- Removed third-party trademark references from code, tests, migrations, and documentation.

## [0.5.0] - 2026-12-20

### Added
- 6-control EU NIS2 and Cyber Resilience Act compliance readiness dashboard (`/compliance`) with Control #6 ingestion of The Patroller SARIF reports (`POST /api/v1/patroller_reports`).
- Per-user PBKDF2 authentication with role-based access control (`admin`, `reviewer`, `viewer`) and immutable `AuditEvent` history.
- SHA-256 checksummed Auditor Evidence Pack ZIP export (`GET /scans/:id/evidence`).
- Sanitized, token-scoped public Trust Reports (`/trust/:token`).

## [0.4.0] - 2026-12-20

### Added
- Deterministic `0-1000` Priority Score combining CISA KEV, FIRST EPSS, CVSS severity, and fix availability.
- Deduplicated upgrade planner with copyable ecosystem-specific upgrade commands.
- OASIS SARIF v2.1.0 (`GET /api/v1/scans/:id/sarif`) and GitLab Dependency Scanning JSON (`GET /api/v1/scans/:id/gitlab`) exporters.
- Configurable CI gates (`fail_on_kev`, `fail_on_severity`, `ignore_vex_not_affected`).

## [0.3.0] - 2026-12-20

### Added
- Provider-agnostic stdlib OpenAI-compatible `LlmClient` (`/v1/chat/completions`) supporting Ollama, vLLM/LiteLLM, OpenAI, Gemini, and OpenRouter.
- Multi-ecosystem lockfile parsing (`Gemfile.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `package.json`, `requirements.txt`, `go.mod`, `Cargo.lock`).
- Batched OSV.dev queries, CISA KEV enrichment, offline OSV mirror (`bin/rails ruby_dog:mirror_osv`), and private scope filtering (`RUBY_DOG_PRIVATE_SCOPES`).
- Persistent `Dependency` records, CycloneDX 1.5 SBOM + VEX triage states, executive PDF audit reports, and Ruby 4.0.10 / Rails 8.1 upgrade.
