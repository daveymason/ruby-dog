![The Guardian: Dependency & Compliance Gate by cyberdog.ie](docs/banner.jpg)

# The Guardian (`v0.7.0`)

> Built by **[cyberdog.ie](https://cyberdog.ie)** — *Security Without the Bloat.* Paired with **[The Patroller](https://github.com/daveymason/the-patroller)** for AI agent and MCP config auditing. *(Formerly Ruby Dog.)*

The Guardian audits third-party packages across polyglot lockfiles for known vulnerabilities, ranks them by active exploitation (CISA KEV + FIRST EPSS), gates risky builds in CI/CD, and generates audit-ready EU NIS2 and Cyber Resilience Act (CRA) compliance evidence packs.

**Standards & stack:** OSV.dev, CISA KEV, FIRST EPSS, CycloneDX 1.5 SBOM + VEX, OASIS SARIF v2.1.0, GitLab Dependency Scanning JSON, EU NIS2 & CRA evidence packs. Built with Rails 8.1, SQLite3, vendored Fathead UI CSS (Obsidian & Gold theme), and Ruby stdlib HTTP clients.

**Live integrations hub:** https://daveymason.github.io/the-guardian/

---

## Supported Lockfiles & Manifests

| File | Ecosystem | Includes Transitives |
| --- | --- | --- |
| `Gemfile.lock` | RubyGems | Yes (deduplicated across platforms) |
| `package-lock.json` (v1/v2/v3) | npm | Yes |
| `yarn.lock` (Classic v1 & Berry v2+) | npm | Yes |
| `pnpm-lock.yaml` (v6 & v9) | npm | Yes |
| `package.json` | npm | Direct only |
| `requirements.txt` | PyPI | Pinned entries |
| `go.mod` | Go | Yes |
| `Cargo.lock` | crates.io | Yes |

---

## Quickstart: GitHub Actions (No Server Required)

Run The Guardian standalone directly inside CI using the published container image `ghcr.io/daveymason/the-guardian:0.7.0`. Omit `url` for zero-server mode, or supply `url` and `token` to post scans to a hosted Guardian compliance hub.

```yaml
- uses: daveymason/the-guardian@v0.7.0
  with:
    manifest: Gemfile.lock # or Cargo.lock, package-lock.json, yarn.lock, pnpm-lock.yaml, requirements.txt, go.mod
    fail-on-kev: "true"
    fail-on-severity: "high"
    sarif-output: the-guardian.sarif
    sbom-output: the-guardian-sbom.cdx.json

- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: the-guardian.sarif
```

## Quickstart: GitLab CI/CD Component

Include the single canonical component at [`templates/the-guardian.yml`](templates/the-guardian.yml) (or use the standalone Docker image directly):

```yaml
the_guardian_dependency_audit:
  image:
    name: ghcr.io/daveymason/the-guardian:0.7.0
    entrypoint: [""]
  script:
    - /rails/bin/guardian-scan --manifest "$CI_PROJECT_DIR/Gemfile.lock" --project "$CI_PROJECT_PATH" --fail-on-kev true --fail-on-severity high --sarif "$CI_PROJECT_DIR/the-guardian.sarif" --sbom "$CI_PROJECT_DIR/the-guardian-sbom.cdx.json" --gitlab "$CI_PROJECT_DIR/gl-dependency-scanning-report.json"
  artifacts:
    when: always
    paths: [the-guardian.sarif, the-guardian-sbom.cdx.json]
    reports:
      dependency_scanning: gl-dependency-scanning-report.json
```

Copy-paste configs for GitHub, GitLab, Bitbucket, TeamCity, Jenkins, Azure DevOps, CircleCI, and Docker live on the [Integrations Hub](https://daveymason.github.io/the-guardian/).

---

## Key Capabilities

- **Exploitability prioritization & CI gates:** Combines OSV.dev advisories, CISA KEV active-exploitation flags, and FIRST EPSS scores into a deterministic `0-1000` Priority Score, deduplicated upgrade commands, SARIF v2.1.0, GitLab Dependency Scanning JSON, and configurable pass/fail gates.
- **Compliance dashboard & evidence packs:** Tracks 6 automated EU NIS2 and Cyber Resilience Act readiness controls (`/compliance`), ingests The Patroller SARIF reports (`POST /api/v1/patroller_reports`), enforces per-user PBKDF2 RBAC (`admin` / `reviewer` / `viewer`), records an immutable `AuditEvent` log, exports SHA-256 checksummed Evidence Pack ZIPs (`GET /scans/:id/evidence`), and publishes sanitized Trust Reports (`/trust/:token`).
- **SBOM, VEX triage & PDF audit reports:** Exports CycloneDX 1.5 SBOMs with VEX triage states (`in_triage`, `exploitable`, `resolved`, `not_affected`, `false_positive`) and executive compliance PDFs (`GET /scans/:id/report`).
- **Provider-agnostic AI remediation:** Optional stdlib OpenAI-compatible [`LlmClient`](app/services/llm_client.rb) works with local Ollama, on-prem vLLM/LiteLLM, or cloud endpoints via `/v1/chat/completions`.
- **Air-gap & strict-CSP hardening:** Supports offline OSV mirrors (`bin/rails guardian:sync_osv`), `GUARDIAN_OFFLINE_ONLY`, private package scope filtering (`GUARDIAN_PRIVATE_SCOPES`), upload size/binary guards, Rails 8 rate limiting, and vendored Fathead UI CSS with zero external CDN requests.

---

## Self-Hosting & Local Development

Copy `.env.example` to `.env`:

```bash
# Optional BYO-LLM (defaults to local Ollama)
LLM_BASE_URL=http://localhost:11434/v1
LLM_API_KEY=ollama
LLM_MODEL=k9/Doggo:3b

# Privacy & Air-Gap
GUARDIAN_OFFLINE_ONLY=false
GUARDIAN_PRIVATE_SCOPES=@myorg/,internal-

# Authentication (enforced in production unless explicitly disabled)
GUARDIAN_AUTH_TOKEN=change-me
```

```bash
# Docker Compose
docker compose up --build
# Optional Ollama sidecar:
docker compose --profile ai up --build

# Local Ruby (4.0.10)
bundle install
bin/rails db:prepare
bin/rails server

# Hosted REST API scan
curl -X POST http://localhost:3000/api/v1/scans \
  -H "Authorization: Bearer $GUARDIAN_AUTH_TOKEN" \
  -F "manifest=@Gemfile.lock" \
  -F "project=my-service" \
  -F "sync=true"
```

## Testing & Verification

```bash
bin/rails test
bundle exec rubocop
bundle exec brakeman --no-pager --exit-on-warn
bundle exec bundle-audit check
```

See [CHANGELOG.md](CHANGELOG.md), [ROADMAP.md](ROADMAP.md), and [SECURITY.md](SECURITY.md) for release history, planned work, and vulnerability reporting.
