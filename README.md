![Ruby Dog: Dependency & Compliance Gate by cyberdog.ie](docs/banner.jpg)

# Ruby Dog (`v0.6.0`)

> Built by **[cyberdog.ie](https://cyberdog.ie)**, paired with **[The Patroller](https://github.com/daveymason/the-patroller)** for AI agent and MCP config auditing. *(Formerly Guardrail.)*

Ruby Dog checks your project's third-party packages for known vulnerabilities, tells you which ones are actively exploited, blocks risky builds in CI, and generates the audit files needed for security reviews and EU compliance.

**Standards & stack:** OSV.dev, CISA KEV, FIRST EPSS, CycloneDX 1.5 SBOM + VEX, OASIS SARIF v2.1.0, GitLab Dependency Scanning JSON, EU NIS2 & CRA evidence packs. Built with Rails 8.1, SQLite3, vendored Fathead UI CSS, and Ruby stdlib HTTP clients.

**Live integrations hub:** https://daveymason.github.io/ruby-dog/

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

Run Ruby Dog standalone directly inside CI using the published container image `ghcr.io/daveymason/ruby-dog:0.6.0`. Omit `url` for zero-server mode, or supply `url` and `token` to post scans to a hosted Ruby Dog instance.

```yaml
- uses: daveymason/ruby-dog@v0.6.0
  with:
    manifest: Gemfile.lock # or Cargo.lock, package-lock.json, yarn.lock, pnpm-lock.yaml, requirements.txt, go.mod
    fail-on-kev: "true"
    fail-on-severity: "high"
    sarif-output: ruby-dog.sarif
    sbom-output: ruby-dog-sbom.cdx.json

- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: ruby-dog.sarif
```

## Quickstart: GitLab CI/CD Component

Include the single canonical component at [`templates/ruby-dog.yml`](templates/ruby-dog.yml) (or use the standalone Docker image directly):

```yaml
ruby_dog_dependency_audit:
  image:
    name: ghcr.io/daveymason/ruby-dog:0.6.0
    entrypoint: [""]
  script:
    - /rails/bin/ruby-dog-scan --manifest "$CI_PROJECT_DIR/Gemfile.lock" --project "$CI_PROJECT_PATH" --fail-on-kev true --fail-on-severity high --sarif "$CI_PROJECT_DIR/ruby-dog.sarif" --sbom "$CI_PROJECT_DIR/ruby-dog-sbom.cdx.json" --gitlab "$CI_PROJECT_DIR/gl-dependency-scanning-report.json"
  artifacts:
    when: always
    paths: [ruby-dog.sarif, ruby-dog-sbom.cdx.json]
    reports:
      dependency_scanning: gl-dependency-scanning-report.json
```

Copy-paste configs for GitHub, GitLab, Bitbucket, TeamCity, Jenkins, Azure DevOps, CircleCI, and Docker live on the [Integrations Hub](https://daveymason.github.io/ruby-dog/).

---

## Key Capabilities

- **Exploitability prioritization & CI gates:** Combines OSV.dev advisories, CISA KEV active-exploitation flags, and FIRST EPSS scores into a deterministic `0-1000` Priority Score, deduplicated upgrade commands, SARIF v2.1.0, GitLab Dependency Scanning JSON, and configurable pass/fail gates.
- **Compliance dashboard & evidence packs:** Tracks 6 automated EU NIS2 and Cyber Resilience Act readiness controls (`/compliance`), ingests The Patroller SARIF reports (`POST /api/v1/patroller_reports`), enforces per-user PBKDF2 RBAC (`admin` / `reviewer` / `viewer`), records an immutable `AuditEvent` log, exports SHA-256 checksummed Evidence Pack ZIPs (`GET /scans/:id/evidence`), and publishes sanitized Trust Reports (`/trust/:token`).
- **SBOM, VEX triage & PDF audit reports:** Exports CycloneDX 1.5 SBOMs with VEX triage states (`in_triage`, `exploitable`, `resolved`, `not_affected`, `false_positive`) and executive compliance PDFs (`GET /scans/:id/report`).
- **Provider-agnostic AI remediation:** Optional stdlib OpenAI-compatible [`LlmClient`](app/services/llm_client.rb) works with local Ollama, on-prem vLLM/LiteLLM, or cloud endpoints via `/v1/chat/completions`.
- **Air-gap & strict-CSP hardening:** Supports offline OSV mirrors (`bin/rails ruby_dog:mirror_osv`), `RUBY_DOG_OFFLINE_ONLY`, private package scope filtering (`RUBY_DOG_PRIVATE_SCOPES`), upload size/binary guards, Rails 8 rate limiting, and vendored Fathead UI CSS with zero external CDN requests.

---

## Self-Hosting & Local Development

Copy `.env.example` to `.env`:

```bash
# Optional BYO-LLM (defaults to local Ollama)
LLM_BASE_URL=http://localhost:11434/v1
LLM_API_KEY=ollama
LLM_MODEL=k9/Doggo:3b

# Privacy & Air-Gap
RUBY_DOG_OFFLINE_ONLY=false
RUBY_DOG_PRIVATE_SCOPES=@myorg/,internal-

# Authentication (enforced in production unless explicitly disabled)
RUBY_DOG_AUTH_TOKEN=change-me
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
  -H "Authorization: Bearer $RUBY_DOG_AUTH_TOKEN" \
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
