# 🐶 Ruby Dog (v0.3) — Automated Dependency Vulnerability & EU Compliance Auditor

*(Formerly Guardrail.)*

Ruby Dog audits third-party dependencies across polyglot lockfiles and produces
developer-ready remediation alongside **CycloneDX 1.5 SBOM + VEX** exports,
**CISA KEV** active-exploitation flags, and **EU NIS2 + Cyber Resilience Act (CRA)**
compliance evidence.

Built with **Rails 8.1**, **SQLite3**, server-rendered HTML, **vendored FatheadUI**
(zero external CDN requests, strict CSP), and **Ruby stdlib HTTP clients** (no
heavy SDK dependencies).

---

## Supported Manifests & Lockfiles

| File | Ecosystem | Includes Transitives |
|------|-----------|----------------------|
| `Gemfile.lock` | RubyGems | ✅ (deduplicated across platforms) |
| `package-lock.json` (v1/v2/v3) | npm | ✅ |
| `yarn.lock` (Classic v1 & Berry v2+) | npm | ✅ |
| `pnpm-lock.yaml` (v6 & v9) | npm | ✅ |
| `package.json` | npm | Direct only |
| `requirements.txt` | PyPI | Pinned entries |
| `go.mod` | Go | ✅ |
| `Cargo.lock` | crates.io | ✅ |

---

## Key Features (v0.3)

- **Fast OSV.dev Batch Auditing + Local Caching:** Queries `POST /v1/querybatch` in chunks of 200 with 6-hour `Rails.cache` caching, CVSS v3.x vector severity scoring, exponential backoff retries, and honest offline-fallback provenance banners.
- **CISA KEV Active-Exploitation Enrichment:** Flags CVEs listed in CISA's Known Exploited Vulnerabilities catalog to trigger mandatory 24-hour NIS2 Art. 23 & EU CRA Art. 14 escalation warnings.
- **BYO-LLM Remediation (OpenAI-Compatible `/v1/chat/completions`):** Standard stdlib [`LlmClient`](app/services/llm_client.rb) works out of the box with **Ollama** (local), **vLLM / LiteLLM** (enterprise on-prem), and **Gemini / OpenRouter / OpenAI** (cloud). Dynamically displays local vs. external LLM host status in the UI.
- **CycloneDX 1.5 SBOM + VEX Triage:** Persistent `Dependency` records back both audits and SBOM exports. Engineers and reviewers record CycloneDX VEX states (`in_triage`, `exploitable`, `resolved`, `not_affected`, `false_positive`) and justifications directly in the UI.
- **EU NIS2 & CRA Compliance Evidence + Executive Audit PDF:** Maps findings onto exact clauses of **Directive (EU) 2022/2555 (NIS2)** and **Regulation (EU) 2024/2847 (CRA)**, downloadable as a single Executive Compliance Audit PDF (`GET /scans/:id/report`).
- **Projects, Scan Diffing, CI API & Scheduled Re-scans:** Group scans by project, track newly introduced and resolved CVEs across scans, integrate into CI/CD via `POST /api/v1/scans`, and run daily Solid Queue re-scans with webhook alerts.
- **Security Hardening:** Optional/production-enforced `RUBY_DOG_AUTH_TOKEN` (session + Bearer token), upload size & binary guards, Rails 8 `rate_limit`, prompt-injection delimiters, strict CSP, vendored FatheadUI CSS, and `RUBY_DOG_OFFLINE_ONLY` / `RUBY_DOG_PRIVATE_SCOPES` air-gap controls.

---

## Configuration

Copy `.env.example` to `.env`:

```bash
# BYO-LLM (defaults to local Ollama)
LLM_BASE_URL=http://localhost:11434/v1
LLM_API_KEY=ollama
LLM_MODEL=k9/Doggo:3b

# Privacy / Air-Gap
RUBY_DOG_OFFLINE_ONLY=false
RUBY_DOG_PRIVATE_SCOPES=@myorg/,internal-

# Authentication (enforced automatically in production unless explicitly disabled)
RUBY_DOG_AUTH_TOKEN=change-me
```

---

## CI/CD API Usage

```bash
curl -X POST http://localhost:3000/api/v1/scans \
  -H "Authorization: Bearer $RUBY_DOG_AUTH_TOKEN" \
  -F "manifest=@Gemfile.lock" \
  -F "project=my-service" \
  -F "sync=true"
```

---

## Getting Started & Testing

```bash
# Docker Compose
docker compose up --build
# Optional Ollama sidecar:
docker compose --profile ai up --build

# Local Ruby (4.0.10)
bundle install
bin/rails db:prepare
bin/rails server

# Test suite & security checks
bin/rails test
bundle exec brakeman --no-pager
bundle exec bundle-audit check
```
