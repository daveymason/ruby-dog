![Ruby Dog — Dependency & Compliance Gate by cyberdog.ie](assets/banner.jpg)

# 🐶 Ruby Dog (v0.6.0) — Dependency Vulnerability, CI Gate & EU Compliance Platform

> Built by **[cyberdog.ie](https://cyberdog.ie)** — part of the Cyberdog DevSecOps suite alongside **[The Patroller](https://github.com/daveymason/the-patroller)**. *(Formerly Guardrail.)*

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

## Key Features (v0.5)

- **Exploitability Prioritization & CI Gates:** OSV.dev batch auditing + **CISA KEV** active-exploitation flags + **FIRST.org EPSS** exploit-probability enrichment + deterministic `0-1000` Priority Score, upgrade planner, OASIS **SARIF v2.1.0** (`GET /scans/:id/sarif`), GitLab Dependency Scanning JSON (`GET /scans/:id/gitlab`), and CI gates (`fail_on_kev`, `fail_on_severity`).
- **Continuous Compliance & Evidence Packs:** 6-control NIS2 + EU CRA readiness dashboard (`/compliance`) with **The Patroller** AI Agent & MCP SARIF ingestion (`POST /api/v1/patroller_reports`), per-user PBKDF2 RBAC (`admin` / `reviewer` / `viewer`), immutable `AuditEvent` timeline, SHA-256 checksummed **Auditor Evidence ZIP** (`GET /scans/:id/evidence`), and sanitized public **Trust Reports** (`/trust/:token`).
- **BYO-LLM Remediation (OpenAI-Compatible `/v1/chat/completions`):** Standard stdlib [`LlmClient`](app/services/llm_client.rb) works out of the box with **Ollama** (local), **vLLM / LiteLLM** (enterprise on-prem), and **Gemini / OpenRouter / OpenAI** (cloud).
- **CycloneDX 1.5 SBOM + VEX Triage & Executive Audit PDF:** Persistent `Dependency` records back audits, VEX triage (`in_triage`, `exploitable`, `resolved`, `not_affected`, `false_positive`), and Executive Compliance Audit PDFs (`GET /scans/:id/report`).
- **Air-Gap & Security Hardening:** Offline OSV mirror (`bin/rails ruby_dog:mirror_osv`), `RUBY_DOG_OFFLINE_ONLY` / `RUBY_DOG_PRIVATE_SCOPES`, upload size & binary guards, Rails 8 `rate_limit`, strict CSP, and vendored **FatheadUI `v0.5.1`** CSS (zero external CDN egress).

---

## GitHub Action Usage (Zero Server Required!)

Leave `url` omitted to run Ruby Dog standalone directly inside GitHub Actions using `ghcr.io/daveymason/ruby-dog:0.6.0` (or pass `url` + `token` to post to a hosted Ruby Dog server):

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
