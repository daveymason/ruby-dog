# Ruby Dog (v0.5.0, formerly Guardrail) — Shipped Status (0.3 / 0.4 / 0.5), Security Audit & Ecosystem Overview

> **Branch:** `main` (tagged `v0.5.0`) | **Date:** 2026-12-20 | **Rails 8.1.4.1 / Ruby 4.0.10 / SQLite3 / Vendored FatheadUI `v0.4.0` (WCAG AA verified)**
> **Verification baseline:** `122 runs, 528 assertions, 0 failures` · **Brakeman:** `0 warnings` (15 controllers, 10 models, 12 templates) · **`bundle-audit`:** `0 vulnerabilities` · **RuboCop:** `105 files inspected, 0 offenses`
> **Shipped releases:** `v0.3.0` (core hardening + BYO-LLM + 8 lockfiles + KEV + CRA/VEX) · `v0.4.0` (EPSS/0-1000 priority score, SARIF/GitLab CI + gates, `/projects` UI, air-gap OSV mirror, `docs/` launchpad) · `v0.5.0` (6-control continuous compliance monitor, Patroller SARIF ingestion, per-user PBKDF2 RBAC, immutable `AuditEvent` timeline, SHA-256 Auditor Evidence ZIP, sanitized public Trust Reports)
> **Ecosystem peers:** **FatheadUI `v0.4.0`** (on `main`, tagged `v0.4.0`, `10.27 KB` gzipped, 19/19 WCAG AA, `fathead-ui-mcp` stdio server) · **The Patroller `v0.2.0`** (public `daveymason/the-patroller`, Rust CLI + slim WASM playground)

---

## 1. Ruby Dog 0.3 — Completed Milestones (Merged on `main`, Tagged `v0.3.0`)

All 8 planned milestones for `0.3` (plus the Ruby Dog rename, Ruby `4.0.10` security bump for `CVE-2026-132825`, `libssl-dev` Docker fix, and FatheadUI `v0.2.0` sync) are merged on `main`:

- [x] **Milestone 1 — Critical Correctness & Scanner-Trust Fixes**
  - Fixed 4-part Ruby/Rails version truncation (`7.0.4.3`, `8.1.4.1`) in `OsvClient` & `AdvisoryClient`.
  - Deduplicated multi-platform `Gemfile.lock` specs in `ManifestParser` and guarded non-Hash `package.json`.
  - Added pure-Ruby CVSS v3.0/v3.1 base-score calculation fallback in `OsvClient#extract_severity`, socket cleanup (`#close`), and reset recovery.
  - Added `scans.advisory_source` provenance tracking (`osv`, `offline_fallback`, `partial_fallback`) with UI warning banner and accurate CycloneDX `source` metadata.
  - Fixed `RemediationsController` "0 findings" notice bug + duplicate-enqueue guard, PDF double-`.pdf` filename bug + full `clean()` coverage, incomplete SBOM 422 guard, and RFC-valid `purl` version encoding.
  - Updated `Gemfile.lock` (Rails `8.1.4.1`, Rack `3.2.9`, Puma `8.2.0`, SQLite3 `2.10.2`, Nokogiri `1.19.7`, `websocket-driver 0.9.2`, etc.) → `bundle-audit` clean.
- [x] **Milestone 2 — Standard OpenAI-Compatible `LlmClient` Refactor**
  - Replaced `OllamaClient` with stdlib `LlmClient` targeting `POST <LLM_BASE_URL>/chat/completions` (`LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`, `LLM_TEMPERATURE`), preserving base path prefixes (`/v1`, `/v1beta/openai`, `/api/v1`).
  - Works out of the box with Ollama, vLLM/LiteLLM, Google Gemini, OpenRouter, and OpenAI.
  - Added `LlmClient.local?` so the UI truthfully distinguishes on-device/LAN LLMs from external cloud hosts.
  - Hardened `GenerateRemediationJob` against prompt injection via `<advisory_data>` delimiters and field sanitization.
- [x] **Milestone 3 — Multi-Ecosystem Lockfile Parsers**
  - Added native stdlib parsers for `package-lock.json` (v1/v2/v3 with transitives), `yarn.lock` (Classic v1 & Berry v2+), `pnpm-lock.yaml` (v6 & v9, `aliases: false`), `requirements.txt` (`PyPI`), `go.mod` (`Go`), and `Cargo.lock` (`crates.io`).
- [x] **Milestone 4 — OSV `/v1/querybatch`, Caching & CISA KEV Enrichment**
  - Migrated `OsvClient` to chunked `POST /v1/querybatch` + deduplicated `GET /v1/vulns/:id`, 6-hour `Rails.cache` caching, and exponential backoff retries.
  - Added `KevClient` (CISA Known Exploited Vulnerabilities catalog, 24h cache) + `vulnerabilities.kev` flag, `🔥 KEV` badges, KEV-first sorting, and automatic 24h NIS2 Art. 23 / EU CRA Art. 14 escalation.
  - Added `RUBY_DOG_OFFLINE_ONLY` and `RUBY_DOG_PRIVATE_SCOPES` air-gap/privacy controls (with `GUARDRAIL_*` backward-compat fallbacks).
- [x] **Milestone 5 — Security Hardening & Vendored FatheadUI CSS**
  - Vendored FatheadUI `v0.2.0` locally into `app/assets/stylesheets/fathead_ui.css` (zero external CDN egress).
  - Moved dropzone JS to `app/assets/javascripts/guardrail.js`, eliminated all inline styles/scripts, and enabled strict CSP (`default_src :self`, `script_src :self`, `style_src :self`).
  - Added `RUBY_DOG_AUTH_TOKEN` session + Bearer authentication (fail-closed in production unless `RUBY_DOG_ALLOW_UNAUTHENTICATED=true`), 5 MB upload cap + binary/UTF-8 guards, Rails 8 `rate_limit` on auth/scans/remediations, bulk remediation cap (`RUBY_DOG_MAX_BULK_REMEDIATIONS`), and TLS/Host hardening in `production.rb`.
- [x] **Milestone 6 — Persistent `Project` & `Dependency`, `ScanDiff`, CI API & Scheduled Re-scans**
  - Added `Project` and `Dependency` models (`AuditManifestJob` persists dependencies as single source of truth for SBOMs & diffs).
  - Added `ScanDiff` comparing consecutive scans (+new CVEs, −resolved CVEs, dep churn).
  - Added CI/CD JSON API (`POST /api/v1/scans` with `sync=true` & `GET /api/v1/scans/:id`).
  - Added `ScheduledRescanJob` + `config/recurring.yml` with SSRF-protected webhook alerts on newly disclosed CVEs.
- [x] **Milestone 7 — EU CRA Mapping, CycloneDX VEX Triage & Executive Audit PDF**
  - Added `CraMapping` citing Regulation (EU) 2024/2847 (Annex I & Art. 14 24h/72h reporting).
  - Added CycloneDX 1.5 VEX triage (`vex_status`, `vex_justification`, `vex_notes`) editable in UI via `PATCH /vulnerabilities/:id` and exported inside SBOM `analysis` blocks.
  - Added full-scan Executive Compliance Audit PDF (`GET /scans/:id/report`).
- [x] **Milestone 8 — UI/UX Polish**
  - Added safe server-side markdown renderer (`render_remediation_markdown`, HTML-escaped + strict allowlist `sanitize`, multi-line fenced code block safe).
  - Replaced disruptive 2-second `<meta http-equiv="refresh">` with smart JSON status polling that preserves active tabs (`?tab=...`) and never interrupts open dialogs or active form inputs.
  - Added recent-scans History switcher in the masthead and updated `README.md`.

---

## 2. Post-0.3 Security Audit & Bug Re-Sweep

### A. Automated Checks (Post-0.3)
- **`bin/rails test`**: 108 runs, 405 assertions, 0 failures, 0 errors.
- **`bundle exec brakeman`**: 0 warnings across 10 controllers, 5 models, 7 templates.
- **`bundle exec bundle-audit check`**: 0 vulnerabilities in `Gemfile.lock`.
- **`bundle exec rubocop`**: 78 files inspected, 0 offenses.

### B. Issues Caught & Fixed During Final Sweep
1. **YAML Alias-Bomb DoS (`ManifestParser#parse_pnpm_lock`)** — `YAML.safe_load` originally passed `aliases: true`, which would allow crafted YAML anchor expansion on untrusted `pnpm-lock.yaml` uploads. Switched to `aliases: false`.
2. **Webhook SSRF (`ScheduledRescanJob#notify_webhook`)** — Added DNS resolution + IP range blocking (`127.0.0.0/8`, RFC1918, `169.254.0.0/16` cloud metadata, IPv6 loopback/ULA/link-local) unless `GUARDRAIL_ALLOW_PRIVATE_WEBHOOKS=true` is explicitly set by the operator.
3. **Concurrent `Project.find_or_create_by_name` Race** — Added `rescue ActiveRecord::RecordNotUnique` retry lookup so parallel CI jobs for the same new project don't 500.
4. **Multi-Line Fenced Code Block Bug (`render_remediation_markdown`)** — Extracted fenced ` ``` ` blocks into placeholders before line splitting so `<pre><code>` blocks stay valid instead of getting split into `<p>` tags.
5. **Production Solid Queue/Cache Schema Guard** — `db/queue_schema.rb` and `db/cache_schema.rb` are not yet generated in this repo; gated `:solid_queue` / `:solid_cache_store` in `production.rb` behind `GUARDRAIL_SOLID_ADAPTERS=true` so `Dockerfile` deploys don't crash on missing tables.

### C. Residual Risks & Remaining Bugs to Track
| ID | Severity | Finding | Where | Next Action |
| :---: | :---: | :--- | :--- | :--- |
| **RES-0** | **Fixed** | **Ruby `4.0.2` RCE (`CVE-2026-132825` — "Ruby2Shell").** Bumped `.ruby-version`, `Dockerfile`, and `Dockerfile.dev` to `4.0.10`. Update local `ruby-build` + `rbenv install 4.0.10` (or run via Docker) when running locally. | `.ruby-version`, `Dockerfile`, `Dockerfile.dev` | Done (install `4.0.10` locally via `rbenv` when convenient). |
| **RES-1** | **Medium** | **Single Shared Access Token (No Per-User Identity / RBAC).** `RUBY_DOG_AUTH_TOKEN` protects the instance from unauthenticated access, but all users share one credential — no individual attribution for VEX triage decisions (auditors ask *"who marked this CVE `not_affected` and when?"*). | `app/controllers/application_controller.rb`, `app/models/vulnerability.rb` | Add per-user accounts / SSO + immutable `audit_events` log (see Enterprise Stop-Gap & 0.5). |
| **RES-2** | **Fixed** | **DNS Rebinding Window on Webhook Delivery.** Fixed on `v0.3` by pinning the validated IP directly on `Net::HTTP#ipaddr=` in `ScheduledRescanJob#notify_webhook`. | `app/jobs/scheduled_rescan_job.rb` | Done. |
| **RES-3** | **Medium** | **No In-App UI for Configuring Project Webhooks / Rescan Toggle.** `Project` supports `webhook_url`, `repository_url`, and `rescan_enabled`, but currently they can only be set via DB/console or API extension. | `app/models/project.rb` | Add a `/projects` management screen (or Project settings modal) in `0.4`. |
| **RES-4** | **Medium** | **Offline Mode Coverage Is Still Only 14 Hardcoded Advisories.** When `RUBY_DOG_OFFLINE_ONLY=true` is used in air-gapped environments, `AdvisoryClient` only covers 14 old 2021–2023 CVEs. | `app/services/advisory_client.rb` | Support syncing/mounting an offline OSV GCS zip dump into SQLite for real air-gapped enterprise scanning (`0.4`). |
| **RES-5** | **Low** | **Solid Queue / Solid Cache Schemas Not Yet Installed.** Production defaults to in-process `:async` + `:memory_store` until `db/queue_schema.rb` & `db/cache_schema.rb` are generated and `RUBY_DOG_SOLID_ADAPTERS=true` is enabled. | `config/environments/production.rb`, `db/` | Run Solid Queue/Cache install generators and verify `bin/jobs` + `SOLID_QUEUE_IN_PUMA=1` in Docker Compose. |
| **RES-6** | **Low** | **`rate_limit` Uses Memory Store by Default.** In multi-process Puma (`WEB_CONCURRENCY > 1`) without Solid Cache/Redis, rate-limit counters are per-worker rather than global. | `app/controllers/*.rb` | Pair with shared Solid Cache or Redis in multi-worker production deployments. |
| **RES-7** | **Low** | **CVSS v4 Vector Parsing Not Implemented Yet.** `OsvClient#extract_cvss_score` calculates CVSS v3.0/v3.1 base scores accurately, but OSV is gradually adding CVSS v4.0 vectors (which currently fall through to `"medium"` if `database_specific.severity` is absent). | `app/services/osv_client.rb` | Add CVSS v4.0 scoring support or use an upstream qualitative/score field when present. |
| **RES-8** | **Low** | **Missing GitHub Actions CI & Repo Housekeeping.** `.github/workflows/ci.yml` is not yet re-added (so PRs don't auto-run `bin/ci`), `git remote` still points to `daveymason/guardrail.git`, and local `fathead_ui.css` is still `v0.2.0` (while FatheadUI `v0.3.0` is ready). | `.github/workflows/`, `app/assets/stylesheets/fathead_ui.css`, `.gitignore` | Add `.github/workflows/ci.yml` + sync FatheadUI `v0.3.0` at the start of `0.4`; rename GitHub repo remote if desired. |

---

## 3. Enterprise-Readiness Stop-Gap Analysis — What Stops a 200+ Person Enterprise from Buying Today?

Ruby Dog `0.3` is now a **genuinely useful, accurate, self-hostable tool for small-to-midsize engineering teams and consultants**. However, if you put `0.3` in front of an enterprise CISO, Security Architect, or Procurement team, **seven concrete blockers** would stall a PO:

1. **Identity, SSO & RBAC (Hard Blocker):**
   - Enterprise security won't approve a shared static `RUBY_DOG_AUTH_TOKEN`. They require **OIDC / SAML 2.0 SSO** (Okta, Microsoft Entra ID, Google Workspace), **org/team tenancy**, and **RBAC** (e.g., *Viewer/Auditor* read-only role vs. *Engineer* scan/triage vs. *Admin* policy/LLM config).
2. **Immutable Audit Trail ("Who Triaged What & When?") (Hard Compliance Blocker):**
   - Under NIS2 and EU CRA audits, a VEX status of `not_affected` is worthless without **non-repudiation**: timestamp, authenticated user identity, previous value, justification, and optional approval sign-off.
3. **Native GitHub / GitLab / Bitbucket Integrations (Workflow Blocker):**
   - `POST /api/v1/scans` works in CI, but enterprises expect **zero-config GitHub App / GitLab integration**: automatic PR comment annotations, status checks that fail builds on Critical/KEV, auto-discovery of lockfiles across 100+ repos, and scheduled rescans without manually uploading lockfiles.
4. **True Air-Gapped Advisory Database Mirror (Regulated EU / Defense Blocker):**
   - Financial, healthcare, energy, and public-sector NIS2 entities often run in restricted egress networks. Right now `RUBY_DOG_OFFLINE_ONLY=true` only checks 14 mock CVEs — enterprises need an **importable OSV.dev offline bundle** (`gs://osv-vulnerabilities`) synced into local storage on a schedule.
5. **High-Availability Database & Durable Queue Packaging (Ops Blocker):**
   - SQLite is awesome for single-node SMB installs, but enterprises running Kubernetes/HA want **PostgreSQL support**, a **Helm chart**, pre-wired **Solid Queue** workers, Prometheus `/metrics`, and structured JSON logs.
6. **License Compliance & Transitive Dependency Graph (Legal/Supply-Chain Blocker):**
   - Enterprise AppSec/Legal teams routinely bundle **SPDX license risk** (GPL/AGPL detection in commercial software) and **"why is this transitive package even here?"** dependency paths alongside CVE scanning.
7. **Vendor Assurance & Packaging:**
   - Signed container images (Cosign / SLSA provenance), Ruby Dog's own published SBOM per release, documented security policy (`SECURITY.md`), and a clear licensing/support model (e.g., Apache-2.0 core + commercial enterprise features).

---

## 4. Cross-Repo Ecosystem Audit (Updated 2026-12-20)

All 7 issues flagged in the original pre-`v0.2` FatheadUI audit (`tabs-accordian-dropdown.css` split, hidden Font Awesome dependency, 40 stacked `backdrop-filter` rules, aggressive `*` reset, unconditional animations, 1.25 MB icons, and missing compact controls) are **100% resolved** across **FatheadUI `v0.2.0` & `v0.3.0`**.

Current state across the 3-repo suite:

| Repo | Version / Branch | Status & Verification | Immediate Next Housekeeping |
| :--- | :--- | :--- | :--- |
| **`ruby-dog`** | `v0.3.0` on `main` (`fd65421`, tagged) | 108 tests, 0 Brakeman, 0 `bundle-audit`, 0 RuboCop, Docker `ruby:4.0.10-slim` verified. Still embeds FatheadUI `v0.2.0`. | Re-add `.github/workflows/ci.yml`, sync FatheadUI `v0.3.0`, decide whether to commit `.gitignore` (ignores `instructions.md`/`node_modules`) & rename GitHub remote from `guardrail.git`. |
| **`the-patroller`** | `v0.1.0` on `main` (`3eda262`, tagged) | 9 Rust tests, 0 clippy warnings, WASM + FatheadUI `v0.3.0` playground live-verified (0px mobile overflow). | Create GitHub remote + push `main` & `v0.1.0`, add `.github/workflows/ci.yml` + Pages deploy, shrink WASM via `regex-lite`/`wasm-opt`. |
| **`fathead-ui`** | `v0.3.0` on branch `v0.3` (`e6fc6bc`) | `10.18 KB` gzipped core + `0.92 KB` marketing add-on, 100% `color-mix(in oklab)`, `explorer.html` + `npm test` passing in headless Chrome. | Merge `v0.3` → `main`, push + tag `v0.3.0` (enables jsDelivr CDN pinning), add `.github/workflows/ci.yml`, retire stale `ROADMAP.md`. |

---

## 5. Next Phase Plan — Ruby Dog `0.4` (Exploitability & CI Gates), `0.5` (Continuous Compliance), GitLab/GitHub Extensions & Dev Launchpad

### Strategy Check: Does the Exploitability (`0.4`) + Continuous Compliance (`0.5`) Positioning Still Make Sense?
**Yes — even more strongly after shipping Ruby Dog `0.3`, The Patroller `v0.1`, and FatheadUI `v0.3`:**
- Mid-market EU software companies still pay a brutal dual-SaaS tax (**\$15k–\$50k/yr** for hosted SCA + **\$15k–\$40k/yr** for hosted compliance platforms) while sending proprietary lockfiles and compliance artifacts to US clouds.
- With **EU CRA 24-hour reporting live since Sept 11, 2026** and **full SBOM/lifecycle enforcement arriving Dec 11, 2027**, buyers actively need a self-hosted tool that combines *actionable engineering triage* (`0.4`) with *auditor-ready compliance proof* (`0.5`).
- **FatheadUI `v0.3.0`** now ships the exact primitives `0.4`/`0.5` need with zero custom CSS: `.fh-ui-meter` (priority & readiness gauges), `.fh-ui-timeline` (immutable audit logs), `.fh-ui-stepper` (compliance onboarding), `.fh-ui-banner` (24h KEV/CRA alerts), `.fh-ui-toast-stack` (triage feedback), `.fh-ui-chip`, `.fh-ui-segmented`, and `fathead-ui/marketing.css` (for the developer launchpad webpage).

---

### Ruby Dog `0.4` — Exploitability Prioritization + CI/GitLab Release (Developer & AppSec Power)

*Goal: Give engineering teams highest-value SCA developer ergonomics — exploitability prioritization, copy-paste upgrade commands/diffs, native GitLab & GitHub MR/PR security integration, FatheadUI `v0.3.0` upgrade, and air-gapped OSV support — at zero per-seat SaaS cost.*

0. **Foundation: Sync FatheadUI `v0.3.0` & Re-add `.github/workflows/ci.yml`** *(Easy — Do First)*
   - Vendor `fathead-ui/dist/fathead-ui.min.css` (`v0.3.0`) into `app/assets/stylesheets/fathead_ui.css` to unlock `.fh-ui-meter`, `.fh-ui-timeline`, `.fh-ui-stepper`, `.fh-ui-banner`, `.fh-ui-toast-stack`, responsive navbar/button-groups, and 100% `color-mix()` theming.
   - Add a clean `.github/workflows/ci.yml` running `bin/ci` (tests, Brakeman, `bundle-audit`, RuboCop) on PRs and pushes to `main`.

1. **Exploitability Priority Score (0–1000) & "Fix These First" View** *(Medium)*
   - Combine **CISA KEV** (+400), **EPSS** (Exploit Prediction Scoring System — free FIRST.org API, 0–300), **CVSS severity** (0–200), and **Fix Available** (+100) into a single deterministic Priority Score rendered with FatheadUI `v0.3` `.fh-ui-meter`.
   - Add FatheadUI filter chips (`.fh-ui-chip`: `KEV Only`, `Fix Available`, `Unresolved VEX`, `Critical/High`) and a "Top 5 Highest-Impact Upgrades" summary (showing which single package bump resolves the most CVEs at once).
   - *Files:* `app/services/epss_client.rb` *(new)*, `app/services/priority_scorer.rb` *(new)*, `db/migrate/<ts>_add_epss_and_priority_to_vulnerabilities.rb`, `app/views/dashboards/_report.html.erb`

2. **Native GitLab CI Component + GitHub Action + SARIF / GitLab Report Exporters** *(Medium — High Distribution Leverage)*
   - **Why GitLab matters:** Self-hosted GitLab has huge market share across regulated EU NIS2/CRA enterprises.
   - Add **OASIS SARIF v2.1.0** (`GET /api/v1/scans/:id/sarif` → feeds **GitHub Code Scanning / PR Security tab** natively) and **GitLab Dependency Scanning / Code Quality JSON** (`GET /api/v1/scans/:id/gitlab` → surfaces vulnerabilities **natively inside GitLab Merge Requests**).
   - Ship a reusable **GitLab CI Component (`ci/gitlab/ruby-dog.yml`)** and **GitHub Action (`action.yml`)** with configurable fail gates (`fail_on_kev: true`, `fail_on_severity: high`, `ignore_vex_not_affected: true`) that return `"gate_passed": false` / exit code `1`.
   - *Files:* `app/services/sarif_exporter.rb` *(new)*, `app/services/gitlab_exporter.rb` *(new)*, `app/controllers/api/v1/scans_controller.rb`, `ci/gitlab/ruby-dog.yml` *(new)*, `action.yml` *(new)*

3. **Project Management UI + One-Click Upgrade Commands & Draft Patch Diffs** *(Medium)*
   - Full `/projects` dashboard showing every tracked repo, trend sparkline, last scan age, CI gate policy, and webhook URL configuration UI (fixing `RES-3`).
   - Deterministic ecosystem upgrade commands (`bundle update --conservative ...`, `npm install pkg@fixed`, `go get ...`) + optional BYO-LLM breaking-change notes & downloadable `.patch` diff.
   - *Files:* `app/controllers/projects_controller.rb` *(new)*, `app/views/projects/*.html.erb` *(new)*, `app/services/upgrade_command_builder.rb` *(new)*

4. **Air-Gapped OSV Offline Mirror & SPDX License Risk** *(Hard)*
   - Rake task (`bin/rails ruby_dog:sync_osv`) to download & index OSV ecosystem dumps locally into SQLite so `RUBY_DOG_OFFLINE_ONLY=true` has full CVE coverage (fixing `RES-4`).
   - Extract SPDX license metadata into CycloneDX `components[].licenses` and flag copyleft/unknown licenses.
   - *Files:* `lib/tasks/osv_sync.rake` *(new)*, `app/services/local_osv_client.rb` *(new)*, `app/services/sbom_generator.rb`

---

### Ruby Dog `0.5` — Continuous Compliance, Controls & Buyer Trust Release

*Goal: Turn Ruby Dog's technical scans into automated, continuous, auditor-ready EU NIS2 + CRA compliance proof — replacing spreadsheets and \$30k GRC add-ons for software supply-chain controls.*

1. **Automated Pass / Fail Compliance Controls & Readiness Score (%)** *(Medium)*
   - Upgrade the Compliance tab into a **continuous live control monitor** evaluated continuously per Project and org-wide, mapped directly to NIS2 Art. 21/23 & EU CRA Annex I / Art. 14:
     - ✅ / ❌ *SBOM freshness*: Valid CycloneDX 1.5 SBOM generated within last 30 days (CRA Annex I, NIS2 Art. 21(2)(d)).
     - ✅ / ❌ *24-Hour Active Exploitation SLA*: Zero un-triaged CISA KEV findings older than 24 hours (CRA Art. 14, NIS2 Art. 23).
     - ✅ / ❌ *Critical Patch SLA*: Zero open Critical findings unresolved > 7 days (configurable policy).
     - ✅ / ❌ *Continuous Monitoring Active*: Scheduled re-scan or CI scan ran within last 7 days (NIS2 Art. 21(2)(f)).
     - ✅ / ❌ *100% High/Critical VEX Triage*: Every High/Critical CVE has an attributed VEX status & justification.
   - *(Optional Synergy)* Ingest **The Patroller's SARIF output** as an additional *"AI Agent & MCP Config Security"* control in the same dashboard!
   - *Files:* `app/services/compliance_evaluator.rb` *(new)*, `app/models/compliance_policy.rb` *(new)*, `app/views/dashboards/_compliance_controls.html.erb` *(new)*

2. **Multi-User Accounts, OIDC SSO, RBAC & Immutable Compliance Audit Log** *(Hard)*
   - Replace single shared token with per-user authentication + OIDC SSO (Okta / Entra ID / Google) and 3 roles (`admin`, `engineer`, `auditor`).
   - Record an immutable `AuditEvent` trail for every scan, VEX status change, policy edit, and report export (*who*, *when*, *old → new*, *justification*) — fixing `RES-1` and satisfying NIS2/CRA non-repudiation.
   - *Files:* `app/models/user.rb`, `app/models/audit_event.rb`, `app/controllers/sessions_controller.rb`, `app/controllers/vulnerabilities_controller.rb`

3. **One-Click Auditor Evidence Zip & Shareable "Supply-Chain Trust Report"** *(Medium)*
   - Export a timestamped, SHA-256 checksummed **Compliance Evidence Bundle (`.zip`)** containing: Executive Compliance PDF + CycloneDX 1.5 SBOM+VEX JSON + Automated Controls Pass/Fail CSV + Audit Trail JSON.
   - Generate a read-only, revocable **Supply-Chain Trust Summary** (tokenized link or sanitized executive PDF) that EU software vendors can hand directly to enterprise procurement teams during security questionnaires — showing readiness score, SBOM freshness, zero-KEV attestation, and NIS2/CRA alignment **without exposing internal package names**.
   - *Files:* `app/services/evidence_pack_builder.rb` *(new)*, `app/controllers/trust_reports_controller.rb` *(new)*, `app/views/trust_reports/show.html.erb` *(new)*

---

### Developer Distribution & Getting-Started Webpage (Package for Adoption)

To let other developers try Ruby Dog in **under 30 seconds** (instead of cloning and building locally):

1. **Publish Multi-Arch Prebuilt Images to GHCR (`ghcr.io/daveymason/ruby-dog:0.3` / `:latest`):**
   - Add a lightweight release workflow on git tags (`v*`) that builds `linux/amd64` + `linux/arm64` from `Dockerfile`, attaches a CycloneDX SBOM + Cosign signature, and publishes to GHCR.
   - One-command developer start:
     ```bash
     docker run -p 3000:3000 -e RUBY_DOG_ALLOW_UNAUTHENTICATED=true ghcr.io/daveymason/ruby-dog:0.3
     ```
2. **Static Developer Launchpad Webpage (`docs/` on GitHub Pages, built with FatheadUI `v0.3.0` + `fathead-ui/marketing.css`):**
   - **Hero & 30-Second Quickstart:** Clear positioning (*"Self-hosted dependency gate & continuous EU NIS2/CRA compliance — one Docker container, BYO-LLM"*), clean dashboard screenshot, and copy-paste `docker run` + `docker compose` commands.
   - **Interactive Config Generator (FatheadUI `.fh-ui-segmented` + `.fh-ui-chip` + tiny vanilla JS):** Devs pick their **LLM provider** (Ollama / vLLM / Gemini / OpenRouter / OpenAI) + **CI platform** (GitHub Actions / GitLab CI) + **Privacy mode** (Live OSV / Private Scopes / Air-Gap) → outputs ready-to-copy `.env`, `docker-compose.yml`, and CI pipeline YAML.
   - **Sample Artifact Gallery:** Let engineers and compliance leads inspect a real downloadable **Executive Audit PDF**, **CycloneDX 1.5 SBOM+VEX JSON**, and **NIS2 + CRA Evidence view** before installing anything.
   - **Docs Tabs:** *Quickstart*, *Supported Lockfiles (8)*, *CI/CD API & GitLab/GitHub Gates*, *BYO-LLM Guide*, *Air-Gap & Security Model* (`SECURITY.md`).

---

## 6. Ruby Dog vs. The Patroller — Compare, Contrast & How They Work Together

| Dimension | **Ruby Dog** (`ruby-dog`) | **The Patroller** (`the-patroller`) |
| :--- | :--- | :--- |
| **Security Layer** | **Software Supply Chain (SCA / SBOM / CVEs)** — third-party libraries & dependencies | **AI Agent Harness & MCP Configs (SAST / Policy Linting)** — agent prompts, skills & tool permissions |
| **Target Files** | `Gemfile.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `package.json`, `requirements.txt`, `go.mod`, `Cargo.lock` | `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.cursorrules`, `copilot-instructions.md`, `mcp.json`, `claude_desktop_config.json` |
| **Threat Model** | Known CVEs, actively exploited vulns (CISA KEV), unpatched transitives, EU NIS2/CRA compliance gaps | Embedded secrets in agent instructions/MCP env, prompt injection overrides, unbounded shell commands, wildcard scopes, unpinned `npx` MCP servers |
| **Runtime & Architecture** | Stateful **Rails 8 + SQLite** web dashboard, background jobs, persistent history/diffs, PDF & CycloneDX SBOM+VEX, BYO-LLM remediation (`v0.3.0` shipped) | Stateless **Rust CLI + WASM** zero-dependency binary (`patroller`) + \$0 client-side FatheadUI `v0.3.0` browser playground (`v0.1.0` shipped); outputs Text, OASIS SARIF v2.1.0, GitLab Code Quality JSON |
| **Network Usage** | Queries OSV.dev + CISA KEV + optional LLM (supports air-gap/offline mode) | **Zero network / zero filesystem in core** — 100% deterministic offline static rules |
| **Primary Audience** | DevSecOps, Engineering Leads, Compliance/GRC officers (EU NIS2 & CRA) | AI-native developers, platform engineers, security teams adopting coding agents & MCP servers |

### Are They Similar? Can They Be Used Together?
- **Minimal overlap, high synergy:** They share one small seam — **The Patroller's `PT104`** flags unpinned `npx -y @org/pkg` MCP servers (an AI tool supply-chain risk), while **Ruby Dog** audits pinned package lockfiles against live CVEs & produces compliance artifacts. Otherwise, they defend **two completely different halves** of a modern AI-assisted codebase.
- **How they combine into a unified "Secure AI-Native Repo" stack:**
  1. **PR / CI Gate (Fast, Dual Check):** Run `patroller check . --format sarif` (milliseconds, catches unsafe `AGENTS.md` / `mcp.json` changes) alongside `POST /api/v1/scans` to Ruby Dog (catches vulnerable lockfiles + CISA KEV).
  2. **Continuous Posture & Compliance Hub (Future Integration):** Ruby Dog can ingest The Patroller's SARIF output (or run the `patroller` binary as an optional scanner plugin) so an organization's **Executive Audit PDF** and **Continuous Compliance Controls (v0.5)** cover *both* traditional software supply-chain security (NIS2/CRA) **and** AI agent / MCP governance in one dashboard.


---

## 7. Post-v0.5 Extensive Code & Security Review (2026-12-20)

### A. Automated Verification Baseline
- **`bin/rails test`**: 122+ runs, 530+ assertions, 0 failures, 0 errors (verified locally in `ruby:4.0.10-slim` and on GitHub Actions CI).
- **`bundle exec brakeman`**: 0 warnings across 15 controllers, 10 models, 12 templates.
- **`bundle exec bundler-audit check`**: 0 known vulnerabilities in `Gemfile.lock`.
- **`bundle exec rubocop`**: 105 files inspected, 0 offenses.
- **CSP (`config/initializers/content_security_policy.rb`)**: Strict `default_src :self`, `script_src :self`, `style_src :self`, `object_src :none`, `frame_ancestors :none` (zero inline scripts/styles, FatheadUI `v0.4.1` self-hosted).

### B. Security & Code Findings Caught & Fixed Today
1. **RBAC Bypass on Remediation Endpoints (`app/controllers/remediations_controller.rb`) — Medium [FIXED]:** Read-only `auditor` accounts could previously POST to `/vulnerabilities/:id/remediate`, `/scans/:id/remediate_all`, or `/scans/:id/remediate_selected`, triggering outbound LLM calls and mutating vulnerability state. Added `before_action :require_write_access!` + integration test coverage.
2. **CSV Formula Injection (`app/services/compliance_evaluator.rb`) — Low [FIXED]:** `csv_escape` now neutralizes leading spreadsheet formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) with a leading `'` so `compliance-controls.csv` inside the Auditor Evidence ZIP is safe to open in Excel/LibreOffice.
3. **CI Least-Privilege (`permissions: contents: read`) — Low [FIXED]:** Scoped `.github/workflows/ci.yml` explicitly to `contents: read`.
4. **FatheadUI `v0.4.1` Container-Width Fix Synced [FIXED]:** Synced `dist/fathead-ui.min.css` (`width: 100%` on `.fh-ui-container` / `.fh-ui-card` + 19/19 WCAG AA contrast).

### C. Remaining Residual Risks to Track
| ID | Severity | Finding | Where | Mitigation / Next Step |
| :---: | :---: | :--- | :--- | :--- |
| **RD-SEC-1** | **Medium** | **No Built-In OIDC/SAML Flow Yet (Local PBKDF2 Only):** `users.oidc_sub` column exists and local email/password + RBAC works, but enterprises require live OIDC/SAML SSO (Okta / Entra ID / Google Workspace) + admin user-management UI (currently users are seeded via console/rake). | `app/models/user.rb`, `app/controllers/sessions_controller.rb` | Ship stdlib OIDC authorization-code + PKCE flow & `/admin/users` management UI in `v0.6`. |
| **RD-SEC-2** | **Medium** | **No In-App Encryption at Rest for Stored `raw_content` / `webhook_url`:** Lockfiles and Slack/Teams webhook URLs are stored in plaintext SQLite columns. | `app/models/scan.rb`, `app/models/project.rb` | Enable Rails 8 Active Record Encryption (`encrypts :webhook_url`) with `ACTIVE_RECORD_ENCRYPTION_*` keys in `v0.6`. |
| **RD-SEC-3** | **Low** | **`osv_sync.rake` Uses External `unzip` Without Entry Size/Path Cap:** Downloads from trusted official Google OSV GCS bucket, but validating zip entry paths / uncompressed size defends against malformed upstream archives. | `lib/tasks/osv_sync.rake` | Validate entries with `unzip -Z1` (reject `..` / absolute paths) and size cap before extraction. |
| **RD-SEC-4** | **Low** | **Per-Worker Rate Limits & In-Process Queue Without Solid Adapters:** Production defaults to `:memory_store` / `:async` unless `RUBY_DOG_SOLID_ADAPTERS=true` and Solid schemas are installed. | `config/environments/production.rb` | Install `db/queue_schema.rb` & `db/cache_schema.rb` and ship production `docker-compose.prod.yml` with PostgreSQL option. |
| **RD-SEC-5** | **Low** | **CVSS v4.0 Vector Scoring Not Yet Implemented:** Falls back to `"medium"` when OSV omits `database_specific.severity`. | `app/services/osv_client.rb` | Add CVSS v4.0 base-score support or upstream severity fallback. |

---

## 8. Ruby Dog Stop-Gap Analysis (What Blocks Larger Enterprise POs Today?)

`v0.4.0` and `v0.5.0` closed 4 of the original 7 enterprise blockers (RBAC + per-user auth, immutable `AuditEvent` trail, GitHub/GitLab CI integrations + SARIF/GitLab reports, and air-gapped OSV mirror). The **remaining 4 stop-gaps** before a 200+ person enterprise signs a PO:

1. **SSO (OIDC/SAML) + Admin User Provisioning UI:** Security teams won't create users via `rails console`; need one-click OIDC login + `/admin/users` invite/role screen.
2. **Embedded Patroller Binary (`Dockerfile`) + Direct `AGENTS.md` / `mcp.json` Scanning:** Today users run `patroller` separately and upload SARIF; bundling `COPY --from=ghcr.io/daveymason/the-patroller:0.2.1 /patroller /usr/local/bin/patroller` turns Ruby Dog into an all-in-one SCA + AI Agent Security appliance.
3. **HA Deployment Packaging (PostgreSQL + Solid Queue + Helm/Compose + `SECURITY.md`):** Kubernetes/HA ops teams expect Postgres, durable background jobs, `/metrics`, Cosign-signed GHCR images, and a formal `SECURITY.md` + release SBOM.
4. **Transitive Dependency Graph & Full Ecosystem License Extraction:** SPDX licenses are extracted for `package-lock.json` today; extend to `Gemfile.lock`, `Cargo.lock`, `go.mod`, and `yarn.lock`/`pnpm-lock.yaml` with copyleft policy alerts (GPL/AGPL).

---

## 9. Updated Next Steps — Ruby Dog `v0.6.0`
- [ ] **Embed The Patroller (`v0.2.1`) inside Ruby Dog:** `COPY --from=ghcr.io/daveymason/the-patroller:0.2.1 /patroller /usr/local/bin/patroller` in `Dockerfile`, add `PatrollerScanner` service, and let users drop `AGENTS.md` / `CLAUDE.md` / `.cursorrules` / `mcp.json` directly into Ruby Dog's upload form (auto-populating `CTL-06`, Evidence ZIP, and Trust Reports).
- [ ] **Stdlib OIDC SSO + `/admin/users` RBAC UI + `encrypts :webhook_url`:** Close `RD-SEC-1` and `RD-SEC-2`.
- [ ] **Solid Queue / Solid Cache Schemas + PostgreSQL / Docker Compose Production Stack + `SECURITY.md`:** Close `RD-SEC-4` and ops stop-gaps.
- [ ] **Dogfood `the-patroller@v0.2.1` in `.github/workflows/ci.yml`** and publish `docs/` via GitHub Pages.
