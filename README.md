# 🛡️ Guardrail — Automated Dependency Vulnerability Auditor

Guardrail catches known vulnerabilities in your project's dependencies.
Upload a `Gemfile.lock` (RubyGems) or `package.json` (npm) and Guardrail parses
the manifest, matches each dependency against an advisory feed, and renders a
clean report of the CVEs that affect you — split by severity, with remediation
steps, a **CycloneDX SBOM export**, and a **NIS2 compliance mapping**.

Built with **Rails 8.1** (≥ 7.2), **SQLite3**, server-rendered HTML, and the
**FatheadUI** CSS framework. There is effectively **no JavaScript**: the live
report updates itself with a plain `<meta http-equiv="refresh">` tag while the
background job runs.

---

## How it works

```
Upload (form_with)                 ScansController#create
  Gemfile.lock / package.json  ──▶  • detect file type
                                    • persist raw text to Scan
                                    • enqueue AuditManifestJob (async)
                                    • redirect to dashboard

AuditManifestJob (ActiveJob)        DashboardsController#index
  pending → processing              renders the latest scan:
  • parse manifest (native Ruby)      • empty state (no scans)
  • match vs AdvisoryClient           • "scanning…" + auto-refresh (in progress)
  • insert Vulnerability rows         • summary tiles + CVE table (completed)
  → completed | failed
```

### Parsing (native Ruby, no extra gems)
- **`Gemfile.lock`** → `Bundler::LockfileParser` (with a regex fallback).
- **`package.json`** → `JSON.parse`, merging `dependencies` + `devDependencies`.

### Advisory matching
By default Guardrail queries the free [**OSV.dev**](https://osv.dev) API for real
vulnerabilities via [`OsvClient`](app/services/osv_client.rb) (stdlib `Net::HTTP`,
no key). It detects actual CVEs in any npm/RubyGems manifest and recommends the
lowest fix above the installed version. **Privacy note:** this sends package
names + versions to OSV.dev.

If OSV is unreachable, the audit transparently falls back to
[`AdvisoryClient`](app/services/advisory_client.rb) — a small offline table of
well-known CVEs (`actionpack`, `nokogiri`, `express`, `lodash`, …). Both expose
the same `advisories_for(name, version)` interface, so the job uses them
interchangeably.

---

## The report

A completed scan shows summary tiles (dependencies, vulnerabilities, severity
breakdown), then three tabs above the detail — all rendered server-side and
switched with **zero JavaScript** (CSS-only, radio-driven):

| Tab | What it shows |
|-----|----------------|
| 🛡️ **Vulnerabilities** | The findings table — package, installed/fixed version, advisory, severity, with per-row AI remediation + PDF export. |
| 🤖 **Remediation** | The recommended fix for each finding: the plain upgrade step, plus on-device AI guidance (Risk / Fix / Verify) when generated. |
| 📋 **Compliance** | The exact **NIS2** clauses this audit produces evidence for (see below). |

### SBOM export (CycloneDX) — `⬇️ SBOM`

Every completed report can download a **[CycloneDX 1.5](https://cyclonedx.org)**
SBOM of all third-party packages via
[`SbomGenerator`](app/services/sbom_generator.rb). CycloneDX is the OWASP SBOM
standard built for security: the export carries both the component inventory
(with [purls](https://github.com/package-url/purl-spec)) **and** a
`vulnerabilities` array linking each known CVE back to the component it affects —
the supply-chain evidence NIS2 asks for, in one machine-readable artifact.

```
GET /scans/:id/sbom  →  application/vnd.cyclonedx+json
```

### NIS2 compliance mapping

The **Compliance** tab maps Guardrail's output onto the operative clauses of the
**NIS2 Directive — [Directive (EU) 2022/2555](https://eur-lex.europa.eu/eli/dir/2022/2555/oj)**,
via [`Nis2Mapping`](app/services/nis2_mapping.rb). Rather than a vague "helps with
NIS2" claim, it quotes the exact article text and explains *why* a dependency
audit is evidence for it:

- **Article 21(2)(d)** — supply chain security (the dependency inventory + SBOM).
- **Article 21(2)(e)** — vulnerability handling and disclosure (the OSV matching).
- **Article 21(2)(a)** — risk analysis (severity ranking).
- **Article 21(2)(f)** — assessing measure effectiveness (re-scan after a fix).
- **Article 23** — reporting obligations (surfaced only when critical/high
  findings exist — the 24h/72h notification candidates).

> ⚠️ This is engineering evidence to support a compliance process, not legal
> advice or a certification of NIS2 conformance.

---

## Getting started

### Option A — Docker Compose (recommended, zero local Ruby)

Everything a new dev needs in one command:

```bash
docker compose up --build
# visit http://localhost:3000
```

This builds the dev image from [`Dockerfile.dev`](Dockerfile.dev), creates and
migrates the SQLite database, and boots the server with your working tree
bind-mounted (edit files on the host, no rebuild needed). Stop with `Ctrl-C`;
`docker compose down` removes the containers, `docker compose down -v` also wipes
the database volume.

To also run the optional on-device AI remediation model, start the `ai` profile,
which adds an [Ollama](https://ollama.com) sidecar:

```bash
cp .env.example .env                                  # optional: customise OLLAMA_MODEL
docker compose --profile ai up --build
docker compose exec ollama ollama pull k9/Doggo:3b    # first run only — downloads the model
```

### Option B — Local Ruby

Requires Ruby `4.0.2` (see [`.ruby-version`](.ruby-version)).

```bash
bundle install
bin/rails db:prepare
bin/rails server
# visit http://localhost:3000
```

### Try it out
Use the bundled fixtures in [`samples/`](samples/) — `samples/Gemfile.lock` and
`samples/package.json` — or upload your own manifest.

### Background jobs
The ActiveJob adapter is set to **`:async`** (in-process thread pool) in
[`config/application.rb`](config/application.rb), so audits run without a
separate worker. For production, switch to the bundled **Solid Queue** adapter
and run `bin/jobs`.

---

## Running the tests

Guardrail has a Minitest suite covering the models, services (`OsvClient`,
`AdvisoryClient`), the audit job, and the controllers. The service/job tests
stub HTTP so the suite never touches the network.

```bash
bin/rails test                                              # local
docker compose run --rm -e RAILS_ENV=test web bin/rails test   # in Docker
```

---

## Data model

**`scans`** — `status` (pending · processing · completed · failed),
`file_type` (gemfile · package_json), `filename`, `total_dependencies`,
`raw_content` (stored manifest text parsed by the job), `error_message`.

**`vulnerabilities`** — `scan_id` (references), `package_name`,
`current_version`, `fixed_version`, `severity` (critical · high · medium · low),
`cve_id`, `description`.

`Scan has_many :vulnerabilities` (`dependent: :destroy`).

---

## Roadmap

The MVP ships the upload → parse → match → report loop.

1. ✅ **Local AI remediation (Ollama)** — *shipped.* For any finding, a local
   open-source model writes Risk/Fix/Verify remediation guidance entirely
   on-device. See below.
2. ✅ **SBOM export + NIS2 mapping** — *shipped.* CycloneDX SBOM download and the
   Compliance tab mapping findings to NIS2 article clauses (see above).
3. 🚧 **Scheduled monitoring** — background jobs and repository **webhooks**
   continuously re-audit tracked repos and alert on newly disclosed CVEs.
4. 🚧 **Multi-tenant enterprise dashboards** — org-scoped reporting mapped
   directly to EU compliance frameworks such as **NIS2**.

### AI remediation (Ollama)

On a completed report, click **🤖 Generate** on a finding (or **Generate all
remediations**). A [`GenerateRemediationJob`](app/jobs/generate_remediation_job.rb)
asks a local model — via the stdlib-only [`OllamaClient`](app/services/ollama_client.rb)
— for remediation guidance; the dashboard polls until each result lands. Nothing
leaves the machine.

Requires a running Ollama (`ollama serve`). Configure via env:

```bash
OLLAMA_URL=http://localhost:11434   # default
OLLAMA_MODEL=k9/Doggo:3b            # default; e.g. k9/chihuahua:latest is faster/lighter
```
