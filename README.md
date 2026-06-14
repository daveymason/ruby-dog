# 🛡️ Guardrail — Automated Dependency Vulnerability Auditor

Guardrail catches known vulnerabilities in your project's dependencies.
Upload a `Gemfile.lock` (RubyGems) or `package.json` (npm) and Guardrail parses
the manifest, matches each dependency against an advisory feed, and renders a
clean report of the CVEs that affect you — split by severity.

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
2. 🚧 **Scheduled monitoring** — background jobs and repository **webhooks**
   continuously re-audit tracked repos and alert on newly disclosed CVEs.
3. 🚧 **Multi-tenant enterprise dashboards** — org-scoped reporting mapped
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
