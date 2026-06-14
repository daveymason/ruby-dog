1 - ✅ DONE
Rename the app to "Guardrail"
Change the main folder name        ← deferred to the very end of the work (renaming the live working dir mid-session breaks paths)
Change the git repo name           ← done: github.com/daveymason/hounddog → guardrail
change everthing from Hounddog to Guardrail.   ← done: module, views, CSS (hd- → gr-), PWA, README, dog metaphor → shield

2 - ✅ DONE
Add adocker-compose so other devs can instanly set this up on their machine.   ← Dockerfile.dev + docker-compose.yml (+ optional Ollama profile) + .env.example
Write ruby tests   ← Minitest suite under test/ (models, services, job, controllers)

3 - ✅ DONE
Add new features:
A - The ability to download a SBOM of all third aprty packages. (NIS2 Compliant)
    ← CycloneDX 1.5 JSON via SbomGenerator; GET /scans/:id/sbom; "⬇️ SBOM" button on the report.
B - Add Tabs above the table. "Vulnerabilites" / "Remediation" / "Compliance".
    ← CSS-only tabs (no JS) in app/views/dashboards/_report.html.erb; Compliance cites exact NIS2 clauses via Nis2Mapping.
C - More ruby tests + full review of the usefulness of the app.
    ← 68 tests (was 51). Review below.
D - File about the difficulties working with fathead-ui + recommended updates.
    ← Written below, in this file (per your note).

================================================================================
APP REVIEW — is Guardrail useful?  (Part 3C)
================================================================================

Verdict: Yes, as a focused single-purpose tool, with a clear honest scope.

What's genuinely useful
- Real signal, not a toy: it queries live OSV.dev for actual CVEs across npm +
  RubyGems and recommends the lowest fix above the installed version. The offline
  AdvisoryClient fallback means it still returns something sane with no network.
- Zero-friction: drag a Gemfile.lock / package.json, get a severity-split report.
  No account, no JS framework, no cloud round-trip for the AI part (Ollama is
  on-device — a real privacy/data-residency selling point for EU/NIS2 buyers).
- The three tabs map cleanly to three real personas: an engineer (Vulnerabilities
  → fix it), a lead (Remediation → what's the action), and a compliance/GRC
  reviewer (Compliance → which clause + SBOM evidence). The NIS2 mapping quoting
  exact article text is the standout differentiator vs. generic scanners.
- Honest framing: severity-ranked, "not a substitute for vendor advisories" in the
  PDF, and the compliance tab is positioned as evidence, not certification.

Honest limitations (worth knowing / future work)
- Coverage = exact-name + version-below-patch matching only. No transitive-range
  reasoning, no advisory de-duplication across OSV + offline, no yarn/pnpm lock,
  no Pipfile/go.mod/Cargo. Good MVP scope; not yet "scanner-grade".
- Versions are normalised loosely (strip operators, first semver-ish match), so
  exotic version strings can mis-compare. Acceptable for a triage tool.
- No persistence story for re-scans/trends/webhooks yet (it's on the roadmap) —
  today it's point-in-time, which limits the "continuous monitoring" NIS2 angle.
- :async ActiveJob in-process is fine for one user; real multi-user needs Solid
  Queue + a worker (already bundled, just not the default).
- SBOM re-parses raw_content on demand; if a manifest were ever edited after the
  audit the SBOM and findings could drift. Fine today (raw_content is immutable).

Highest-leverage next steps
1. De-dupe + merge OSV and offline advisories; add a confidence/source column.
2. Persist a Dependency model (not just re-parse) so SBOM, trends and diffing
   share one source of truth.
3. Support more ecosystems + lockfile formats (yarn.lock, pnpm-lock, requirements).
4. Scheduled re-scan + "new CVE since last scan" alerting (the real NIS2 hook).

================================================================================
WORKING WITH FATHEADUI — difficulties + recommended upstream fixes  (Part 3D)
================================================================================

Context: FatheadUI is loaded from a CDN
(https://daveymason.github.io/fathead-ui/fathead-ui.css) and drives ~everything
visual. It's a CSS-first, no-build kit — which is great for this app's "no JS"
ethos — but a few sharp edges cost real time. Notes below are written so the
next person (or the FatheadUI author) can act on them.

1) Tabs ship the LOOK but not the behaviour.
   - `.fh-ui-tabs / -nav / -tab-item / -tab-pane` style tabs, and there's even a
     `.fh-ui-css-tab-input` (a visually-hidden input, clearly intended for
     CSS-only tabs) — but there are NO `:checked ~ ...` rules anywhere in the
     stylesheet that actually switch panes. Pane visibility is keyed off an
     `.active` class that only JS can add. So "CSS-only tabs" are advertised by
     the class names but not actually wired.
   - What we had to do: add our own radio-driven `:checked ~ .fh-ui-tabs-content
     #pane { display:block }` rules in application.css (see "CSS-only tabs").
   - Recommended fix: ship the `:checked` wiring for `.fh-ui-css-tab-input`
     exactly like the dialog/accordion components already do (those DO have
     `:checked +` rules). Then native CSS-only tabs would "just work".

2) backdrop-filter blur is applied too broadly and breaks compositing.
   - FatheadUI puts `backdrop-filter: blur(20px)` on cards, tables, inputs AND
     every badge. A page with dozens of badges/tiles (our report) stacks many
     blur layers; the browser compositor drops elements at random
     ("scattered / disappearing cards"). We had to globally disable it
     (`backdrop-filter: none !important` on `.fh-ui *`).
   - Recommended fix: only blur a small number of top-level surfaces (cards,
     dialogs), never badges/inline elements; or expose a `--fh-blur: 0` opt-out
     token instead of forcing per-element overrides.

3) One-shot entrance animations use `fill-mode: both` and can stick.
   - `fh-slide-up` / `fh-fade-in` leave elements at opacity:0 / offset if the
     animation is interrupted — which our meta-refresh polling does constantly.
     We had to null out `animation` on titles/cards.
   - Recommended fix: default entrance animations to `fill-mode: forwards` from a
     visible base state, or gate them behind a `data-animate` opt-in so
     auto-refreshing pages don't flicker/blank.

4) Low-contrast defaults on the light theme.
   - Table `th` text and tab-item text were washed out on `data-theme="light"`;
     we had to re-assert contrast in app CSS.
   - Recommended fix: bump default `--fh-text-secondary`/`th` contrast to meet
     WCAG AA on the light theme out of the box.

5) Component "contract" is undocumented — you reverse-engineer markup from CSS.
   - There's no per-component HTML snippet, so the required element nesting
     (e.g. dialog = hidden checkbox immediately followed by `.fh-ui-dialog`, or
     the exact tab radio/nav/content sibling order) has to be inferred by reading
     the selectors. Easy to get the sibling order subtly wrong.
   - Recommended fix: publish a tiny copy-pasteable HTML example per component
     (especially the CSS-only interactive ones), and note the sibling-order
     requirement that the `~`/`+` selectors depend on.

6) CDN-only delivery = no version pinning / offline build.
   - Loading the latest CSS from a GitHub Pages URL means an upstream change can
     silently restyle production, and there's no SRI hash or offline asset.
   - Recommended fix: publish to npm / a versioned, hashed URL so apps can pin
     (`fathead-ui@x.y.z`) and self-host through Propshaft.

Net: FatheadUI got us a polished look fast and its CSS-only dialog/accordion
patterns are genuinely nice. The main theme of the friction is "interactive
components are styled but not fully wired, and effects are applied too broadly" —
all fixable upstream without changing the no-build philosophy.