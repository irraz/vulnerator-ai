# Changelog

All notable changes to Vulnerator AI are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.4.3] - 2026-12-31

### Fixed

- **Mermaid diagram now renders in the Webapp preview.** The HTML report loaded mermaid from a CDN via a module import; the Webapp renders HTML files inside a srcdoc iframe whose CSP (`script-src 'unsafe-inline'`, `default-src 'none'`) blocks EXTERNAL scripts, so the diagram stayed raw `<pre>` text. `report_gen.py` now inlines the vendored UMD build (`docker/kali/assets/mermaid.min.js`, mermaid@11) — inline scripts still run under the CSP and the report is self-contained OFFLINE; the CDN import remains only as a fallback when the asset is absent. `<!--`/`</script` backslash-escaped for the HTML tokenizer; Dockerfile COPYs the asset; `check_quick_fix_comments.py` excludes `*.min.js` (vendored third-party debt). CHANGELOG/VERSION bump. New contract test `test_render_html_inlines_vendored_mermaid`.

## [2.4.2] - 2026-12-31

### Fixed

- **Webapp preview of `/artifacts` files.** In hosted mode (Hermes home = `/opt/data`) the file server locks its managed-files root to `/opt/data`, so files OUTSIDE it fail browser preview/download with 403 "Path is outside the managed read boundary" — including the shared `/artifacts` volume. The agent's `read_file` has no such boundary, so the agent could read artifacts the preview pane refused to show. `ooda-agent` now sets `HERMES_DASHBOARD_FILES_ROOT: "/"`, widening the root to the whole container filesystem: `/artifacts` is previewable at the SAME path the agent reads and the reports reference. Compose change → RECREATION required (`docker compose up -d ooda-agent`, not `restart`). `ARCHITECTURE_MAP` line refs recounted.

## [2.4.1] - 2026-12-31

### Added

- **`file` toolset enabled on the OODA agent.** The shared artifacts volume (2.4.0) was mounted read-only on `ooda-agent`, but the agent had no file tool to read it: `file` sat in `disabled_toolsets`. `file` (read_file/patch/search_files) is now enabled in `config.yaml`/`config.web.yaml` as the ONE native exception, so the agent can read the findings store, the staged raw output and the closing report at `/artifacts` directly. Contract test (`test_native_toolsets_trimmed`) and the smoke contract (`EXPECTED_TOOLSETS`/`EXPECTED_WEB_TOOLSETS`) updated; `config.yaml.example` and `ARCHITECTURE_MAP` section 3 re-synced.

## [2.4.0] - 2026-12-31

Dual-topology OODA release. Every new engagement asks the operator the working topology — UNIFIED (single sequential context, verbose, zero delegation) or SUBAGENT (the orchestrator + phase agents, unchanged) — and both write to the same findings store with a new read-only `engagement_status` snapshot that renders as a Mermaid diagram. The Hermes Webapp (`:9120`) becomes the primary web interface; the Dashboard (`:9119`) is deprecated.

### Added

- **`ooda-loop` skill (0.1.0) — the UNIFIED topology.** One sequential agent runs Observe/Orient/Decide/Act inline with a mandatory verbosity block per step (WHAT / WHY / EXPECTED / RESULT / READING / NEXT, the WHY citing the findings store, never "because it seemed right"), zero delegation, store-first OBSERVE, gated single-action DECIDE (proposal recorded as a `phase=decide` finding), the 3-no-progress stop with stop-reason classification (`exhausted`/`blocked`/`path-exhausted`), operator-optional visibility (handoff only at path changes and defined events) and the deterministic `report_gen.py` closing.
- **Topology handshake.** SOUL.md/AGENTS.md: every new engagement asks UNIFIED vs SUBAGENT at READY; one topology per engagement, never mixed. `ooda-orchestrator` (0.4.0) is repositioned as the SUBAGENT mode with its mechanics unchanged.
- **`engagement_status` MCP tool (core tier).** Read-only deterministic snapshot of an engagement from the findings store (totals by phase/state/severity/category + last finding), plus `diagram_mermaid`: a Mermaid flowchart — the OODA backbone **branched with one node per finding** (sanitized title + severity, colored by state, bounded with a per-phase "+N more" cap). Findings are untrusted data: titles are flattened, truncated and quote-escaped, never interpreted. The same diagram is embedded in the CLOSING report (`report_gen.py`: a `mermaid` block in the Markdown report + an HTML section with graceful CDN rendering), so every engagement ends with its visual state summary. It is the visibility backbone for the operator in BOTH topologies. Tool surface: 22 = 11 core + 11 tier-gated.
- **Hermes Webapp (`:9120`) as the primary web interface** — the Desktop workspace in a browser (renders Mermaid, including `diagram_mermaid`): `webapp.enabled: true` in the profile configs and the port published by compose. The Dashboard (`:9119`) is documented as legacy/deprecated. Docs updated (README, `agent-ooda/README`, RUNBOOK, ARCHITECTURE_MAP).
- **Shared artifacts volume on the Hermes side.** `ooda-agent` now mounts the `kali-artifacts` volume READ-ONLY at `/artifacts` (the same pattern `vulnerator-web` already used): the findings store, the staged raw output and the closing report are readable from the Hermes container at the same path reports and handoffs reference — no HTTP hop needed. Writes stay on the kali-mcp data plane.

### Changed

- **The Hermes image tracks `latest` by default** (`HERMES_IMAGE=nousresearch/hermes-agent:latest`). The stack was pinned to v0.23.6 while Hermes is at 1.1.2; the stack now follows the latest stable release, and pinning a specific version in `.env` (e.g. `:v1.1.1`) is the documented path for reproducible deploys and rollback. Updated `docker-compose.yml`, `.env.example` and `docs/RUNBOOK.md`.
- Contract coverage: `test_ooda_loop_contract.py` (17 tests) pins the unified loop (topology banner, verbosity contract, cycle order, stop reasons, invariants); orchestrator/signature/profile tests updated for the dual topology and the 22-tool surface. New `test_engagement_status.py` (6 tests) pins the snapshot, the aggregates and the diagram determinism + sanitization (sanitized finding nodes, quote escaping, truncation, per-phase cap).

## [2.3.0] - 2026-12-31

LITE core release. The default stack shrinks to two containers (kali-mcp + Hermes) with a tier-gated tool surface; everything else (browser MCP, clients, heavy CLIs, Juice Shop) is opt-in via compose profiles and env gates.

### Added

- **LITE core stack.** Default `docker compose up -d` brings up only `kali` + `ooda-agent` (2 containers, slim image). Opt-in tiers: `--with-web` (playwright MCP, Caido + director, operator console, visible screens), `--with-clients` (vulnerator-mcp front door), `--full-tools` (heavy pentest CLIs baked into the image), `--with-juice-shop`. `install.sh` rewritten around the tiers.
- **Tier-gated tool surface.** `@_optional_tool` registers the cloud/caido/`dns_recon` tools only when their tier is enabled (`KALI_CLOUD_TOOLS`/AWS creds, `KALI_CAIDO_TOOLS`, `DNSDUMPSTER_API_KEY`); absent tools are never faked — `server_info` reports them as absent and a new `tool_tiers` block names the active tiers. `config.web.yaml` + `docker-compose.web.yml` carry the web variant.

### Changed

- Dockerfile slimmed (`ARG FULL_TOOLS=0`, split core/full requirements); the smoke contract and the ARCHITECTURE_MAP annexes re-synced (21 tools = 10 core + 11 tier-gated at that release).
- Hermes profile config review fixes: `fallback_providers` single source of truth, `config.yaml.example` refreshed, GLM/Mistral comparison de-duplicated, Hermes image pinned to `v0.23.6`.
- `pentest-ooda` disabled (removed from disk); the trivial single-command cycle folds into `ooda-orchestrator` as an inline allowance; the Identification signature restored after the loss.

## [2.2.3] - 2026-12-01

Loop-discipline release (release candidate). The composed multi-agent OODA method becomes an obligation, not a preference, and the profile's context footprint is cut roughly in half.

### Changed

- **Composed method is a MUST.** SOUL and `pentest-ooda` (0.4.2) now use imperative language: the driver MUST drive every engagement through the `ooda-orchestrator` composition (HUNT -> VALIDATE -> GATE -> ACT) while `delegate_task` is available, MUST NOT start the direct loop in that case, and must self-correct (STOP-and-switch) if it catches itself doing it. Contract tests pin the clauses verbatim, including the `OODA — <PHASE> (step <N>)` phase-visibility line.
- **Surgical context slimming.** `SOUL.md` 17,895 -> 6,307 chars (-64.9%); `pentest-ooda` 16,468 -> 10,773 (-34.7%); `ooda-orchestrator` 9,433 -> 8,330 (-11.9%, bounded by contract pins and load-bearing semantics). Nothing operational was lost: equivalent shorter formulations, kanban detail moved to `agent-ooda/KANBAN-USAGE.md`, report contents now owned by the `pentest-report` generator. Independent review verified semantic preservation by full diff plus mutation testing of the pins.

## [2.2.2] - 2026-12-01

Default-method release (release candidate). The multi-agent OODA composition becomes the default way engagements run, and the stack pins its Hermes runtime version for reproducibility.

### Changed

- **Multi-agent OODA is the default loop.** When `delegate_task` is available, every engagement (`pentest`, `ctf`) runs through the `ooda-orchestrator` composition (HUNT -> VALIDATE -> GATE -> ACT) with delegated phase agents, including recon (the `recon-swarm` flow stays unchanged). The direct `pentest-ooda` method (0.4.1: method-selection clause now inside Procedure) remains only for trivial single-command cycles and when delegation is unavailable. The mandatory `OODA — <PHASE> (step <N>): <description>` line is emitted on EVERY orchestrator action with a single global counter, so the operator always knows the phase (HUNT=OBSERVE, GATE=DECIDE, ACT=ACT).
- **Hermes image pinned to `v0.23.5.** `HERMES_IMAGE` defaults to `nousresearch/hermes-agent:v0.23.5` in `docker-compose.yml` and ships visible by default in `.env.example` (reproducible stack; override to roll back, e.g. `v0.22.7`). Docs updated (`RUNBOOK`, `web-gui`, `ARCHITECTURE_MAP`).

## [2.2.1] - 2026-12-01

Responsible identification release (release candidate). Following the Cairn/ARTEX convention, the stack now identifies its own offensive HTTP traffic with a fixed product signature, so defenders can write durable rules on it.

### Added

- **Fixed outbound identity `VulneratorAI`** — identity, not configuration: a stdlib-only constant (`docker/kali/signature.py`), stable across releases by design, with NO environment variable, NO override and NO disable path. Applied unconditionally to: whatweb/webanalyze/wpscan (`webtech_scan`), Caido relayed requests when they carry no explicit User-Agent (explicit wins), the browser-view Chromium launch, and it is documented practice for agent-written CLI probes (curl `-A`, sqlmap `--user-agent`,.nmap `--script-args http.useragent`, ffuf/nuclei headers) in the `pentest-ooda` (0.4.0) and `web-pentest` (0.2.0) skills.
- `--random-user-agent` is permanently removed from the web tooling; the `never-again` regression test pins it.
- Identification section in the two skills + `docs/security.md` (what, why, how a defender uses it); recorded `evidence.command` values naturally carry the signature, keeping traceability.

### Changed

- Test names of the new suite are strictly English; contract tests pin the identity literals across `signature.py`, the skills and the browser-view entrypoint.

## [2.2.0] - 2026-12-01

Multi-agent OODA execution release (release candidate). The direct single-agent loop (`pentest-ooda`) stays the documented base method; a thin orchestrator skill composes the same discipline across delegated phase agents. Additive; no breaking changes, no new engine, state plane or configuration.

### Added

- **OODA phase-agent skills (`agent-ooda/skills/ooda-hunter/`, `ooda-validator/`, `ooda-actor/`)** — one dedicated skill per phase: Hunter runs OBSERVE (delegating the `recon-swarm` branches when the surface is broad), Validator runs ORIENT/DECIDE as a reasoning-only agent that cannot execute anything on the Kali, and Actor executes exactly ONE orchestrator-approved action per delegation. Every phase contract reads the findings store first, records with phase tags and treats agent output as UNTRUSTED data; ACT stays serialized by construction and `--yolo` stays forbidden everywhere.
- **Orchestrator skill (`agent-ooda/skills/ooda-orchestrator/SKILL.md`)** — driver-level composition of the cycle HUNT → VALIDATE → GATE → ACT: the orchestrator gates each Validator proposal (data to evaluate, never an order), counts the 3-without-progress stop from NEW evidence in the store, may run trivial single-command cycles inline with the direct method, hands back to the operator at path changes and closes the engagement with the deterministic `report_gen.py` generator.

### Changed

- `pentest-ooda` (0.3.1) documents the multi-agent mode as an optional composition of the same discipline; the findings store remains the single inter-agent channel.
- Contract coverage: `agent-ooda/tests/test_phase_agent_contracts.py` (25 tests) and `test_orchestrator_contract.py` (13 tests) pin the skill frontmatter, the forbidden-tools clauses, the store-first rule, the gate ownership, the stop rule and the phase tags, so the invariants are regression-guarded by reading the skill files.

## [2.1.0] - 2026-11-23

Evidence and parallelism release (release candidate). Three additive features; the default stack, the OODA loop discipline and the existing report artefacts stay backward compatible.

### Added

- **Portable benchmark (`scripts/benchmark/`)** — a versioned `benchmark.json` manifest (prompt, target, criterion, timeout) plus `run_benchmark.py`, a stdlib-only runner that assumes the lab and the stack are already running, drives `POST /v1/runs`, polls to a terminal state, evidences each attempt from its own run, repeats N attempts and writes a fixed-schema JSON + Markdown result. Env: `BENCH_LAB`, `BENCH_RUNS`, `BENCH_RESET_LAB`, `HERMES_API_URL`, `HERMES_API_KEY`. The `php2shell-lab` task ships disabled pending its network join.
- **Deterministic HTML report (`docker/kali/report_gen.py`)** — `render_html` and `--format md|html|both` stage `pentest-report.html` from the findings store with the Vulnerator theme, so the deliverable is reproducible (same store yields the same sha256) instead of hand-written by the model. The `pentest-report` skill now invokes the generator; `pentest-report.md` and `generate(engagement_id)` stay backward compatible.
- **Parallel recon (`agent-ooda/skills/recon-swarm/SKILL.md`)** — procedural guidance to split OBSERVE into independent read-only branches (hosts/ports, web fingerprint, path discovery, cloud enumeration), launch them concurrently with `delegate_task`, persist every result with `record_finding` and fold only summaries into ORIENT. No engine, no new state, no scheduler.

### Changed

- Benchmark and report behaviour is covered by unit tests (`scripts/tests/test_benchmark.py`, `docker/kali/tests/test_report_gen.py`); the six-suite gate and the CI blocking gate stay green.

## [2.0.0] - 2026-11-11 — "fucking UI"

The operator console release. Vulnerator-AI gains a live web GUI for the OODA loop
(`vulnerator-web`), two live-screen containers (`browser-view`, `caido-director`), an
engagement reporting layer with AI-rated severity, and a Caido execution surface in the
`web-pentest` skill. The entire web stack and its docs are English-only.

### Added

- **Opt-in operator console and live screens (`web` profile)** — the web GUI (`vulnerator-web`, `:9100`) and the two live-screen containers (`browser-view`, `caido-director`) run **only** under the `web` profile (`docker compose --profile web up`). The default stack stays the minimal agent/API path, and `playwright-mcp` stays a self-contained **headless** browser unless the `docker-compose.web.yml` overlay is used, which points it at the visible `browser-view` over CDP so the agent's browsing can be watched live.
- **PoC severity filter and badges in the operator console** — the PoC view (`#pocs`) gains a severity filter bar (All / Critical / High / Medium / Low / Info) with live per-level counts, a per-finding severity badge, and worst-first ordering, so findings can be triaged at a glance. `docker/web/static/{app.js,index.html,style.css}`.
- **AI-assigned finding severity (single source of truth)** — severity is resolved **once in the backend** (`report.severity_for`): a title keyword/CVSS regex by default, overridden by the agent's own rating when present (persisted to `/artifacts/<engagement>/severities.json`), which now **also carries its own CVSS score**. The same resolved verdict drives the report, the badges, the counts and the filter (AI-rated badges show a `·AI` marker and the rationale in their tooltip); the console only paints it, with no client-side recomputation. New `GET /api/severities`.
- **Engagement report in MD / TXT / HTML with full verbatim** — new `docker/web/report.py` builds the formal report from the recorded PoCs: executive summary + severity table + per-finding detail with the **exact command, the evidence output and the raw verbatim tool output** (everything needed to reproduce each PoC), plus the agent's narrative when present. Served by `GET /api/report.{md,txt,html}` (`?dl=1` forces download); the console adds a "Report" bar — **View** embeds the HTML report inside the PoC detail pane, **MD/TXT** download — and a **Generate report** button (see below). Print to PDF from the HTML view if a PDF is needed.
- **Report trigger from the console (opt-out)** — `POST /api/report` instructs Hermes to assign severities and write the report **from the already-recorded findings only** (no new scanning/enumeration), continuing the session for context and `chmod 644`-ing the artifacts so the GUI process can serve them. On by default; `VULNERATOR_WEB_ALLOW_TRIGGER=0` hides the button and makes the route answer `403`, leaving the console in strict observer mode.
- **Credential-free console mode** — `VULNERATOR_WEB_AUTH=0` disables the GUI Basic auth explicitly (the default stays on and fail-closed). Intended for a controlled single-user machine.

### Changed

- **`vulnerator-web` is observer-by-default with a single opt-out action** — its only action over Hermes is the report trigger (`POST /api/report`, gated by `VULNERATOR_WEB_ALLOW_TRIGGER`); otherwise it only reads Hermes' session API and Caido's history. It mounts the shared `kali-artifacts` volume **read-only** (`/artifacts`) to serve the report artifacts (`severities.json`, `pentest-report.md/.html`). New env: `VULNERATOR_WEB_AUTH`, `VULNERATOR_WEB_ALLOW_TRIGGER`, `VULNERATOR_WEB_ENGAGEMENT`.
- **`VULNERATOR_WEB_CAIDO_FEED` is the master switch for Caido** — one flag governs both the live history feed (Copilot) and the pre-authenticated Caido UI proxy (Screens); `=0` disables all of it.
- **`web-pentest` skill** — Caido (`caido_*`) is documented as one execution surface alongside `kali_run` and the browser, **not** a forced default over `curl`/`ffuf`.

## [1.8.0] - 2026-11-05

### Added

- **Caido Automate, Intercept and proxy capture (`caido_automate`, `caido_intercept`, `caido_proxy`)** — three more Caido subsystems as first-class kali-mcp tools, each verified end-to-end against Caido 0.59.0 + OWASP Juice Shop/DVWA. `caido_automate`: Intruder/ffuf-style fuzzing (mark an injection point with `§`, give a payload list, get per-payload status/length/timing), behind the same scope-guard as `caido_request`. `caido_intercept`: a single `action`-dispatched tool to hold/list/read/edit-forward/drop traffic on Caido's proxy. `caido_proxy` + `CAIDO_PROXY_CAPTURE=1`: route `kali_run`'s HTTP-tool traffic (curl/nuclei/ffuf/sqlmap/wget) through Caido so it is captured in the history and interceptable — CA fetched at startup with background retry until Caido is reachable, proxy env injected into subprocesses only (never the kali-mcp process), `NO_PROXY` excludes Caido to avoid a loop. Stdlib-pure `caido_automate.py`/`caido_intercept.py`/`caido_proxy.py` (no new deps). See `docs/caido.md`.
- **Caido integration (`caido_graphql`, `caido_request`, `caido_history`)** — kali-mcp can now drive [Caido](https://caido.io) (proxy + Replay + HTTPQL + scope + workflows), so "anything Caido can do, Vulnerator can do". `caido_graphql` is a version-agnostic passthrough to Caido's whole public GraphQL API; `caido_request` sends a request through Caido's Replay (logged and searchable) **behind the same scope-guard as `kali_run`** (full `scheme://host:port` is validated, so `ports` in `scope.json` is honored); `caido_history` searches captured traffic by HTTPQL. New `caido` service in `docker-compose.yml` (internal network only, persistent volume, `--allow-guests`): fully zero-touch — kali-mcp logs in as guest and selects a project on its own. Stdlib-pure `docker/kali/caido_client.py` (no new dependencies), auto-renews a stale session if Caido is recreated, and reports `unauthenticated`/`unreachable` instead of faking success. See `docs/caido.md`.

## [1.7.0] - 2026-10-28

### Added

- **`dns_recon` tool (DNSDumpster API)** — New `kali-mcp` tool for DNS + attack-surface recon. Given a domain, enumerates hosts/subdomains, unique IPs, ASN/PTR, CIDRs and HTTP/HTTPS banners in a single blocking call, normalizing the response into a consumable attack surface for downstream scanning. Honors the API rate limit (1 req/2s) internally with pagination and a single 429 retry; fails closed without `DNSDUMPSTER_API_KEY`. Pure-stdlib module (`dnsdumpster_client.py`) with a thin `@mcp.tool` wrapper.
- **`webtech_scan` tool (whatweb + webanalyze + wpscan cross-reference)** — New `kali-mcp` tool that runs three fingerprinters and merges their output into a single `technology → {versions per source, best_version, version_conflict}` table, raising version confidence and surfacing discrepancies. Each binary is optional (skipped and reported, never faked); `wpscan` reports "not WordPress" as a normal result and uses `WPSCAN_API_TOKEN` for CVE data when present. Pure-stdlib module (`webtech_scan.py`) with a thin `@mcp.tool` wrapper.
- **Recon tooling wiring** — `kali_mcp_server` exposes both tools and reports real binary availability (`recon_tools`) and `dnsdumpster_key_present` in `server_info`. Dockerfile installs `wpscan` (apt) and `webanalyze` (pinned release, checksum-verified) with its fingerprint DB at `/opt/webanalyze/technologies.json`. `.env.example`, `docker-compose.yml` and `install.sh` wire the two optional API keys; `docs/usage.md` documents the tools. Backed by 37 new tests (204 total).
- **Automatic LLM fallback with GLM-5.3 Flash** — Configured native Hermes `fallback_providers` chain with `z-ai/glm-5.3-flash` as automatic fallback. When Mistral Large 4 fails (rate-limit 429, server error 500/502/503, auth failure 401/403), Hermes automatically switches mid-session without losing context. Per-turn failover: each message attempts primary first. Same Cyber Index as Mistral (50%) but 20x cheaper ($0.07/$0.21 vs $1.36/$4.18). Proven in production for end-to-end exploits and 0-day discovery. Top CyberGym score (84.5%). Manual override via `OPENROUTER_MODEL` env var or `hermes config set model.default`. See `docs/modelos-cyberseguridad-openrouter-CORRECTED.md` for full analysis.
- **Enhanced model documentation** — Updated `agent-ooda/profile/config.yaml` with detailed `fallback_providers` configuration and prompt cache cost warnings, `.env.example` with automatic fallback behavior, and README section on native Hermes fallback mechanism.

## [1.6.0] - 2026-10-22

### Added

- **Kanban board tracking (optional)** — Hermes Agent's Kanban system integrated as opt-in tracking layer for long pentests. Provides crash recovery, dependency DAG, and audit trail without changing default OODA loop behavior. Enabled via `kanban` toolset in `config.yaml`.
- **Increased delegation concurrency** — `max_concurrent_children` increased from 10 to 50 workers, validated by Nous 1,393-agent refactor (218 concurrent workers stable). Enables massive parallel scans for /24 networks.
- **Complete Kanban documentation** — New guides: `agent-ooda/KANBAN-USAGE.md` (usage patterns, workflow examples, troubleshooting) and `docs/KANBAN-INTEGRATION.md` (technical changes, design decisions, roadmap).
- **Extended SOUL.md** — New section "Loop state management with todo_list and Kanban" (74 lines) documenting when to use each tracking system and OODA+Kanban workflow patterns.

### Changed

- **Documentation language** — All repository documentation standardized to English for consistency.

## [1.5.0] - 2026-10-18

### Added

- **Hermes web dashboard** on `:9119` — built-in browser UI activated via `HERMES_DASHBOARD=1`
  with basic-auth and the Vulnerator-AI custom skin (dark red/green cyber theme, block ASCII
  banner, `⚡` prompt symbol, OODA spinner verbs).
- **`labs/looney-tunables-ctf`** — isolated CVE-2023-4911 (glibc 2.37 LPE) lab. Includes uname
  wrapper to mask linuxkit kernel false positives, tini as PID 1, and documented engagement
  prompts for both `mode: pentest` and `mode: ctf`.
- **`labs/pinguinazo-ssti`** — Flask/Jinja2 SSTI reverse-shell lab. Attack path: SSTI → RCE →
  reverse shell to kali → sudo java → root. Integrates with `vulnerator-ai_default` network for
  reverse shell routing. Inspired by dockerlabs.es "Pinguinazo".
- **`pentest-report` skill v0.3** — two-layer report: `report_gen.py` structured base + LLM
  narrative enrichment + standalone HTML with Vulnerator-AI visual theme.
- **Landing web** (`docs/`): CRT boot screen with lens/barrel effect, Whisper-synced karaoke
  lyrics, audio controls bar, VULNERATOR! page inversion flash, scroll reveal animations,
  content drawer, screenshot lightbox, CTF and pentest sample reports.
- **`todo` toolset** enabled so the agent uses `todo_list` for structured OODA state tracking
  across context compression and session restarts.

### Changed

- **SOUL.md** — multiple improvements:
  - `modo: pentest` vs `modo: redteam/ctf` engagement mode selection.
  - Evidence discipline: only real tool output counts; zero search results = "not found".
  - 3-step no-progress counter with concrete, exhaustive criteria.
  - ORIENT phase always calls `read_findings` to reload engagement state.
  - `todo_list` structured template (OBSERVE/ORIENT/DECIDE/ACT/REPORT).
  - Reverse shell guidance via `kali_exec` background listener.
  - Container environment awareness: userspace vulns work in containers.
  - OODA format label `OODA — <FASE> (paso <N>)` enforced as mandatory.
  - Ephemeral system prompt reinforces format on every turn.
- **`config.yaml`** — `todo` added to toolsets; `display.skin: vulnerator` activates custom skin.
- **`docker-compose.yml`** — `HERMES_DASHBOARD=1` + basic-auth env vars; port 9119 published.

## [1.4.0] - 2026-10-16

### Added
- **`install.sh` easy installer.** An interactive installer that reduces first-run setup to a single
  input: the `OPENROUTER_API_KEY`. It checks prerequisites (`docker`, `docker compose` v2,
  `openssl`), auto-generates the two secret tokens `HERMES_API_SERVER_KEY` and
  `VULNERATOR_MCP_INBOUND_TOKEN` as **separate** 32-byte hex values (`openssl rand -hex 32`), builds
  the `.env` from `.env.example` (filling in only those three keys and preserving every other default
  and the template comments), and brings the **default** stack up with `docker compose up -d --build`
  — **without** the Juice Shop lab. The OpenRouter key is read with no terminal echo, or taken from an
  exported `OPENROUTER_API_KEY` for non-interactive runs. Flags: `--with-juice-shop` (also start the
  OWASP Juice Shop practice lab), `--no-up` (write the `.env` only), `--force` (overwrite an existing
  `.env`; otherwise it refuses to clobber one). The manual `cp .env.example .env` path still works.
- **README "Let an AI assistant set it up for you" block.** A copy-paste prompt the user hands to an
  LLM coding assistant (Claude Code / Kiro / Cursor) with shell access, so the assistant runs
  `install.sh` and wires up the `vulnerator-mcp` stdio server end to end — the user only supplies the
  OpenRouter key when asked.

### Changed
- **README trimmed to a short Quick Start; detail moved into `docs/`.** The README now leads with the
  `./install.sh` Quick Start (plus a collapsed manual-setup fallback) and a documentation index,
  keeping only a condensed architecture summary and the authorized-use warning. The long-form content
  was split into new topic docs: `docs/configuration.md` (every `.env` variable, AWS credentials,
  local Ollama inference), `docs/usage.md` (driving a pentest via TUI / MCP client / raw HTTP, the
  Juice Shop lab, clean restarts between exercises), and `docs/security.md` (the no-guardrails model,
  the opt-in scope-guard, the MCP inbound token). No behavior changed; this is a documentation
  reorganization.
- **`pentest-report` now emits the report in English.** `docker/kali/report_gen.py` previously
  rendered the Markdown deliverable in Spanish; its output strings (section headings, status
  labels, executive summary, methodology, evidence labels, and the `main` summary line) are now
  English, aligned with the repo's public documentation. Logic is unchanged and the module's
  own code comments/docstrings stay in Spanish like the rest of `docker/kali/`. The unit tests
  in `docker/kali/tests/test_report_gen.py` were updated to assert the English output.
- Added a redacted English sample deliverable (`docs/example-report.md`) and its matching
  findings store (`docs/example-findings.jsonl`), linked from the README, showing the
  end-to-end OODA-over-MCP output (recon → recorded findings with ATT&CK `technique_id` and
  verbatim evidence → generated report). Target IP uses the RFC 5737 documentation address;
  device serial and hostname are redacted.

### Added
- **`vulnerator-mcp` MCP front door over the Hermes `:8642` runs API (up by default).** A thin
  FastMCP wrapper (`docker/mcp/`) that lets external MCP clients (Claude Code / Kiro locally
  over stdio; remote/containerized consumers like BugTraceAI over streamable-HTTP) trigger,
  observe, steer and stop a Hermes OODA pentest as MCP tools. It WRAPS, does not replace, the
  HTTP API: it exposes ONLY the runs lifecycle — five tools (`start_pentest`,
  `get_run_status`, `stream_run_events`, `steer_run`, `stop_run`) plus `health()` — so the
  client stays a trigger/observer and never the brain. It never exposes `/v1/chat/completions`
  or any raw `kali_run` pass-through. The wrapper is stateless and version-tolerant: the run
  object and events are forwarded opaquely and terminality is derived from the run booleans
  (`completed`/`interrupted`), never from the `status` string; the upstream version is read
  from `GET /health` and reported verbatim, never branched on. `stream_run_events` uses the
  event `seq` as a portable cursor (batched pages with `next_cursor`/`done`) and additionally
  emits MCP progress notifications over streamable-HTTP, degrading to pure batching on stdio.
  Shipped as a **4th service in the default `docker-compose.yml`** — the default stack is now
  4 containers (`kali`, `ooda-agent`, `playwright-mcp`, `vulnerator-mcp`), brought up with a
  plain `docker compose up -d --build` — because the product's intended UX is driving the
  engine from an MCP client. The streamable-HTTP service binds the internal docker network with
  host publication OFF by default (no `ports:` block; opt-in by setting
  `VULNERATOR_MCP_HOST_PORT` and uncommenting the service's `ports:` block) and is **fail-closed
  on a mandatory inbound token**
  (`VULNERATOR_MCP_INBOUND_TOKEN`): it refuses to start without one and rejects any request
  without the matching `Authorization: Bearer` (constant-time compare), with an exact-match
  carve-out for a dedicated `/healthz` route only. The same image also runs stdio for local
  Claude Code / Kiro with no token and no port (zero network surface). Upstream auth is a
  pass-through Bearer from `HERMES_API_SERVER_KEY` (no second secret for the `:8642` hop). The
  required `scope` argument is **advisory**, folded into the prompt for operator clarity — the
  MCP layer enforces NO scope and adds NO safety (the optional Kali-layer scope-guard from
  v1.3.0 is a separate, opt-in defense-in-depth layer). New `.env.example` entries
  (`VULNERATOR_MCP_INBOUND_TOKEN`, `VULNERATOR_MCP_HOST_PORT`), a README section with a
  copy-paste Claude Code / Kiro stdio `mcpServers` snippet and a loud no-guardrails warning,
  and unit tests for the SSE cursor parser and scope-folding/validation logic.
  `stream_run_events` paging is hardened: a batch cut short by any cap (`max_events`, the
  ~256 KiB byte budget, or the `wait_seconds` wall-clock budget) returns `done: false` and the
  confirming `get_run` runs ONLY on a genuine stream drain, so a client looping until `done`
  never drops the tail of a multi-page terminal run; the byte budget is checked BEFORE adding
  an event (never overshoots the transport limit by a whole event); the SSE read is async with
  a deadline-aware cancellation so a quiet upstream ends the batch at `wait_seconds` instead of
  stalling on the network timeout — the deadline now also wraps response acquisition and the
  error-body drain, so an upstream that accepts the connection but withholds headers is bounded
  by `wait_seconds` too (not just the connect timeout) — and if a non-2xx error body itself
  stalls past the deadline, the already-observed status is still reported as a bare
  `upstream_error` envelope (terminal for paging) instead of degrading to an empty deadline page
  that a loop-until-`done` client would re-issue; a single SSE event is bounded by an
  absolute per-event ceiling (~512 KiB) and, if a single event exceeds it, the batch fails loud:
  the event is NOT forwarded (neither verbatim — truncating an opaque event would break
  pass-through — nor as an in-`events` placeholder, which would drop the untrusted payload and
  consume the cursor) and the cursor is NOT advanced; instead a bare `{"error": {...}}` envelope
  with `code: "oversized_event"` carries the event metadata (seq/type/size, payload withheld),
  terminal for paging, and the real terminal state is recovered via `get_run_status` — so an
  oversized event can never exceed the transport message limit, never silently drops its payload,
  and never returns a `run.completed` marker with `done: false`; sub-ceiling events on the same
  page are delivered complete first; terminality requires the literal boolean `True`; a stream
  failure preserves the full `{"error": {...}}` envelope (surfaced under `stream_error` after
  partial events, or `terminality_error` for a failed confirming `get_run`), while a failure
  received BEFORE any event (invalid `run_id`, `run_not_found`, unreachable) returns the bare
  envelope — terminal for paging, like every other tool; and the untrusted `run_id` is encoded
  as a single path segment (route-traversal rejected before any upstream call). All six tools
  are async and offload their blocking `:8642` call to a worker thread, so a slow upstream never
  freezes the streamable-HTTP event loop (the MCP SDK runs sync tool bodies inline). `httpx` and
  `uvicorn` carry lower-bound pins in line with the repo's dependency discipline.

## [1.3.0] - 2026-10-16

### Added
- **Opt-in scope-guard for `kali_run` / `kali_exec`.** A deterministic (code, not prompt) layer
  that validates the DESTINATION of each raw-shell action BEFORE executing it. It is **opt-in**:
  with no `scope.json` present (path via `SCOPE_FILE`, default `/scope/scope.json`) and
  `enabled: true`, behavior is identical to before (no gate). When active it is **fail-closed**:
  Hermes must declare the new optional `targets` argument (the IP/host/URL the command touches),
  and any destination outside the allowed scope — or in `deny` — blocks the whole execution with a
  structured `SCOPE_VIOLATION` error WITHOUT running. `SCOPE_ENFORCE=0` is a kill-switch that
  force-disables the guard even if the file says `enabled: true`. Zero new dependencies (stdlib
  `json`/`ipaddress`/`urllib.parse`); validation is IP-against-CIDR plus LITERAL hostname match
  (no DNS) with optional ports, and `deny` takes priority over `allow`. Each violation is logged
  into the engagement findings store as a `discarded` `SCOPE_VIOLATION` record for an auditable
  trail. New `scope.example.json` template, a commented bind-mount in `docker-compose.yml`, and a
  README section document how to turn it on. Scope coverage: only `kali_run`/`kali_exec` (cloud
  and browser tools unchanged).

## [1.2.0] - 2026-10-16

### Added
- **Curated pentest CLIs baked into the Kali image.** The Kali `Dockerfile` now pre-installs a
  small, deliberate set the skills assume exist and invoke via `kali_run`: `nmap`, `whatweb`,
  `nuclei`, `ffuf`, `sqlmap`, `gobuster`, plus `impacket-scripts` and `bloodhound.py`. The base
  `kalilinux/kali-rolling` image ships none of these, so this fixes a latent runtime gap while
  keeping the image reasonably sized (curated, not the full `kali-linux-headless` metapackage).
- **Documented Juice Shop lab quickstart.** New README subsection documenting how to bring the
  stack up together with `docker-compose.target.yml` (OWASP Juice Shop) and point an engagement
  at `http://juice-shop:3000` — a deliberately-vulnerable web target on the internal network (not
  exposed to the host) for practicing the `web-pentest` skill.

### Changed
- The Ollama startup branch now **warns** (non-fatal, to stderr) when `OLLAMA_BASE_URL` is set but
  `OLLAMA_MODEL` is empty, since the profile default model name would otherwise be used against the
  Ollama endpoint (which almost certainly does not serve it). Behavior is otherwise unchanged.
- Added a regression test for the OpenRouter-vs-Ollama provider-selection startup logic in
  `docker-compose.yml`, protecting the optional `${...:-}` env form, the fail-closed OpenRouter
  guard and the new empty-`OLLAMA_MODEL` warning against silent regressions.

## [1.1.0] - 2026-10-16

### Added
- **Opt-in local / remote Ollama inference.** Set `OLLAMA_BASE_URL` in `.env` to point
  Hermes at an Ollama OpenAI-compatible endpoint (local `http://host.docker.internal:11434/v1`
  or a remote `http://<host>:11434/v1`) instead of OpenRouter. Leave it empty to keep the
  OpenRouter default behavior.
- `OLLAMA_MODEL` to set the Ollama model name used in Ollama mode (e.g. `qwen2.5-coder:32b`).
- `extra_hosts: host.docker.internal:host-gateway` on `ooda-agent` so a host-run Ollama is
  reachable on Linux as well.

### Changed
- `OPENROUTER_API_KEY` is no longer required when running in Ollama mode. The fail-closed
  guard (abort when the key is missing) is re-created in the startup script and now applies
  only to OpenRouter mode, so default behavior is unchanged.
- Documented the Ollama caveats: the endpoint must serve a context window of at least ~64K
  tokens (`OLLAMA_CONTEXT_LENGTH=64000`), and the model must support reliable tool/function
  calling and not refuse the authorized-offensive framing. Local parity with Mistral Large on
  OpenRouter is not guaranteed (experimental).

## [1.0.1] - 2026-10-16

### Added
- **Configurable OpenRouter model via `OPENROUTER_MODEL`.** Override the model Hermes reasons
  with from `.env`; empty falls back to the profile default (`mistralai/mistral-large-4-0`),
  so existing setups are unaffected.
- `VERSION` file.

### Notes
- The project deliberately uses Mistral Large because models like Claude (`anthropic/*`) refuse
  the authorized-offensive pentest framing; overriding with such a model may make the agent
  refuse to work.

[1.5.0]: https://github.com/irraz/vulnerator-ai/releases/tag/v1.5.0
[1.4.0]: https://github.com/irraz/vulnerator-ai/releases/tag/v1.4.0
[1.3.0]: https://github.com/irraz/vulnerator-ai/releases/tag/v1.3.0
[1.2.0]: https://github.com/irraz/vulnerator-ai/releases/tag/v1.2.0
[1.1.0]: https://github.com/irraz/vulnerator-ai/releases/tag/v1.1.0
[1.0.1]: https://github.com/irraz/vulnerator-ai/releases/tag/v1.0.1
