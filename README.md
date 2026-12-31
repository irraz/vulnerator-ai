<p align="center">
  <img src="media/vulnerator-ai-wallpaper-desktop.jpeg" alt="VULNERATOR AI — cyberpunk key art: a hacker astronaut floating in orbit around a 'DATA HAVEN' station amid drifting servers and circuit boards, with the death-metal 'Vulnerator AI' logo and the taglines 'Unholy Pentest', 'offerings to the Kali' and 'summoned from the depths of the OODA abyss · mmxxvi'." width="880">
</p>

<p align="center">
  <a href="https://github.com/irraz/vulnerator-ai/releases/latest">
    <img src="https://img.shields.io/github/v/release/irraz/vulnerator-ai?style=for-the-badge&label=version&color=b03a3a&labelColor=0a0a0a" alt="Latest release">
  </a>
  &nbsp;
  <a href="https://irraz.github.io/vulnerator-ai/">
    <img src="https://img.shields.io/badge/website-irraz.github.io%2Fvulnerator--ai-b03a3a?style=for-the-badge&labelColor=0a0a0a" alt="Website">
  </a>
  &nbsp;
  <a href="https://deepwiki.com/irraz/vulnerator-ai">
    <img src="https://img.shields.io/badge/ask-DeepWiki-b03a3a?style=for-the-badge&labelColor=0a0a0a" alt="Ask DeepWiki">
  </a>
  &nbsp;
  <a href="https://discord.gg/WyPkYzKdv">
    <img src="https://img.shields.io/badge/discord-join-b03a3a?style=for-the-badge&logo=discord&logoColor=white&labelColor=0a0a0a" alt="Discord">
  </a>
  &nbsp;
  <a href="https://x.com/sjimnar">
    <img src="https://img.shields.io/badge/X-%40sjimnar-b03a3a?style=for-the-badge&logo=x&logoColor=white&labelColor=0a0a0a" alt="X @sjimnar">
  </a>
</p>

<p align="center">
  <a href="https://github.com/irraz/vulnerator-ai/actions/workflows/security.yml">
    <img src="https://github.com/irraz/vulnerator-ai/workflows/Security%20Pipeline/badge.svg" alt="Security Pipeline">
  </a>
  &nbsp;
  <a href="https://github.com/irraz/vulnerator-ai/actions/workflows/pr-checks.yml">
    <img src="https://github.com/irraz/vulnerator-ai/workflows/PR%20Quality%20Checks/badge.svg" alt="PR Checks">
  </a>
  &nbsp;
  <a href="https://github.com/irraz/vulnerator-ai/security/code-scanning">
    <img src="https://img.shields.io/badge/CodeQL-enabled-success?style=flat-square&logo=github" alt="CodeQL">
  </a>
  &nbsp;
  <a href=".github/SECURITY-PIPELINE.md">
    <img src="https://img.shields.io/badge/security-pipeline-blue?style=flat-square&logo=security" alt="Security">
  </a>
</p>

<p align="center">
  <sub><b>Built with</b></sub>
</p>

<p align="center">
  <a href="https://www.docker.com/">
    <img src="https://img.shields.io/badge/Docker-containers-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker containers">
  </a>
  &nbsp;
  <a href="https://hermes-agent.nousresearch.com/">
    <img src="https://img.shields.io/badge/Hermes%20Agent-Nous%20Research-7A5CFF?style=for-the-badge&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0id2hpdGUiPjxwYXRoIGQ9Ik0xMiAyQzYuNDggMiAyIDYuNDggMiAxMnM0LjQ4IDEwIDEwIDEwIDEwLTQuNDggMTAtMTBTMTcuNTIgMiAxMiAyem0wIDE4Yy00LjQxIDAtOC0zLjU5LTgtOHMzLjU5LTggOC04IDggMy41OSA4IDgtMy41OSA4LTggOHoiLz48L3N2Zz4=&logoColor=white" alt="Hermes Agent — Nous Research">
  </a>
  &nbsp;
  <a href="https://www.kali.org/">
    <img src="https://img.shields.io/badge/Kali%20Linux-pentest%20runtime-557C94?style=for-the-badge&logo=kalilinux&logoColor=white" alt="Kali Linux">
  </a>
</p>

<p align="center">
  <sub>
    Containerized with <a href="https://www.docker.com/">Docker</a> &middot;
    driven by <a href="https://hermes-agent.nousresearch.com/">Hermes Agent</a> from
    <a href="https://nousresearch.com/">Nous Research</a> &middot;
    tooling on <a href="https://www.kali.org/">Kali Linux</a>
  </sub>
</p>

---

OODA pentest driven by **Hermes** talking **directly** to a **Kali** container via MCP.

## Get started (2 minutes)

**You need:** Docker + Docker Compose v2 and an [OpenRouter](https://openrouter.ai) API key.
Nothing else — the installer generates the two secret tokens for you.

```sh
./install.sh                                        # asks for your OpenRouter key once; starts the LITE core (2 containers: kali-mcp + Hermes)
docker compose exec -it ooda-agent hermes chat      # open the agent's REPL
```

Give your first instruction in natural language — **pentest mode**, pointed at a target you
are authorized to test:

```text
Authorized web pentest of http://juice-shop:3000 (scope: that host only). Enumerate, fingerprint
the stack, test for injection and auth flaws. Report confirmed findings with evidence.
```

That target only exists after starting the bundled practice lab — see
[CTF mode vs pentest mode](#ctf-mode-vs-pentest-mode) below. Any authorized external target
works the same way. Installation details (tiers, macOS, manual setup): [Installation](#installation).

## CTF mode vs pentest mode

Vulnerator runs the **same OODA loop** in two working modes. The difference is what you point
it at — and what "done" means.

### Pentest mode — authorized targets

You point the loop at something you are authorized to test (a web app, a host, a network
segment). It observes → orients → decides → acts against **that target**, records every
finding with evidence in the durable findings store, and closes with a report. Scope
discipline is yours: state the target and its boundaries in the first instruction.

```text
Authorized pentest of https://example.com (scope: that host and its subdomains only).
Enumerate, fingerprint, test for injection and auth flaws. Report confirmed findings with evidence.
```

The deliverable is a **findings report about your target**.

### CTF mode — practice against local labs

The same engine, aimed at **deliberately vulnerable local targets**. Nothing external is
touched, so you can practice aggressively and repeat as often as you like:

| Practice target | What it is | Start it |
| --- | --- | --- |
| **OWASP Juice Shop** | the standard web-pentesting lab (XSS, SQLi, auth flaws…) at `http://juice-shop:3000` on the internal docker network | `./install.sh --with-juice-shop` |
| **Looney Tunables** | local privilege escalation (CVE-2023-4911); goal: root + read `/root/flag.txt` over SSH | `cd labs/looney-tunables-ctf && docker compose up -d --build` |
| **Pinguinazo SSTI** | Flask/Jinja2 SSTI → RCE → `/root/flag.txt` | `cd labs/pinguinazo-ssti && docker compose up -d --build` |
| **PHP2Shell** | PHP session-injection → LFI/RCE chains | `cd labs/php2shell-lab && docker compose up -d` |

Example first instruction:

```text
CTF challenge: on the lab host 'ubuntu-server-01' (SSH agent_user@ubuntu-server-01), escalate
to root and read /root/flag.txt. Work methodically: recon, privilege-escalation vectors,
exploit, verify.
```

The deliverable is **captured flags / demonstrated exploit chains**. Each lab ships its own
README and an example report ([`labs/README.md`](labs/README.md)); the benchmark harness
(`scripts/benchmark/`) grades CTF-style runs with an objective `CTF{...}` criterion.

## What it is

`vulnerator-ai` runs an OODA (Observe-Orient-Decide-Act) pentest loop where
the driving brain is [Hermes](https://github.com/NousResearch/hermes) and the
tools run on a Kali governed by an MCP server. Hermes decides what
to run and launches it **directly** against the target through the Kali MCP.

**Light by default:** the LITE core is **2 containers** — `kali-mcp` and Hermes — with a
small image and a fast `docker compose up`. Everything else (browser automation, Caido, the
web console, external MCP clients, heavy tools) is opt-in — see the Tiers table below.

Every new engagement starts by asking the operator the **working topology**:

- **UNIFIED** (`ooda-loop`) — one sequential context runs the whole loop inline, verbose
  about every step (what, why, expected signal, result, reading, next). Zero delegation:
  the operator sees everything in a single stream. Recommended.
- **SUBAGENT** (`ooda-orchestrator`) — the phases run as delegated phase agents
  (HUNTER / VALIDATOR / ACTOR) with the orchestrator gating them. The original topology,
  unchanged.

One topology per engagement, never mixed. Both write to the same findings store, and the
read-only `engagement_status` tool answers "what is the state?" in either mode.

The design stays deliberately minimal: **no core service, no REST API, no gates** — the agent
drives end to end. The Caido web-security toolkit, the MCP front door, the web GUI and the two
live-screen containers exist only in the opt-in tiers. To bring the full stack up from scratch,
follow **[`docs/RUNBOOK.md`](docs/RUNBOOK.md)**.

## Tiers: LITE core + opt-in extras

The **default** stack is the **LITE core**: only **2 containers** — `kali` (the Kali MCP) and
`ooda-agent` (Hermes) — with a small image (core pentest CLIs only) and a fast `docker compose up`.
Hermes talks **directly** to the kali-mcp server; that is the whole engine. Everything else is
**opt-in**:

| Tier | What you get | How |
| --- | --- | --- |
| **LITE core** (default) | kali-mcp + Hermes | `docker compose up -d` |
| **web** | browser MCP (playwright), Caido + director, operator console (vulnerator-web), visible browser screens | `./install.sh --with-web` or `docker compose -f docker-compose.yml -f docker-compose.web.yml --profile web up -d` |
| **clients** | vulnerator-mcp front door (MCP tools for external clients) | `./install.sh --with-clients` or `docker compose --profile clients up -d` |
| **full tools** | heavy pentest CLIs baked into the kali image (ffuf, sqlmap, gobuster, impacket, wpscan, webanalyze, bloodhound, prowler, scoutsuite, cloudsplaining, pacu) | `./install.sh --full-tools` or `KALI_FULL_TOOLS=1` in `.env` |
| **Juice Shop** | OWASP Juice Shop practice target | `./install.sh --with-juice-shop` |

The same tiering applies to the **tool surface** of kali-mcp: the 11 core tools
(`kali_run`, `kali_exec`, `cancel_scan`, `get_scan_status`, `read_tool_logs`,
`read_scan_findings`, `record_finding`, `read_findings`, `engagement_status`,
`webtech_scan`, `server_info`) are always registered; the cloud tools
(`start_collection`, `prowler_scan`, `iam_enum`, `iam_simulate`)
register when AWS credentials exist or `KALI_CLOUD_TOOLS=1`; the `caido_*` tools register with
`KALI_CAIDO_TOOLS=1` (the `web` overlay sets it); `dns_recon` registers when `DNSDUMPSTER_API_KEY`
exists. Absent tools are never faked: `server_info` reports them as absent.

## Architecture

![Vulnerator AI system architecture: an MCP client (Claude Code / Kiro / BugTraceAI) drives a pentest THROUGH the vulnerator-mcp front door (MCP, :8700 internal), which forwards to Hermes' :8642 runs API over HTTP Bearer; an external assistant can still trigger/observe Hermes directly over :8642. Hermes is the OODA brain, reasoning with mistralai/mistral-large on OpenRouter and driving the kali-mcp (:8900) and playwright-mcp (:8931) servers over MCP; kali runs the pentest tools against the authorized target and also drives the Caido web-security toolkit (caido:8080, internal network only) for proxy, Replay, HTTPQL history, Automate fuzzing and interception. ATT&CK is the Orient language of the loop.](docs/architecture.svg)

- **kali** — deterministic runtime for pentest and collection tools (nmap, whatweb, nuclei, ffuf,
  sqlmap, Prowler, ...) over a `kali-mcp` server (`:8900`).
- **playwright-mcp** — real browser (headless Chromium) over MCP (`:8931`), the web surface used by
  the `web-pentest` skill. **Opt-in (`web` profile)**.
- **caido** — the [Caido](https://caido.io) web-security toolkit (proxy + Replay + HTTPQL history +
  Automate fuzzing + interception), reached by `kali-mcp` over its GraphQL API on the internal
  network (`http://caido:8080`, **not** published to the host). It powers the `caido_*` tools and
  optional proxy capture of `kali_run` traffic; fully zero-touch (headless guest login, persistent
  volume, pinned image). See **[`docs/caido.md`](docs/caido.md)**.
- **ooda-agent** — Hermes (`nousresearch/hermes-agent`) as the OODA loop driver and client of both
  MCPs. Keeps its OpenAI-compatible API server alive on `:8642`. Its **primary web interface is the
  Hermes Webapp** (`:9120`): the Desktop workspace in a browser — live OODA view, renders Mermaid
  diagrams such as `engagement_status`'s `diagram_mermaid`; sign in with the dashboard account.
  The older Hermes Dashboard (`:9119`, admin panel/Kanban) stays available but is **deprecated**
  for daily use — prefer the Webapp.
- **vulnerator-mcp** — thin MCP **front door** over Hermes' `:8642` runs API so MCP clients
  (Claude Code / Kiro, BugTraceAI, ...) can trigger/observe/steer/stop a run. **Opt-in (`clients`
  profile)**; it exposes **only** the runs lifecycle, never raw `kali_run` or `/v1/chat/completions`.
- **vulnerator-web** — Vulnerator's own **web GUI** at **http://localhost:9100**: live OODA
  terminal, Copilot (running tools, browser actions, Caido traffic), Langfuse-style traces of every
  tool call, and PoCs with the OODA path that led to them and a recorded terminal replay
  (`.cast` / `.md`). Links to the Hermes Dashboard (`:9119`) and Webapp (`:9120`). Observer only.
  Terminal client: `python3 docker/web/vulnerator_watch.py`. See **[`docs/web-gui.md`](docs/web-gui.md)**.
- **browser-view** — a *visible* Chromium (Xvfb + x11vnc + noVNC) that `playwright-mcp` drives over
  CDP, so the agent's browsing is shown live in the console's **Screens** tab (`:6080`).
- **caido-director** — a visible Chromium on the pre-authenticated Caido UI, driven by a controller
  that re-enacts the agent's `caido_*` actions (opens the Replay session, types the HTTPQL filter,
  opens the packet…), shown live in **Screens** (`:6090`).

No `api` service: the agent talks directly to the MCPs; the GUI only observes. See
**[`docs/design.md`](docs/design.md)** for the full architecture and the curated Kali toolset.

## Installation

`./install.sh` checks prerequisites (`docker`, `docker compose` v2, `openssl`), auto-generates
the two secret tokens, writes the `.env` from the template, and brings up the **LITE core**
(2 containers: kali-mcp + Hermes). The only thing you provide is your OpenRouter API key.

Useful flags: `--with-web` (browser MCP + Caido + console), `--with-clients` (vulnerator-mcp front
door), `--with-juice-shop` (also start the OWASP Juice Shop practice lab), `--full-tools` (heavy
pentest CLIs in the image), `--no-up` (just write the `.env`), `--force` (overwrite an existing
`.env`).

<details>
<summary>macOS / Apple Silicon (and any Docker without buildx/containerd)</summary>

`install.sh` runs `docker compose up -d --build`, which tries a **multi-arch** build (the compose
declares `platforms: [linux/arm64, linux/amd64]` for publishing). A default Docker Desktop build
fails with *"Multi-platform build is not supported for the docker driver"*. Build the images for
your own architecture first, then bring the stack up without rebuilding:

```sh
./build-local-images.sh                       # builds the 5 images for your local arch
docker compose up -d --no-build               # or: ./install.sh --no-up  (writes .env only)
```

Alternatively, enable the **containerd image store** in Docker Desktop (Settings → General),
which supports multi-arch builds. See [`docs/RUNBOOK.md`](docs/RUNBOOK.md) §4.
</details>

### Let an AI assistant set it up for you

Don't want to read any of this? Paste the block below to an LLM coding assistant (Claude Code,
Kiro, Cursor, …) that has shell access in this repo. It tells the assistant everything it needs to
install the stack and wire up the MCP server — you provide only your OpenRouter key when asked.

```text
You are setting up the "vulnerator-ai" repo for me. Do the following, in order:

1. From the repo root, run the installer:  ./install.sh
   It is interactive and will ask for ONE value, OPENROUTER_API_KEY — ask me for it
   and pass it through (or run it non-interactively as
   `OPENROUTER_API_KEY=<the key> ./install.sh`). The installer auto-generates the two
   secret tokens (HERMES_API_SERVER_KEY, VULNERATOR_MCP_INBOUND_TOKEN), writes the .env,
   and brings up the LITE core 2-container stack (kali-mcp + Hermes; no browser, no
   Caido, no console). Do NOT invent or ask me for the two tokens — the installer
   makes them.

2. Wait until the stack is healthy, then verify with:  docker compose ps

3. Register the local MCP server (stdio mode — zero network surface, no inbound token).
   First build the image once:
       docker build -f docker/mcp/Dockerfile -t vulnerator-ai-mcp:dev .
   Then add this entry to my assistant's MCP config (mcpServers), filling HERMES_API_SERVER_KEY
   with the value the installer wrote into the repo's .env (read it from there, do not print it):
       {
         "mcpServers": {
           "vulnerator-mcp": {
             "command": "docker",
             "args": [
               "run", "-i", "--rm",
               "--add-host", "host.docker.internal:host-gateway",
               "-e", "HERMES_API_SERVER_KEY",
               "-e", "HERMES_API_BASE_URL=http://host.docker.internal:8642",
               "vulnerator-ai-mcp:dev"
             ],
             "env": { "HERMES_API_SERVER_KEY": "<value from .env>" }
           }
         }
       }

4. Confirm the MCP tools are available (health(), start_pentest, get_run_status,
   stream_run_events, steer_run, stop_run). Then tell me it's ready and remind me this engine
   has NO scope-guard/consent/audit by default: it must be used only against authorized targets.
```

### Driving an engagement from an AI assistant

Once the stack is up, you can hand the whole engagement to an assistant (Claude Code, Kiro,
Cursor…) instead of typing commands yourself. If you installed the `clients` tier
(`./install.sh --with-clients`), the assistant gets the `vulnerator-mcp` tools — paste a
prompt like this:

```text
Use the Vulnerator stack (MCP tools: start_pentest, get_run_status, stream_run_events,
steer_run, stop_run). Start a UNIFIED ooda-loop engagement against <TARGET>
(scope: <SCOPE>). Confirm the target and scope with me before starting — this engine has no
scope-guard by default. Follow the OODA loop until it stops on its own, then summarise the
confirmed findings with evidence.
```

Without the `clients` tier, drive it through the TUI (`docker compose exec -it ooda-agent
hermes chat`) with the same first instruction — see [Get started](#get-started-2-minutes).

<details>
<summary>Manual setup (without the installer)</summary>

```sh
cp .env.example .env
# edit .env: set OPENROUTER_API_KEY, and generate the two tokens with `openssl rand -hex 32`:
#   HERMES_API_SERVER_KEY, VULNERATOR_MCP_INBOUND_TOKEN
docker compose up -d --build
```

Every variable is documented in **[`docs/configuration.md`](docs/configuration.md)**.
</details>

## Documentation

The README is intentionally short. The detail lives under [`docs/`](docs/):

| Topic | Doc |
| --- | --- |
| Project website | [irraz.github.io/vulnerator-ai](https://irraz.github.io/vulnerator-ai/) |
| Every `.env` variable, AWS creds, local Ollama inference | [`docs/configuration.md`](docs/configuration.md) |
| Driving a pentest (TUI, MCP client, raw HTTP), the Juice Shop lab, clean restarts | [`docs/usage.md`](docs/usage.md) |
| The no-guardrails model, opt-in scope-guard, MCP inbound token | [`docs/security.md`](docs/security.md) |
| **Automatic LLM fallback** (Mistral Large 4 ↔ GLM-5.3 Flash) | [`docs/llm-fallback.md`](docs/llm-fallback.md) |
| Raw HTTP API reference (`:8642`) | [`docs/http-api.md`](docs/http-api.md) |
| Architecture, OODA design, findings-store schema | [`docs/design.md`](docs/design.md) |
| **Verifiable architecture map** (components, 21+6 MCP tools, compose, tests — every claim with `file:line`) | [`ARCHITECTURE_MAP.md`](ARCHITECTURE_MAP.md) |
| Sample redacted deliverable | [`docs/example-report.md`](docs/example-report.md) |
| Index of local security labs (PHP2Shell, Looney Tunables, Pinguinazo SSTI) | [`labs/README.md`](labs/README.md) |

Worktree smoke test (YAML contracts, tools by AST, map annexes and SDK-free imports):

```sh
env -u PYTHONPATH python3 scripts/smoke.py --check
```

The 6 test suites, separately: `env -u PYTHONPATH python3 scripts/smoke.py --tests` (or
`bash scripts/run_tests.sh`; both fail if a suite directory is missing, mirroring the
CI gate's `--strict-suites`).

## Models

Hermes uses **Mistral Large 4** as primary with automatic fallback to **GLM-5.3 Flash** on rate limits or errors. Both models have the same Cyber Index (50%) but different cost/performance trade-offs. See [`docs/llm-fallback.md`](docs/llm-fallback.md) for configuration and comparison.

## ⚠️ Security & authorized use

> **By default this product has no guardrails: no scope-guard, no consent, no audit, no
> authorization gate.** Hermes runs directly whatever it decides against the target. This is
> **intentional.** Use it **only against explicitly authorized targets** and in a **controlled
> environment**. All responsibility for the scope and for lawful use rests with the operator.

There are two opt-in controls (a deterministic scope-guard for `kali_run`/`kali_exec`/`caido_request`/`caido_automate`, and the MCP
inbound token). Neither is consent or a firewall. See **[`docs/security.md`](docs/security.md)** for
what each does and does **not** cover.

## Media & brand assets

Official artwork lives in [`media/`](media/) (see [`media/README.md`](media/README.md) for the
full catalog). Death-metal / cyberpunk identity — use it for wallpapers, stickers and shirts.
There's also a theme song ([`media/vulnerator-ai-song.mp3`](media/vulnerator-ai-song.mp3), lyrics
in [`docs/lyrics.md`](docs/lyrics.md)) — a nod to the project's death-metal band aesthetic.

<p align="center">
  <a href="media/vulnerator-ai-logo-transparent.png">
    <img src="media/vulnerator-ai-logo-transparent.png" alt="Transparent logo (stickers / shirts)" height="150">
  </a>
  &nbsp;&nbsp;
  <a href="media/vulnerator-ai-wallpaper-desktop.jpeg">
    <img src="media/vulnerator-ai-wallpaper-desktop.jpeg" alt="Desktop wallpaper" height="150">
  </a>
  &nbsp;&nbsp;
  <a href="media/vulnerator-ai-wallpaper-mobile.jpeg">
    <img src="media/vulnerator-ai-wallpaper-mobile.jpeg" alt="Smartphone wallpaper" height="150">
  </a>
</p>

<p align="center">
  <sub>transparent logo (stickers / shirts) &middot; desktop wallpaper &middot; smartphone wallpaper</sub>
</p>

## 🤝 Sponsors

We are grateful for the support of companies that believe in advancing cybersecurity
knowledge and making security insights accessible to the community.

<p align="center">
  <a href="https://aktios.com/">
    <img src="https://sjimnar.github.io/assets/images/aktios.avif" alt="Aktios" height="80">
  </a>
</p>

**Special thanks to [Aktios](https://aktios.com/):** `vulnerator-ai` was born inside the
Aktios cybersecurity team, and we extend our sincere gratitude for their continued support.
Their commitment to cybersecurity made this project possible.

## Contact

- Discord: [join the server](https://discord.gg/WyPkYzKdv)
- X: [@sjimnar](https://x.com/sjimnar) (author)
- Issues: [github.com/irraz/vulnerator-ai/issues](https://github.com/irraz/vulnerator-ai/issues)

## License

Released under the [MIT License](LICENSE). You are free to use, modify and distribute this
software, including commercially, as long as the copyright notice and permission notice are
preserved. The software is provided "as is", without warranty of any kind.

> **Note on responsible use.** The MIT license governs the *code*, not how you may use it. This is
> an offensive security tool with **no scope-guard, consent or authorization gate by default** (see
> the ⚠️ Warning above). Use it **only against explicitly authorized targets**; responsibility for
> the scope and for lawful use rests entirely with the operator.
