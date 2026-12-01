# Security & scope

> ⚠️ **By default this product has no guardrails: no scope-guard, no consent, no audit, no
> authorization gate.** Hermes runs directly whatever it decides against the target. This is
> **intentional.** Use it **only against explicitly authorized targets** and in a **controlled
> environment**. All responsibility for the scope and for lawful use rests with the operator.

There are two things you *can* turn on, and it helps to know what each does and does **not** cover.

## The opt-in scope-guard (`kali_run` / `kali_exec` / `caido_request` / `caido_automate`)

A deterministic (code, not prompt) gate that validates the destination of every raw-shell action
**before** executing it. It lives inside the Kali MCP, in front of the two raw-shell runners. It
does **not** touch the cloud tools (Prowler/Pacu/IAM) or the browser MCP.

It activates **only** if a scope file exists and contains `enabled: true`; with no file, behavior is
identical to the default (no gate). When active it is **fail-closed**: a destination that is not
allowed — or a call where Hermes did not declare its `targets` — fails with a structured
`SCOPE_VIOLATION` and does not execute. Every violation is logged into the findings store as a
`discarded` record, so an attempt to leave scope is auditable in the report.

Turn it on:

1. Copy the template and edit it with your lab's allowed destinations (`scope.json` is git-ignored):

   ```sh
   cp scope.example.json scope.json
   ```

   ```json
   {
     "enabled": true,
     "allow": [{ "cidr": "10.0.0.0/24" }, { "host": "juice-shop" }],
     "deny": [{ "cidr": "10.0.0.1/32" }],
     "ports": [80, 443, 3000]
   }
   ```

   - `allow`: `{cidr}` matches an IP against a CIDR; `{host}` is a **literal** hostname match (no
     DNS, a suffix does not match). `deny` takes **priority** over `allow`. `ports` is optional:
     when set, only those ports are allowed when the target carries one.

2. Uncomment the bind-mount in `docker-compose.yml` (kali service) so the file lands at
   `/scope/scope.json`, then recreate the service. Create `scope.json` **before** `docker compose
   up` so Docker mounts a file, not a directory.

   ```yaml
   # volumes:
   #   - ./scope.json:/scope/scope.json:ro
   ```

   **Strict `targets`:** with the scope active, Hermes **must** declare the `targets` argument (the
   IP/host/URL the command touches) on `kali_run`/`kali_exec`, or the call is blocked. A best-effort
   parse of the command is an extra belt that can only **block**, never approve — the declared
   `targets` are the source of truth.

   **Caido tools:** `caido_request` and `caido_automate` (fuzzing) go through the same gate, but derives the destination itself
   from its `url` (it needs no `targets` argument), validating the full `scheme://host:port` — so
   `allow`, `deny` and `ports` are all honored, and a blocked request sends no traffic. `caido_history`
   is read-only and ungated. `caido_graphql` cannot validate the destination of an opaque GraphQL
   document, so with the scope active it **rejects any `mutation` that looks like it sends traffic**
   (Replay/Automate/workflows/intercept/plugins, matched by verb) and points to `caido_request`. That
   filter is a heuristic, not a proof — see [`docs/caido.md`](caido.md) for its limits.

   **Kill-switch:** `SCOPE_ENFORCE=0` force-disables the guard even if the file says `enabled: true`.

## Identification (outbound signature, ON by default)

This product does not try to blend in. Every offensive HTTP call it makes carries its OWN
signature — a Cairn/ARTEX-style responsible-identification marker — so a defender watching the
target can attribute the traffic without guessing and build rules on it (a USER-AGENT blocklist,
an alerting rule, a "known scanner" tag). The signature is the `VULNERATOR_SIGNATURE` environment
variable, with this built-in default:

```sh
VulneratorAI/2.2.0 (+https://github.com/irraz/vulnerator-ai)
```

Where it applies:

- **Kali CLI commands (the main offensive surface).** The agent probes with CLI tools
  (`curl`, `ffuf`, `sqlmap`, `nuclei`, `whatweb`, `nmap`...) via `kali_run`/`kali_exec`. The
  variable is set as a Dockerfile `ENV` in the kali container (overridable in
  `docker-compose.yml`/`.env`), every `kali_run` command runs `sh -c` inside that container and
  therefore INHERITS it, and the OODA skills (`pentest-ooda`, `web-pentest`) instruct the agent to
  cite it on outbound probing commands (`-A "$VULNERATOR_SIGNATURE"` for curl/sqlmap,
  `-H "User-Agent: $VULNERATOR_SIGNATURE"` for ffuf/nuclei, `--script-args http.useragent="..."`
  for nmap). This is prompt-guided by design (consistent with the "no gates" philosophy above),
  not a code-enforced wrapper.
- **`webtech_scan`** (`docker/kali/webtech_scan.py`): when the variable is set, whatweb, webanalyze
  and wpscan are all run with that user-agent (`-U`, `-header "User-Agent: ..."`,
  `--user-agent ...`). The old `--random-user-agent` wpscan flag was REMOVED — randomized/cloaked
  user-agents defeat defender attribution.
- **`caido_request` / `caido_automate`** (`docker/kali/caido_client.py`, `build_raw_request`): a
  crafted request that carries no explicit `User-Agent` gets the signature injected automatically,
  as both `User-Agent` and `X-Vulnerator-Agent`. An explicit `User-Agent` always wins.
- **Visible browser** (`docker/browser-view`): when the variable is set, the Chromium launched by
  `entrypoint.sh` runs with `--user-agent=<VULNERATOR_SIGNATURE>`, so the browser's traffic is
  attributable like the rest of the stack.
- **Traceability for free.** A finding's `evidence.command` records the EXACT literal command
  (`agent-ooda` skills discipline), so every recorded command line already contains the signature —
  the audit trail matches what the defender saw on the wire.

How to disable it: set `VULNERATOR_SIGNATURE=` (empty) — in `.env`, `docker-compose.yml` or the
container environment. Empty means OFF: no injected headers, no user-agent overrides (tools fall
back to their defaults), and the skills' identification guidance is inert. This is the only
sanctioned way to turn the feature off.

Why by default and not opt-in: the signature is not a guard that blocks anything — it makes the
product's presence legible to the defender (operator visibility of market, not stealth). Removing
it would only weaken attribution; an operator who actually needs stealth can turn it off
explicitly, transparently.

## The MCP inbound token (`vulnerator-mcp` over HTTP)

When the `vulnerator-mcp` streamable-HTTP service is reachable, it is **fail-closed** on
`VULNERATOR_MCP_INBOUND_TOKEN` and every request must carry it as a Bearer. This gates **only** the
*client → vulnerator-mcp* edge. It does **not** re-protect the pre-existing `:8642` exposure (that
stays under its own `HERMES_API_SERVER_KEY` Bearer), and it is **not** a scope-guard — it controls
*who can reach the trigger*, not *what the engine is allowed to touch*. The local **stdio** mode has
no listener and needs no token.

## What none of this is

The scope-guard gates `kali_run`/`kali_exec`/`caido_request` by destination; the inbound token gates reachability.
Neither is consent, a human-approval workflow, or a network firewall. The `scope` argument on the
MCP `start_pentest` tool is **advisory** (folded into the prompt for operator clarity), not an
enforced constraint. The hard brake is the opt-in scope-guard above.
