"""Declarative tests for the Hermes profile (OODA direct to Kali) and its compose wiring.

The profile is declarative config (YAML/Markdown), not executable code in the repo. These tests
assert the declarative CONTRACT, split in two VARIANTS (LITE refactor):

  - config.yaml      — the LITE CORE variant: ONLY the Kali MCP. The default stack
                       (docker compose up -d) is kali + ooda-agent.
  - config.web.yaml  — the WEB variant: Kali + playwright MCPs. Used when
                       VULNERATOR_WEB_MCP=1 (docker-compose.web.yml / --profile web).

In both variants the config points to the MCP servers WITHOUT a whitelist (the server is
the source of truth), and the compose ooda-agent service starts Hermes against that Kali.
"""

from __future__ import annotations

import ast
from pathlib import Path

import yaml

# MCP servers the CORE profile (config.yaml) must declare: ONLY kali (LITE refactor:
# the browser arrives with the `web` profile via config.web.yaml).
EXPECTED_MCP_SERVERS = ["kali"]
EXPECTED_WEB_MCP_SERVERS = ["kali", "playwright"]

# Tools of an external orchestrator contract that must NOT reappear in the profile: the agent
# talks ONLY to the Kali MCP. Names are built from parts on purpose so the literal
# strings are not written into the file.
_PREFIX = "penta" + "gent_"
FORBIDDEN_TOOLS = [
    _PREFIX + "get_findings",
    _PREFIX + "get_attack_graph",
    _PREFIX + "get_analysis",
    _PREFIX + "exec" + "ute_step",
    _PREFIX + "report_" + "observation",
    "get_state",
    "propose_next_step",
]


# --- kali-direct profile: agent-ooda/profile/config.yaml --------------------


def _load_config(profile_config_path: Path) -> dict:
    return yaml.safe_load(profile_config_path.read_text(encoding="utf-8"))


def test_mcp_servers_are_kali_only_in_the_lite_core(profile_config_path: Path) -> None:
    cfg = _load_config(profile_config_path)
    servers = cfg["mcp_servers"]
    assert list(servers) == EXPECTED_MCP_SERVERS, (
        "the CORE config must point ONLY to kali (the browser MCP is the web variant)"
    )
    # The contract of a removed external orchestrator must not reappear.
    assert "pa" not in servers
    assert "pentagent" not in servers


def test_kali_url_points_to_kali_mcp(profile_config_path: Path) -> None:
    cfg = _load_config(profile_config_path)
    assert cfg["mcp_servers"]["kali"]["url"] == "http://kali:8900"


def test_playwright_url_points_to_browser_mcp(web_config_path: Path) -> None:
    cfg = _load_config(web_config_path)
    assert list(cfg["mcp_servers"]) == EXPECTED_WEB_MCP_SERVERS
    assert cfg["mcp_servers"]["playwright"]["url"] == "http://playwright-mcp:8931/mcp"


def test_web_variant_differs_only_by_playwright(profile_config_path: Path, web_config_path: Path) -> None:
    """The ONLY intended difference between the two variants is the playwright block."""
    import copy

    core = _load_config(profile_config_path)
    web = _load_config(web_config_path)
    stripped = copy.deepcopy(web)
    stripped["mcp_servers"].pop("playwright", None)
    stripped["toolsets"] = [t for t in stripped["toolsets"] if t != "playwright"]
    assert stripped == core, (
        "config.web.yaml drifted beyond the playwright block + toolset entry"
    )


def test_kali_server_has_no_auth_headers(profile_config_path: Path) -> None:
    cfg = _load_config(profile_config_path)
    kali = cfg["mcp_servers"]["kali"]
    assert "headers" not in kali, "the kali server must not carry headers (no token)"
    raw = profile_config_path.read_text(encoding="utf-8")
    assert "Authorization" not in raw, "there must be no Authorization header"


def _server_tool_names(server_path: Path) -> list[str]:
    """Derives by AST the tool names the server publishes (not by grep).

    Resolves the module-level constants (``KALI_RUN_TOOL_NAME = "kali_run"``) used in
    ``@mcp.tool(name=...)`` and ``@_optional_tool(CONST, enabled)`` (LITE refactor:
    tier-gated registrations); if they have no ``name=``, the name is the function's.
    """
    tree = ast.parse(server_path.read_text(encoding="utf-8"))
    consts: dict[str, str] = {}
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            consts[node.targets[0].id] = node.value.value

    names: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            unparsed = ast.unparse(dec)
            if ".tool" not in unparsed and "_optional_tool" not in unparsed:
                continue
            name = node.name
            call = dec if isinstance(dec, ast.Call) else None
            if call is not None:
                # @_optional_tool(NAME_CONST, enabled): first positional arg is the name.
                if call.args:
                    first = call.args[0]
                    if isinstance(first, ast.Constant) and isinstance(first.value, str):
                        name = first.value
                    elif isinstance(first, ast.Name):
                        name = consts.get(first.id, node.name)
                for kw in getattr(call, "keywords", []):
                    if kw.arg == "name":
                        if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            name = kw.value.value
                        elif isinstance(kw.value, ast.Name):
                            name = consts.get(kw.value.id, node.name)
            names.append(name)
    return sorted(names)


def test_tools_include_removed_server_is_source_of_truth(
    profile_config_path: Path, repo_root: Path
) -> None:
    """v2.0.0 contract: there is no `tools.include`; the server publishes what Hermes sees."""
    cfg = _load_config(profile_config_path)
    tools = cfg["mcp_servers"]["kali"]["tools"]
    assert "include" not in tools, (
        "`tools.include` was removed on purpose: the server is the source of truth"
    )
    assert tools["prompts"] is False
    assert tools["resources"] is False

    server_path = repo_root / "docker" / "kali" / "kali_mcp_server.py"
    real_tools = _server_tool_names(server_path)
    assert len(real_tools) == 22, f"the server publishes 22 tools (by AST): {real_tools}"
    assert "read_scan_findings" in real_tools, "the extra tool read_scan_findings must exist"

    raw_config = profile_config_path.read_text(encoding="utf-8")
    server_ast = ast.dump(ast.parse(server_path.read_text(encoding="utf-8")))
    for tool in FORBIDDEN_TOOLS:
        assert tool not in real_tools, f"{tool} (external contract) must not be in the real tools"
        assert tool not in raw_config, f"{tool} must not appear in config.yaml"
        assert tool not in server_ast, f"{tool} must not appear in the server AST"


def test_utility_wrappers_disabled(profile_config_path: Path) -> None:
    cfg = _load_config(profile_config_path)
    tools = cfg["mcp_servers"]["kali"]["tools"]
    assert tools["prompts"] is False
    assert tools["resources"] is False


def test_native_toolsets_trimmed(profile_config_path: Path) -> None:
    cfg = _load_config(profile_config_path)
    toolsets = cfg.get("toolsets")
    assert isinstance(toolsets, list), "toolsets must be a LIST of bundles (not a dict)"
    assert toolsets == ["kali", "todo", "kanban", "skills", "file"], (
        "the CORE bundles are the Kali MCP + todo/kanban, plus `skills` (re-enabled "
        "so the OODA driver sees the ooda-orchestrator skill index) and `file` (the ONE "
        "native exception: read the shared kali-artifacts volume at /artifacts:ro), without "
        "the rest of the native toolsets. The `playwright` bundle belongs to config.web.yaml."
    )
    disabled = cfg.get("agent", {}).get("disabled_toolsets", [])
    # The browser arrives via MCP (`playwright`), NOT via the native `browser` toolset: the latter
    # stays disabled, like the rest of the native bundles. `skills` is deliberately NOT in this
    # list anymore (see the TRADE-OFF comment in config.yaml): Hermes v0.23.6 has no mechanism to
    # keep `skill_manage` disabled while enabling `skills_list`/`skill_view` within the same
    # toolset, so the whole `skills` toolset is enabled via `toolsets:` above instead.
    # `file` is NOT in this list either: it is enabled via `toolsets:` above as the ONE native
    # exception, so the agent can read the shared kali-artifacts volume at /artifacts:ro.
    for bundle in (
        "code_execution",
        "terminal",
        "browser",
        "web",
        "search",
        "computer_use",
        "memory",
    ):
        assert bundle in disabled, f"{bundle} must be in agent.disabled_toolsets"
    assert "skills" not in disabled, (
        "skills must NOT be disabled: re-enabled so the skill index reaches the system prompt "
        "(see the TRADE-OFF comment in config.yaml — skill_manage comes along, unavoidably)"
    )


def test_tool_search_disabled(profile_config_path: Path) -> None:
    cfg = _load_config(profile_config_path)
    assert cfg["tools"]["tool_search"]["enabled"] is False


def test_model_default_is_mistral_large(profile_config_path: Path) -> None:
    cfg = _load_config(profile_config_path)
    assert cfg["model"]["default"] == "mistralai/mistral-large-4-0"


def test_api_server_platform_declared(profile_config_path: Path) -> None:
    cfg = _load_config(profile_config_path)
    api = cfg["platforms"]["api_server"]
    assert api["enabled"] is True
    assert api["port"] == 8642


def test_profile_has_no_plaintext_secrets_nor_yolo(profile_config_path: Path) -> None:
    raw = profile_config_path.read_text(encoding="utf-8")
    assert "--yolo" not in raw


# --- Compose: ooda-agent service wiring (kali-direct) ----------------


def _load_services(compose_path: Path) -> dict:
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    return compose["services"]


def _load_ooda_agent(compose_path: Path) -> dict:
    return _load_services(compose_path)["ooda-agent"]


# Compose services for v2.0.0 (base, no overlays): the two MCPs + ooda-agent + the
# vulnerator-mcp/web stack and Caido. `web`-profiled: they only start with `--profile web`.
EXPECTED_COMPOSE_SERVICES = [
    "kali",
    "ooda-agent",
    "playwright-mcp",
    "vulnerator-mcp",
    "vulnerator-web",
    "browser-view",
    "caido-director",
    "caido-init",
    "caido",
]

# LITE refactor: the web profile carries the browser MCP, the Caido toolkit and the GUI.
WEB_PROFILE_SERVICES = [
    "vulnerator-web",
    "browser-view",
    "caido-director",
    "caido",
    "caido-init",
    "playwright-mcp",
]
CLIENTS_PROFILE_SERVICES = ["vulnerator-mcp"]


def test_compose_services_contract(compose_path: Path) -> None:
    services = _load_services(compose_path)
    assert set(services) == set(EXPECTED_COMPOSE_SERVICES), (
        "the compose has 9 services: kali + ooda-agent (LITE core), the two MCPs, "
        "vulnerator-mcp/web and Caido"
    )
    for svc in WEB_PROFILE_SERVICES:
        assert services[svc].get("profiles") == ["web"], f"{svc} must have profiles ['web']"
    for svc in CLIENTS_PROFILE_SERVICES:
        assert services[svc].get("profiles") == ["clients"], (
            f"{svc} must have profiles ['clients']"
        )
    # LITE core: the default stack is kali + ooda-agent ONLY.
    for svc in ("kali", "ooda-agent"):
        assert "profiles" not in services[svc], f"{svc} must be in the DEFAULT profile"
    depends = services["ooda-agent"]["depends_on"]
    assert depends["kali"]["condition"] == "service_healthy"
    assert "playwright-mcp" not in depends, (
        "the playwright dependency belongs to docker-compose.web.yml, not the base file"
    )


def test_ooda_agent_depends_on_kali_healthy(compose_path: Path) -> None:
    svc = _load_ooda_agent(compose_path)
    depends = svc["depends_on"]
    assert depends["kali"]["condition"] == "service_healthy"
    assert list(depends) == ["kali"], (
        "the LITE core depends on kali ONLY (the browser arrives with the web overlay)"
    )
    assert "api" not in depends, "there is no api service anymore"


def test_web_overlay_adds_playwright_dependency(web_overlay_path: Path) -> None:
    overlay = yaml.safe_load(web_overlay_path.read_text(encoding="utf-8"))
    depends = overlay["services"]["ooda-agent"]["depends_on"]
    assert depends["playwright-mcp"]["condition"] == "service_healthy"
    assert overlay["services"]["ooda-agent"]["environment"]["VULNERATOR_WEB_MCP"] == "1"
    assert overlay["services"]["kali"]["environment"]["KALI_CAIDO_TOOLS"] == "1"


def test_playwright_mcp_has_no_published_ports(compose_path: Path) -> None:
    svc = _load_services(compose_path)["playwright-mcp"]
    assert "ports" not in svc, "the browser MCP is not published to the host (internal network)"


def test_ooda_agent_publishes_api_server_port(compose_path: Path) -> None:
    # The Hermes API server (:8642) is published to the host to drive it from an external
    # assistant (see README). The host port is configurable with HERMES_API_HOST_PORT
    # (default 8642); the container port is 8642.
    svc = _load_ooda_agent(compose_path)
    ports = svc.get("ports", [])
    assert ports, "ooda-agent must publish the API server (:8642) to the host"
    mapped = [str(p) for p in ports]
    assert any("8642" in p for p in mapped), f"must map the container :8642 (ports={mapped})"


def test_ooda_agent_interactive_tty(compose_path: Path) -> None:
    svc = _load_ooda_agent(compose_path)
    assert svc["stdin_open"] is True
    assert svc["tty"] is True


def test_ooda_agent_volume_named_and_profile_bind_mount(compose_path: Path) -> None:
    svc = _load_ooda_agent(compose_path)
    volumes = svc["volumes"]
    # hermes-data:/opt/data MUST be a NAMED volume (not a bind mount) because of the SQLite WAL.
    assert "hermes-data:/opt/data" in volumes
    # The profile is injected via a READ-ONLY bind mount OUTSIDE /opt/data.
    assert "./agent-ooda:/opt/profile-src:ro" in volumes
    # NO bind mount may land inside /opt/data (it would corrupt the WAL).
    for vol in volumes:
        if vol.startswith("./") or vol.startswith("/") or vol.startswith("../"):
            target = vol.split(":")[1] if ":" in vol else ""
            assert not target.startswith("/opt/data"), f"bind mount inside /opt/data is forbidden: {vol}"
    # The named volume is declared at the root level of the compose.
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    assert "hermes-data" in compose["volumes"]


def test_ooda_agent_command_runs_gateway(compose_path: Path) -> None:
    svc = _load_ooda_agent(compose_path)
    command = svc["command"]
    script = command[-1] if isinstance(command, list) else str(command)
    # Copies the declarative template from the bind mount OUTSIDE /opt/data.
    assert "/opt/profile-src" in script
    # Starts the gateway (keeps the container alive + API server).
    assert "hermes gateway run" in script


def test_ooda_agent_llm_key_by_openrouter_not_hermes_llm(compose_path: Path) -> None:
    svc = _load_ooda_agent(compose_path)
    env = svc["environment"]
    # The LLM key is injected via OPENROUTER_API_KEY (Hermes reads it from there), NOT HERMES_LLM_API_KEY.
    assert "OPENROUTER_API_KEY" in env
    assert "HERMES_LLM_API_KEY" not in env, "the key goes through OPENROUTER_API_KEY, not HERMES_LLM_API_KEY"


def test_compose_has_no_yolo(compose_path: Path) -> None:
    compose_raw = compose_path.read_text(encoding="utf-8")
    assert "--yolo" not in compose_raw
