"""Contract tests for the responsible-identification signature (fixed literal VulneratorAI).

The signature is, like the phase skills, partly a CONTRACT written as skill markdown: the OODA
skills instruct the agent (prompt, not code) to mark every outbound probing command with the
stack's own user-agent. These tests pin that contract verbatim — section, command examples with
the fixed literal, and the rationale — so a regression that drops the section or weakens a clause
still fails the suite. The literal is IDENTITY, not configuration: not configurable by design,
stable across releases so defender rules stay durable.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

WEB_PENTEST = "web-pentest"
ORCHESTRATOR = "ooda-orchestrator"

# Skills that MUST carry the Identification section, and the exact clauses pinned in each.
SKILL_CLAUSES: dict[str, list[str]] = {
    WEB_PENTEST: [
        "## Identification (mark every outbound command)",
        "IDENTITY, not configuration",
        "-A VulneratorAI",
        "--user-agent=VulneratorAI",
        '-H "User-Agent: VulneratorAI"',
        "http.useragent=VulneratorAI",
        "missing or randomized signature weakens",
        "evidence.command",
    ],
    ORCHESTRATOR: [
        "## Identification (mark every outbound command)",
        "IDENTITY, not configuration",
        "-A VulneratorAI",
        "--user-agent=VulneratorAI",
        '-H "User-Agent: VulneratorAI"',
        "http.useragent=VulneratorAI",
        "missing or randomized signature weakens",
        "evidence.command",
    ],
}


def _skill_path(repo_root: Path, name: str) -> Path:
    return repo_root / "agent-ooda" / "skills" / name / "SKILL.md"


def _load_skill(repo_root: Path, name: str) -> tuple[Path, dict, str]:
    path = _skill_path(repo_root, name)
    raw = path.read_text(encoding="utf-8")
    match = re.match(r"\A---\n(.*?)\n---\n(.*)\Z", raw, re.DOTALL)
    assert match, f"{name}: SKILL.md must start with a --- frontmatter block"
    frontmatter = yaml.safe_load(match.group(1))
    return path, frontmatter, match.group(2)


def test_signature_skill_versions_stay_pinned(repo_root):
    _, fm_web, _ = _load_skill(repo_root, WEB_PENTEST)
    assert fm_web["name"] == WEB_PENTEST and fm_web["version"] == "0.2.0"
    _, fm_orch, _ = _load_skill(repo_root, ORCHESTRATOR)
    assert fm_orch["name"] == ORCHESTRATOR and fm_orch["version"] == "0.4.0"
    # ooda-loop (UNIFIED topology) version stays pinned too.
    _, fm_loop, _ = _load_skill(repo_root, "ooda-loop")
    assert fm_loop["name"] == "ooda-loop" and fm_loop["version"] == "0.1.0"


def test_signature_sections_and_clauses_pinned_verbatim(repo_root):
    # EVERY clause below is contractual prose: pin each one, not a subset.
    for name, clauses in SKILL_CLAUSES.items():
        _path, _fm, body = _load_skill(repo_root, name)
        for phrase in clauses:
            assert phrase in body, f"{name}: Identification contract lost the clause: {phrase!r}"


def test_signature_sections_precede_the_procedure(repo_root):
    # The guidance sits with the other command-shaping discipline, before the procedure body.
    for name, next_section in (
        (WEB_PENTEST, "## Phases"),
        (ORCHESTRATOR, "## The cycle"),
    ):
        _path, _fm, body = _load_skill(repo_root, name)
        assert body.index("## Identification (mark every outbound command)") < body.index(
            next_section
        )


def test_identity_literal_is_consistent_across_the_stack(repo_root):
    # docker/kali/signature.py is the SINGLE source of truth for the literal; the browser
    # entrypoint (shell, it cannot import the module) must carry the SAME fixed literal.
    sig_text = (repo_root / "docker" / "kali" / "signature.py").read_text(encoding="utf-8")
    match = re.search(r'SIGNATURE\s*=\s*"([^"]+)"', sig_text)
    assert match, "signature.py must define SIGNATURE as a plain string literal"
    assert match.group(1) == "VulneratorAI"
    entry_text = (repo_root / "docker" / "browser-view" / "entrypoint.sh").read_text(
        encoding="utf-8"
    )
    assert f"--user-agent={match.group(1)}" in entry_text, (
        "the visible browser must identify itself with the SAME fixed literal"
    )


def test_no_environment_variable_remains_for_the_signature(repo_root):
    # The literal is not configurable: no env var, no .env example entry, no compose override.
    for rel in ("docker-compose.yml", ".env.example", "docker/kali/Dockerfile"):
        text = (repo_root / rel).read_text(encoding="utf-8")
        assert "VULNERATOR_SIGNATURE" not in text, f"{rel} must not carry the env var"
