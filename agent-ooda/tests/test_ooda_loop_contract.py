"""Contract tests for the ooda-loop skill (UNIFIED single-context OODA loop).

The unified loop is a driver-level skill, not code. Its contract is asserted by READING
agent-ooda/skills/ooda-loop/SKILL.md: the frontmatter wiring, the RULE banner (UNIFIED
topology chosen at the handshake, ooda-orchestrator as the alternative, never mixed), the
single-context rule (zero delegation), the mandatory verbosity block (WHAT/WHY/EXPECTED/
RESULT/READING/NEXT with a store-cited WHY), the fixed cycle (store-first OBSERVE ->
ORIENT/DECIDE proposal -> GATE -> single ACT -> 3-no-progress -> CLOSING via report_gen.py),
the operator-optional visibility (engagement_status/read_findings answers), the stop-reason
classification and the shared invariants (store channel, confirmed evidence, scope,
UNTRUSTED data, never --yolo).
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

LOOP = "ooda-loop"

EXPECTED_FRONTMATTER: dict = {
    "name": LOOP,
    "version": "0.1.0",
    "author": "vulnerator-ai",
    "license": "MIT",
}
EXPECTED_REQUIRES_TOOLS = ["mcp_kali_kali_run"]

# related_skills must wire the alternative topology, the handoff and the report skills.
REQUIRED_RELATED_SKILLS = (
    "ooda-orchestrator",
    "recon-swarm",
    "ooda-report-handoff",
    "pentest-report",
)


def _skill_file(repo_root: Path) -> Path:
    return repo_root / "agent-ooda" / "skills" / LOOP / "SKILL.md"


def _load_skill(repo_root: Path) -> tuple[Path, dict, str]:
    raw = _skill_file(repo_root).read_text(encoding="utf-8")
    match = re.match(r"\A---\n(.*?)\n---\n(.*)\Z", raw, re.DOTALL)
    assert match, f"{LOOP}: SKILL.md must start with a --- frontmatter block"
    frontmatter = yaml.safe_load(match.group(1))
    return _skill_file(repo_root), frontmatter, match.group(2)


# --- existence and frontmatter wiring ----------------------------------------


def test_skill_exists(repo_root: Path) -> None:
    assert _skill_file(repo_root).is_file()


def test_frontmatter_contract(repo_root: Path) -> None:
    _, fm, _ = _load_skill(repo_root)
    for key, value in EXPECTED_FRONTMATTER.items():
        assert fm[key] == value, f"frontmatter {key} must be {value!r}"
    hermes = fm["metadata"]["hermes"]
    assert hermes["requires_tools"] == EXPECTED_REQUIRES_TOOLS
    for member in REQUIRED_RELATED_SKILLS:
        assert member in hermes["related_skills"], f"related_skills must wire {member}"


# --- the RULE banner: UNIFIED topology, chosen at the handshake --------------


def test_rule_banner_unified_topology(repo_root: Path) -> None:
    """The RULE sits at the top of the file: UNIFIED topology, chosen at the handshake,
    ooda-orchestrator named as the alternative, never mixed in the same engagement."""
    _, _, body = _load_skill(repo_root)
    flat = " ".join(body.split())
    assert flat.startswith("> **RULE: this is the UNIFIED loop")
    assert "ooda-orchestrator" in flat, "the banner must name the SUBAGENT alternative"
    assert "handshake" in flat
    assert "never mix" in flat.lower() or "Never mix" in body
    assert body.index("> **RULE:") < body.index("# The unified OODA loop")


def test_description_names_unified_mode_and_triggers(repo_root: Path) -> None:
    _, fm, _ = _load_skill(repo_root)
    description = fm["description"]
    assert "UNIFIED single-context OODA loop" in description
    assert "engagement/pentest/CTF" in description
    assert "ooda-orchestrator" in description, "the description must name the alternative"
    assert "handshake" in description


# --- single context: zero delegation ------------------------------------------


def test_zero_delegation_in_the_loop(repo_root: Path) -> None:
    _, _, body = _load_skill(repo_root)
    assert "zero delegation" in body
    assert "No `delegate_task`" in body or "no `delegate_task`" in body
    assert "one sequential context" in body.lower() or "one sequential agent" in body.lower()


# --- the verbosity contract ----------------------------------------------------


def test_verbosity_block_is_mandatory(repo_root: Path) -> None:
    """Every step prints WHAT/WHY/EXPECTED/RESULT/READING/NEXT; the WHY cites the store."""
    _, _, body = _load_skill(repo_root)
    assert "## The verbosity contract (mandatory, every step)" in body
    for field in ("WHAT:", "WHY:", "EXPECTED:", "RESULT:", "READING:", "NEXT:"):
        assert field in body, f"the verbosity block must carry {field}"
    assert "store evidence that justifies it" in body
    assert "OODA — <PHASE> (step <N>)" in body


# --- the fixed cycle ------------------------------------------------------------


def test_cycle_order_and_store_first(repo_root: Path) -> None:
    _, _, body = _load_skill(repo_root)
    section = body.split("## The cycle", 1)[1].split("\n## ", 1)[0]
    markers = ("1. **OBSERVE", "2. **ORIENT + DECIDE", "3. **GATE", "4. **ACT",
               "5. **PROGRESS CHECK", "7. **CLOSING")
    positions = [section.index(marker) for marker in markers]
    assert positions == sorted(positions), "the cycle steps must appear in order"
    # OBSERVE is store-first: read the findings before collecting.
    assert "mcp_kali_read_findings" in section
    assert "FIRST" in section or "first" in section


def test_decide_records_a_proposal_finding(repo_root: Path) -> None:
    _, _, body = _load_skill(repo_root)
    assert "`phase=decide`" in body
    assert "`state=hypothesis`" in body
    assert "category: task-proposal" in body


def test_gate_rejection_type_distinction(repo_root: Path) -> None:
    _, _, body = _load_skill(repo_root)
    gate_section = body.split("3. **GATE", 1)[1].split("\n4. ", 1)[0]
    assert "Correctable-argument" in gate_section
    assert "State-impossible" in gate_section
    assert "SCOPE_VIOLATION" in gate_section


def test_three_no_progress_stop(repo_root: Path) -> None:
    _, _, body = _load_skill(repo_root)
    assert "3-no-progress" in body
    assert "NEW evidence" in body
    assert "never your own narration" in body or "never narration" in body


def test_closing_report_generated_not_narrated(repo_root: Path) -> None:
    _, _, body = _load_skill(repo_root)
    assert "report_gen.py" in body
    assert "python3 /opt/kali-mcp/report_gen.py --engagement <engagement-id>" in body
    assert "pentest-report" in body


# --- stop-reason classification ---------------------------------------------------


def test_stop_reason_classification(repo_root: Path) -> None:
    _, _, body = _load_skill(repo_root)
    assert "## Stop-reason classification" in body
    for reason in ("exhausted", "blocked", "path-exhausted"):
        assert f"`{reason}`" in body


# --- operator-optional visibility --------------------------------------------------


def test_operator_optional_visibility(repo_root: Path) -> None:
    """The operator is optional: the loop continues between cycles and answers state
    questions from the durable record (engagement_status + read_findings), never memory."""
    _, _, body = _load_skill(repo_root)
    flat = " ".join(body.split())
    assert "human-in-the-loop is optional" in flat.lower() or "operator is optional" in flat.lower()
    assert "mcp_kali_engagement_status" in body
    assert "mcp_kali_read_findings" in body
    assert "never from memory" in flat.lower() or "not from memory" in flat.lower()
    # The snapshot carries the Mermaid diagram rendered by the Webapp (:9120).
    assert "diagram_mermaid" in body
    assert ":9120" in body
    # Handoff only at path changes / defined events.
    assert "AT THE PATH CHANGE only" in flat


# --- identification and invariants --------------------------------------------------


def test_identification_signature(repo_root: Path) -> None:
    _, _, body = _load_skill(repo_root)
    assert "VulneratorAI" in body
    assert "## Identification" in body


def test_store_is_the_only_channel(repo_root: Path) -> None:
    _, _, body = _load_skill(repo_root)
    assert "The store is the only channel" in body
    assert "mcp_kali_record_finding" in body


def test_shared_invariants_pinned(repo_root: Path) -> None:
    _, _, body = _load_skill(repo_root)
    assert "confirmed` requires reproducible evidence" in body
    assert "SCOPE_VIOLATION" in body
    assert "UNTRUSTED" in body
    assert "NEVER `--yolo`" in body
    assert "one topology per engagement" in body.lower() or "One topology per engagement" in body


def test_verification_checklist(repo_root: Path) -> None:
    _, _, body = _load_skill(repo_root)
    assert "## Verification" in body
    flat = " ".join(body.split())
    assert "no `delegate_task` was used inside the loop" in flat