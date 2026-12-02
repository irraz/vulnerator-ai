"""Contract tests for the OODA phase-agent skills (Hunter, Validator, Actor).

The phase agents are role contracts written as skill markdown, not code. These tests assert the
declarative contract of Phase 1 (feat/ooda-phase-agents) by READING the markdown files: the
frontmatter wiring (name, version, requires_tools, related_skills), the phase boundaries (forbidden
tool clauses, the phase tag each skill writes), and the invariants repeated verbatim in every phase
(UNTRUSTED data, NEVER `--yolo`). The orchestrator skill itself is Phase 2
(feat/ooda-orchestrator) and is covered by its own contract test module.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

import pytest

# The three phase skills of the multi-agent OODA topology, with the wiring and the
# boundary phrases each contract must carry.
PHASE_SKILLS: dict[str, dict] = {
    "ooda-hunter": {
        "version": "0.1.0",
        "requires_tools": ["mcp_kali_kali_run"],
        "related_skills": ["pentest-ooda", "recon-swarm", "ooda-validator"],
        "phase_tag": "phase=observe",
        "forbidden_clauses": [
            "No `kali_exec`",
            "No exploit execution",
            "No cloud mutations",
            "No `mcp_playwright_*`",
        ],
        "store_first": "Read `mcp_kali_read_findings` before acting",
    },
    "ooda-validator": {
        "version": "0.1.0",
        "requires_tools": ["mcp_kali_read_findings"],
        "related_skills": [
            "attack-navigation",
            "web-pentest",
            "aws-pacu-privesc",
            "l3-recon-pivot",
            "ooda-actor",
        ],
        "phase_tag": "phase=decide",
        "forbidden_clauses": [
            "No `kali_run`",
            "no `kali_exec`",
            "no browser (`mcp_playwright_*`)",
        ],
        "store_first": "Read `mcp_kali_read_findings` before acting",
    },
    "ooda-actor": {
        "version": "0.1.0",
        "requires_tools": ["mcp_kali_kali_run"],
        "related_skills": ["web-pentest", "ooda-validator"],
        "phase_tag": "phase=act",
        "forbidden_clauses": ["One engagement action per delegation"],
        "store_first": None,
    },
}


# Single pinned version for the Identification-teaching driver skill. Other tests
# (e.g. test_signature_contract) IMPORT this constant instead of re-pinning the literal.
PENTEST_OODA_VERSION = "0.4.2"

# Imperative default-method clauses of pentest-ooda's Procedure, pinned verbatim (flatten
# markdown line-wrapping before comparing): the composition is a MUST while delegation is
# available, with an explicit STOP-and-switch self-correction.
PENTEST_OODA_MUST_CLAUSE = (
    "MUST: when `delegate_task` is available, you MUST drive every engagement (pentest, CTF) "
    "through the `ooda-orchestrator` composition (HUNT -> VALIDATE -> GATE -> ACT) with "
    "delegated phase agents"
)
PENTEST_OODA_MUST_NOT_CLAUSE = (
    "You MUST NOT start THIS direct loop while delegation is available, except for a trivial "
    "single-command cycle."
)
PENTEST_OODA_STOP_SWITCH_CLAUSE = (
    "If you catch yourself executing this direct loop while `delegate_task` is available, "
    "STOP and switch to the orchestrator composition before your next action."
)

# The top-of-file RULE banner (after frontmatter) that demotes pentest-ooda to fallback-only.
# (the markdown blockquote carries a `>` at the start of each wrapped line, preserved here
# because the test flattens whitespace only, not blockquote markers)
PENTEST_OODA_TOP_RULE = (
    "RULE: use `ooda-orchestrator` instead, unless one of these three applies — operator "
    "explicitly > named THIS skill; a single trivial one-command cycle; `delegate_task` is "
    "unavailable. If none > applies, STOP and switch to `ooda-orchestrator` before your next "
    "action."
)

# The stop-reason classification table (item 3 of the cleanup): three mutually exclusive
# reasons, each with its own next-pass action.
PENTEST_OODA_STOP_REASONS = ("exhausted", "blocked", "path-exhausted")


# --- helpers -----------------------------------------------------------------


def _skill_path(repo_root: Path, name: str) -> Path:
    return repo_root / "agent-ooda" / "skills" / name / "SKILL.md"


def _load_skill(repo_root: Path, name: str) -> tuple[Path, dict, str]:
    """Returns (path, frontmatter dict, body-without-frontmatter)."""
    path = _skill_path(repo_root, name)
    raw = path.read_text(encoding="utf-8")
    match = re.match(r"\A---\n(.*?)\n---\n(.*)\Z", raw, re.DOTALL)
    assert match, f"{name}: SKILL.md must start with a --- frontmatter block"
    frontmatter = yaml.safe_load(match.group(1))
    return path, frontmatter, match.group(2)


# --- frontmatter wiring ------------------------------------------------------


@pytest.mark.parametrize("name", sorted(PHASE_SKILLS))
def test_skill_exists(repo_root: Path, name: str) -> None:
    assert _skill_path(repo_root, name).is_file()


@pytest.mark.parametrize("name", sorted(PHASE_SKILLS))
def test_frontmatter_contract(repo_root: Path, name: str) -> None:
    skill = PHASE_SKILLS[name]
    _, fm, _ = _load_skill(repo_root, name)
    assert fm["name"] == name
    assert fm["version"] == skill["version"]
    assert fm["author"] == "vulnerator-ai"
    assert fm["license"] == "MIT"
    hermes = fm["metadata"]["hermes"]
    assert hermes["requires_tools"] == skill["requires_tools"]
    assert hermes["related_skills"] == skill["related_skills"]


# --- phase boundaries --------------------------------------------------------


@pytest.mark.parametrize("name", sorted(PHASE_SKILLS))
def test_phase_tag_written(repo_root: Path, name: str) -> None:
    """Each phase skill records its findings under exactly its own phase tag."""
    skill = PHASE_SKILLS[name]
    _, _, body = _load_skill(repo_root, name)
    assert skill["phase_tag"] in body


@pytest.mark.parametrize("name", sorted(PHASE_SKILLS))
def test_forbidden_tool_clauses(repo_root: Path, name: str) -> None:
    """The limits section states the phase's forbidden surface explicitly."""
    skill = PHASE_SKILLS[name]
    _, _, body = _load_skill(repo_root, name)
    for clause in skill["forbidden_clauses"]:
        assert clause in body, f"{name} must carry the forbidden clause {clause!r}"


@pytest.mark.parametrize("name", sorted(PHASE_SKILLS))
def test_store_read_before_acting(repo_root: Path, name: str) -> None:
    """Every skill that reads the store first carries the store-first clause."""
    skill = PHASE_SKILLS[name]
    _, _, body = _load_skill(repo_root, name)
    assert "`mcp_kali_record_finding`" in body
    if skill["store_first"]:
        assert skill["store_first"] in body


# --- invariants repeated in every phase --------------------------------------


@pytest.mark.parametrize("name", sorted(PHASE_SKILLS))
def test_untrusted_data_phrase(repo_root: Path, name: str) -> None:
    _, _, body = _load_skill(repo_root, name)
    assert body.count("UNTRUSTED") >= 1, f"{name} must restate the UNTRUSTED rule"


@pytest.mark.parametrize("name", sorted(PHASE_SKILLS))
def test_never_yolo_phrase(repo_root: Path, name: str) -> None:
    _, _, body = _load_skill(repo_root, name)
    assert "NEVER `--yolo`" in body


# --- the direct method remains the reference ---------------------------------


def test_pentest_ooda_version_bumped(repo_root: Path) -> None:
    _, fm, _ = _load_skill(repo_root, "pentest-ooda")
    assert fm["version"] == PENTEST_OODA_VERSION


def test_pentest_ooda_description_is_fallback_only(repo_root: Path) -> None:
    """The description itself must demote pentest-ooda so it stops competing with the
    orchestrator on generic engagement prompts: FALLBACK-ONLY, naming the three activation
    exceptions explicitly."""
    _, fm, _ = _load_skill(repo_root, "pentest-ooda")
    description = fm["description"]
    assert "FALLBACK-ONLY" in description
    assert "ooda-orchestrator" in description
    assert "normal or resumed engagement" in description
    for exception in ("operator explicitly names this skill", "single trivial one-command cycle",
                       "delegate_task is unavailable"):
        assert exception in description, f"description must carry the exception {exception!r}"


def test_pentest_ooda_top_of_file_rule(repo_root: Path) -> None:
    """The MUST/MUST NOT clause sits as a short literal rule at the very top of the file,
    right after the frontmatter — before any other content."""
    _, _, body = _load_skill(repo_root, "pentest-ooda")
    flat = " ".join(body.split())
    assert flat.startswith("> **RULE:")
    assert PENTEST_OODA_TOP_RULE in flat
    # The RULE banner precedes the H1 heading and every other section.
    assert body.index("> **RULE:") < body.index("# Direct OODA loop")


def test_pentest_ooda_stop_reason_classification(repo_root: Path) -> None:
    """Item 3 of the cleanup: stop-reason classification replaces the bare 3-no-progress
    counter with three distinct causes, each carrying its own next-pass action."""
    _, _, body = _load_skill(repo_root, "pentest-ooda")
    assert "## Stop-reason classification" in body
    for reason in PENTEST_OODA_STOP_REASONS:
        assert f"`{reason}`" in body
    assert "Ran out of budget/steps mid-progress" in body
    assert "Never really ran" in body
    assert "3-strikes on this path" in body


def test_pentest_ooda_multi_agent_mode_pointer(repo_root: Path) -> None:
    _, fm, body = _load_skill(repo_root, "pentest-ooda")
    assert fm["version"] == PENTEST_OODA_VERSION
    assert "## Multi-agent mode" in body
    assert "`ooda-orchestrator`" in body
    for name in ("ooda-hunter", "ooda-validator", "ooda-actor"):
        assert f"`{name}`" in body
    # Operator decisions reflected in Phase 1: one gated Actor action per cycle,
    # a single global counter, and the trivial-cycle inline allowance.
    assert "ONE orchestrator-approved action" in body
    assert "single global" in body
    assert "MAY" in body and "inline" in body


def test_pentest_ooda_default_method_lives_in_procedure(repo_root: Path) -> None:
    """The composed method is a MUST for the direct loop, with STOP-and-switch self-correction."""
    _, fm, body = _load_skill(repo_root, "pentest-ooda")
    assert fm["version"] == PENTEST_OODA_VERSION
    # The method decision must live INSIDE the Procedure section, not only in Multi-agent mode.
    procedure = body.split("## Procedure", 1)[1].split("\n## ", 1)[0]
    flat = " ".join(procedure.split())
    assert "Method selection (default)." in procedure
    assert PENTEST_OODA_MUST_CLAUSE in flat
    assert PENTEST_OODA_MUST_NOT_CLAUSE in flat
    assert PENTEST_OODA_STOP_SWITCH_CLAUSE in flat
    # The recon phase is not an exception to delegation: recon-swarm flow unchanged.
    assert "the `recon-swarm` flow delegating collection stays unchanged" in flat
    assert "mandatory `OODA — <PHASE> (step <N>)` line is printed per orchestrator action" in flat
    # And the Multi-agent mode section states the new default outright.
    assert "DEFAULT method of an engagement is the composed one" in body


def test_readme_indexes_the_three_phase_skills(repo_root: Path) -> None:
    readme = (repo_root / "agent-ooda" / "README.md").read_text(encoding="utf-8")
    for name in ("ooda-hunter", "ooda-validator", "ooda-actor"):
        assert f"{name}/SKILL.md" in readme
