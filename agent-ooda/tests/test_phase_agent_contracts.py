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
        "related_skills": ["ooda-orchestrator", "recon-swarm", "ooda-validator"],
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


# The stop-reason classification table (folded into ooda-orchestrator now that pentest-ooda is
# disabled): three mutually exclusive reasons, each with its own next-pass action.
ORCHESTRATOR_STOP_REASONS = ("exhausted", "blocked", "path-exhausted")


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


# --- pentest-ooda disabled; its stop-reason table now lives in ooda-orchestrator -------


def test_pentest_ooda_removed(repo_root: Path) -> None:
    """pentest-ooda is disabled by removing its directory entirely (the mechanism Hermes's own
    _skills_prompt() respects: only skills discoverable on disk reach the Level-0 index)."""
    assert not (repo_root / "agent-ooda" / "skills" / "pentest-ooda").exists()


def test_orchestrator_stop_reason_classification(repo_root: Path) -> None:
    """The stop-reason classification (folded in from the former pentest-ooda) replaces the
    bare 3-no-progress counter with three distinct causes, each carrying its own next-pass
    action, now owned by ooda-orchestrator since it is the only engagement-loop skill."""
    _, _, body = _load_skill(repo_root, "ooda-orchestrator")
    assert "## Stop-reason classification" in body
    for reason in ORCHESTRATOR_STOP_REASONS:
        assert f"`{reason}`" in body
    assert "Ran out of budget/steps mid-progress" in body
    assert "Never really ran" in body
    assert "3-strikes on this path" in body


def test_readme_indexes_the_three_phase_skills(repo_root: Path) -> None:
    readme = (repo_root / "agent-ooda" / "README.md").read_text(encoding="utf-8")
    for name in ("ooda-hunter", "ooda-validator", "ooda-actor"):
        assert f"{name}/SKILL.md" in readme
