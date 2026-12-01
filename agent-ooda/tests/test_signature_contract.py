"""Contract tests for the responsible-identification signature (VULNERATOR_SIGNATURE).

The signature is, like the phase skills, partly a CONTRACT written as skill markdown: the OODA
skills instruct the agent (prompt, not code) to mark every outbound probing command with the
engagement's own user-agent. These tests pin that contract verbatim — sections, the quotable
`$VULNERATOR_SIGNATURE` env reference, the per-tool flags and the "missing signature weakens
defender attribution" rationale — so a regression that drops the section or weakens a clause
still fails the suite. Empty value = disabled is also contractual.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

# Skills that MUST carry the Identification section, and the exact clauses pinned in each.
SKILLS: dict[str, dict] = {
    "pentest-ooda": {
        "version": "0.4.0",
        "phrases": [
            "## Identification (mark every outbound command)",
            "$VULNERATOR_SIGNATURE",
            "-A \"$VULNERATOR_SIGNATURE\"",
            "-H \"User-Agent: $VULNERATOR_SIGNATURE\"",
            "-U \"$VULNERATOR_SIGNATURE\"",
            "http.useragent=\"$VULNERATOR_SIGNATURE\"",
            "missing or randomized signature weakens defender attribution",
            "Empty = disabled",
            "evidence.command",
        ],
    },
    "web-pentest": {
        "version": "0.2.0",
        "phrases": [
            "## Identification (mark every outbound command)",
            "$VULNERATOR_SIGNATURE",
            "-A \"$VULNERATOR_SIGNATURE\"",
            "-H \"User-Agent: $VULNERATOR_SIGNATURE\"",
            "X-Vulnerator-Agent",
            "missing or randomized signature weakens",
            "Empty variable = identification disabled",
        ],
    },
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


def test_signature_skills_exist_with_version_bump(repo_root):
    for name, contract in SKILLS.items():
        path, frontmatter, _body = _load_skill(repo_root, name)
        assert path.is_file(), f"{name}: SKILL.md missing"
        assert frontmatter.get("name") == name
        assert frontmatter.get("version") == contract["version"], (
            f"{name}: Identification contract pinned at version {contract['version']}"
        )


def test_signature_sections_and_clauses_pinned_verbatim(repo_root):
    # EVERY clause below is contractual prose: pin each one, not a subset.
    for name, contract in SKILLS.items():
        _path, _fm, body = _load_skill(repo_root, name)
        for phrase in contract["phrases"]:
            assert phrase in body, f"{name}: Identification contract lost the clause: {phrase!r}"


def test_signature_sections_are_before_the_evidence_discipline(repo_root):
    # The guidance sits with the other command-shaping discipline, before the procedure body.
    for name in SKILLS:
        _path, _fm, body = _load_skill(repo_root, name)
        assert body.index("## Identification (mark every outbound command)") < body.index(
            "## Procedure (control loop)" if name == "pentest-ooda" else "## Phases"
        )
