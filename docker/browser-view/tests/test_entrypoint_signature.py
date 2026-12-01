"""Contract test: the visible browser ALWAYS identifies itself as the stack's fixed signature.

The Chromium launch lives in a shell script (docker/browser-view/entrypoint.sh), so the
identification contract is pinned the same way the skills are: as text clauses read from the
file. The user-agent is the FIXED literal `VulneratorAI` (matching docker/kali/signature.py's
``SIGNATURE`` — a cross-file consistency test in agent-ooda/tests pins both together). It is
unconditional: identity, not configuration.
"""

from __future__ import annotations

from pathlib import Path

ENTRYPOINT = Path(__file__).resolve().parent.parent / "entrypoint.sh"


def test_entrypoint_launches_chromium_with_the_fixed_identity_user_agent():
    body = ENTRYPOINT.read_text(encoding="utf-8")
    # Unconditional flag line in the actual chromium launch command:
    assert "\n  --user-agent=VulneratorAI \\\n" in body


def test_entrypoint_has_no_environment_gate_left():
    # The configurable plumbing was removed on purpose: no env guard may remain.
    body = ENTRYPOINT.read_text(encoding="utf-8")
    assert "VULNERATOR_SIGNATURE" not in body
    assert "UA_ARGS" not in body
