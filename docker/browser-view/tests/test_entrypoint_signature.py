"""Contract test: the browser-view entrypoint marks its traffic (VULNERATOR_SIGNATURE).

The Chromium launch lives in a shell script (docker/browser-view/entrypoint.sh), so the
identification contract is pinned the same way the skills are: as text clauses read from the
file. When VULNERATOR_SIGNATURE is set (non-empty) Chromium must run with
``--user-agent=<VULNERATOR_SIGNATURE>``; empty/unset must leave the default UA alone.
"""

from __future__ import annotations

from pathlib import Path

ENTRYPOINT = Path(__file__).resolve().parent.parent / "entrypoint.sh"

PHRASES = [
    'if [ -n "${VULNERATOR_SIGNATURE:-}" ]; then',
    "UA_ARGS=\"--user-agent=${VULNERATOR_SIGNATURE}\"",
    "$PROXY_ARGS $UA_ARGS",
]


def test_entrypoint_passes_signature_as_chromium_user_agent():
    body = ENTRYPOINT.read_text(encoding="utf-8")
    for phrase in PHRASES:
        assert phrase in body, f"entrypoint.sh lost the clause: {phrase!r}"


def test_entrypoint_ua_args_empty_by_default_disables():
    body = ENTRYPOINT.read_text(encoding="utf-8")
    assert 'UA_ARGS=""' in body, "UA_ARGS must default to empty (identification off)"
