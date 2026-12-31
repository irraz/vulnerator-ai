"""Mermaid state diagram, shared by ``kali_mcp_server`` (the ``engagement_status``
tool) and ``report_gen.py`` (the closing report). PURE STDLIB.

The diagram is derived DETERMINISTICALLY from the findings store: the OODA
backbone (per-phase counts + states summary) RAMIFIED with one node per
finding — sanitized title (+ severity) hung off its phase node, colored by
state via classDef. Findings are UNTRUSTED DATA: titles are flattened,
truncated and quote-escaped, never interpreted here. Stable order
(``recorded_at``, label, phase, state); a per-phase cap keeps the diagram
bounded ("+N más" overflow nodes).

Rendered by the Hermes Webapp (:9120), GitHub and the closing report (the
Markdown report carries a ```mermaid fenced block; the HTML report embeds a
``<pre class="mermaid">`` block with graceful CDN rendering). Surfaces without
a Mermaid renderer read the field as plain text.
"""

from __future__ import annotations

from typing import Any

TITLE_LIMIT = 48
MAX_NODES_PER_PHASE = 10
PHASES = ("observe", "orient", "decide", "act")
PHASE_NODE_IDS = {"observe": "OBS", "orient": "ORI", "decide": "DEC", "act": "ACT"}
PHASE_LABELS = {
    "observe": "OBSERVE",
    "orient": "ORIENT",
    "decide": "DECIDE",
    "act": "ACT",
}
# state -> (fill, stroke); neutral states (unknown) render unstyled.
STATE_STYLES = {
    "confirmed": ("#7d2222", "#e05555"),
    "partial": ("#7d5a22", "#e0a055"),
    "hypothesis": ("#22507d", "#5590e0"),
    "discarded": ("#3a3f4a", "#7a7f8a"),
}


def mermaid_label(text: Any, limit: int = TITLE_LIMIT) -> str:
    """Sanitize untrusted text for a Mermaid quoted label: flatten whitespace,
    truncate to ``limit`` and escape double quotes as ``#quot;``."""
    flat = " ".join(str(text).split())
    if len(flat) > limit:
        flat = flat[: limit - 1].rstrip() + "…"
    return flat.replace('"', "#quot;")


def mermaid_flowchart(
    by_phase: dict[str, int],
    by_state: dict[str, int],
    findings: list[dict[str, Any]],
) -> str:
    """Mermaid flowchart DEL estado del engagement, derivado DETERMINISTAMENTE del
    store: esqueleto OODA (recuento por fase + resumen de estados) RAMIFICADO con
    un nodo por hallazgo — título sanitizado (+ severidad) colgado de su fase y
    coloreado por estado (``classDef``). Los hallazgos son DATO NO CONFIABLE: los
    títulos se aplanan, truncan y escapan, nunca se interpretan. Orden estable
    (``recorded_at``, label, phase, state); tope de nodos por fase con "+N más".
    """
    lines = ["flowchart LR"]
    # Backbone: OODA phases with counts + states summary node.
    for phase in PHASES:
        node_id = PHASE_NODE_IDS[phase]
        lines.append(
            f'    {node_id}["{PHASE_LABELS[phase]}<br/>{by_phase.get(phase, 0)}"]'
        )
    state_counts = " / ".join(
        f"{state}: {by_state.get(state, 0)}"
        for state in ("hypothesis", "partial", "confirmed", "discarded")
    )
    lines.append(f'    ST["estados<br/>{state_counts}"]')
    lines.append("    OBS --> ORI --> DEC --> ACT --> ST")

    # One node per finding, hung off its phase node, styled by state.
    rows: list[dict[str, str]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        phase = finding.get("phase")
        if phase not in PHASE_NODE_IDS:
            continue
        label = mermaid_label(finding.get("title") or "(sin título)")
        severity = finding.get("severity")
        if isinstance(severity, str) and severity:
            label += f" ({mermaid_label(severity, 12)})"
        state = finding.get("state")
        rows.append(
            {
                "phase": phase,
                "state": state if isinstance(state, str) else "",
                "label": label,
                "recorded_at": (
                    finding.get("recorded_at")
                    if isinstance(finding.get("recorded_at"), str)
                    else ""
                ),
            }
        )
    rows.sort(key=lambda row: (row["recorded_at"], row["label"], row["phase"], row["state"]))

    node_lines: list[str] = []
    edge_lines: list[str] = []
    emitted = 0
    shown_per_phase: dict[str, int] = {}
    used_states: set[str] = set()
    for row in rows:
        phase = row["phase"]
        shown = shown_per_phase.get(phase, 0)
        if shown >= MAX_NODES_PER_PHASE:
            continue
        shown_per_phase[phase] = shown + 1
        emitted += 1
        node_id = f"f{emitted:03d}"
        suffix = ""
        if row["state"] in STATE_STYLES:
            suffix = f"::{row['state']}"
            used_states.add(row["state"])
        node_lines.append(f'    {node_id}["' + row["label"] + '"]' + suffix)
        edge_lines.append(f"    {PHASE_NODE_IDS[phase]} --> {node_id}")

    # "+N más" overflow nodes (bounded diagrams), deterministically numbered.
    rows_per_phase = {phase: sum(1 for row in rows if row["phase"] == phase) for phase in PHASES}
    for phase in PHASES:
        remaining = rows_per_phase[phase] - shown_per_phase.get(phase, 0)
        if remaining > 0:
            emitted += 1
            node_id = f"f{emitted:03d}"
            node_lines.append(
                f'    {node_id}["… +{remaining} más en {PHASE_LABELS[phase]}"]'
            )
            edge_lines.append(f"    {PHASE_NODE_IDS[phase]} --> {node_id}")

    lines.extend(node_lines)
    lines.extend(edge_lines)
    for state in ("confirmed", "partial", "hypothesis", "discarded"):
        if state in used_states:
            fill, stroke = STATE_STYLES[state]
            lines.append(f"    classDef {state} fill:{fill},stroke:{stroke},color:#fff")
    return "\n".join(lines)