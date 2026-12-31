"""Tests de COMPORTAMIENTO de la tool `engagement_status` (sin red, sin Docker).

``kali_mcp_server`` se importa con un STUB de FastMCP (mismo patrón que
``test_caido_server``): la función de agregación se ejecuta de verdad contra un store
de hallazgos temporal (``KALI_ARTIFACTS_DIR`` apunta a tmp). Se fija:
  - engagement vacío -> ``total=0``, agregados vacíos, ``last_finding`` None y el
    ``diagram_mermaid`` con ceros (no revienta);
  - store poblado -> agregados correctos por fase/estado/severidad/categoría y el
    ``last_finding`` correcto (el timestamp más reciente);
  - ``diagram_mermaid`` es determinista, es Mermaid válido (``flowchart LR``) y se
    deriva del store: esqueleto OODA + un nodo por hallazgo con el título SANEADO
    (aplanado, truncado, comillas escapadas; el engagement_id nunca entra) y el
    estado como color (classDef). Tope de nodos por fase con "+N más".
"""

from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path

import pytest

_PARENT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PARENT))

import finding_store  # noqa: E402


class _StubFastMCP:
    """FastMCP stand-in: ``@mcp.tool(...)``/``@mcp.tool()`` return the function as-is."""

    def __init__(self, *a, **k):
        self.tools = {}

    def tool(self, name=None, **k):
        def deco(fn):
            self.tools[name or fn.__name__] = fn
            return fn

        return deco

    def run(self, *a, **k):  # pragma: no cover - no se arranca el servidor
        raise AssertionError("el servidor no debe arrancar en tests")


@pytest.fixture()
def server(monkeypatch, tmp_path):
    """``kali_mcp_server`` importado con el SDK ``mcp`` sustituido por un stub, y el
    store de hallazgos apuntando a un directorio temporal."""
    monkeypatch.setenv("KALI_ARTIFACTS_DIR", str(tmp_path))
    fastmcp = types.ModuleType("mcp.server.fastmcp")
    fastmcp.FastMCP = _StubFastMCP
    for name, mod in (
        ("mcp", types.ModuleType("mcp")),
        ("mcp.server", types.ModuleType("mcp.server")),
        ("mcp.server.fastmcp", fastmcp),
    ):
        monkeypatch.setitem(sys.modules, name, mod)
    spec = importlib.util.spec_from_file_location(
        "_kali_mcp_server_under_test", _PARENT / "kali_mcp_server.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _record(server, engagement_id, **finding):
    """Graba un hallazgo válido en el store (pass-through de finding_store.append)."""
    return finding_store.append(engagement_id, finding)


def test_engagement_vacio_no_revienta(server):
    out = server.engagement_status("eng-vacio")
    assert out["status"] == "ok"
    assert out["engagement_id"] == "eng-vacio"
    assert out["total"] == 0
    assert out["by_phase"] == {}
    assert out["by_state"] == {}
    assert out["by_severity"] == {}
    assert out["by_category"] == {}
    assert out["last_finding"] is None
    # El diagrama existe SIEMPRE (con ceros): es parte del contrato de visibilidad.
    diagram = out["diagram_mermaid"]
    assert diagram.startswith("flowchart LR")
    assert "OBSERVE<br/>0" in diagram
    assert "hypothesis: 0" in diagram


def test_agregados_correctos_y_last_finding(server):
    eid = "eng-demo"
    _record(server, eid, title="Recon inicial", phase="observe", state="confirmed",
            severity="info", category="recon",
            evidence={"command": "nmap -sV 10.10.10.5", "output": "open 80/tcp http" * 2})
    _record(server, eid, title="Propuesta nuclei", phase="decide", state="hypothesis",
            category="task-proposal")
    _record(server, eid, title="SQLi confirmada", phase="act", state="confirmed",
            severity="high", category="sqli", target="10.10.10.5/login",
            evidence={"command": "sqlmap -u 'http://10.10.10.5/login' --batch",
                      "output": "sqlmap: vulnerable (boolean-based)" * 2})

    out = server.engagement_status(eid)
    assert out["total"] == 3
    assert out["by_phase"] == {"observe": 1, "decide": 1, "act": 1}
    assert out["by_state"] == {"confirmed": 2, "hypothesis": 1}
    assert out["by_severity"] == {"info": 1, "high": 1}
    assert out["by_category"] == {"recon": 1, "task-proposal": 1, "sqli": 1}
    last = out["last_finding"]
    assert last is not None
    assert last["title"] == "SQLi confirmada"
    assert last["phase"] == "act"
    assert last["state"] == "confirmed"


def test_diagram_mermaid_es_determinista_y_sanea_texto(server):
    eid = "eng-diagrama"
    _record(server, eid, title="Hallazgo con id'y y \"comillas\" y\nsalto_de_linea",
            phase="observe", state="hypothesis", category="recon")
    out = server.engagement_status(eid)
    diagram = out["diagram_mermaid"]
    # Determinista: dos llamadas producen el mismo string.
    assert server.engagement_status(eid)["diagram_mermaid"] == diagram
    # Mermaid válido + recuentos por fase.
    assert diagram.startswith("flowchart LR")
    assert "OBSERVE<br/>1" in diagram
    assert "ORIENT<br/>0" in diagram
    # El engagement_id NO entra (dato no confiable), pero el SÍ el título sanitizado:
    assert eid not in diagram
    assert "#quot;comillas#quot;" in diagram          # comillas escapadas
    assert "salto_de_linea" in diagram                 # whitespace aplanado
    label_line = next(ln for ln in diagram.splitlines() if "salto_de_linea" in ln)
    assert label_line.strip().startswith("f001[")      # el título va en UNA línea
    # Ramificación: un nodo por hallazgo colgado de su fase + classDef del estado.
    assert 'f001["' in diagram
    assert "OBS --> f001" in diagram
    assert "classDef hypothesis" in diagram


def test_diagram_trunca_titulos_largos(server):
    eid = "eng-truncado"
    _record(server, eid, title="X" * 200, phase="observe", state="partial",
            category="recon")
    diagram = server.engagement_status(eid)["diagram_mermaid"]
    assert "…" in diagram                              # truncado con ellipsis
    assert "X" * 200 not in diagram                    # el título completo NO entra
    assert "classDef partial" in diagram


def test_diagram_tope_por_fase(server):
    eid = "eng-tope"
    for i in range(12):
        _record(server, eid, title=f"F{i:02d}", phase="observe", state="partial",
                category="recon")
    diagram = server.engagement_status(eid)["diagram_mermaid"]
    assert "+2 más en OBSERVE" in diagram              # 12 hallazgos, tope 10
    assert "OBSERVE<br/>12" in diagram                 # el recuento sigue siendo exacto


def test_diagram_refleja_estados(server):
    eid = "eng-estados"
    _record(server, eid, title="F1", phase="observe", state="partial", category="recon")
    _record(server, eid, title="F2", phase="act", state="confirmed", category="sqli",
            evidence={"command": "curl http://x/a", "output": "200 OK con reflection"})
    _record(server, eid, title="F3", phase="act", state="confirmed", category="sqli",
            evidence={"command": "curl http://x/b", "output": "200 OK con reflection 2"})
    diagram = server.engagement_status(eid)["diagram_mermaid"]
    assert "confirmed: 2" in diagram
    assert "partial: 1" in diagram
    assert "hypothesis: 0" in diagram
    assert "discarded: 0" in diagram