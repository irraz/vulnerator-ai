"""Tests stdlib-only del fingerprinting web por cruce (`webtech_scan.py`).

They exercise the pure PARSERS and CROSS-CHECK against SYNTHETIC fixtures (example.com) with the
forma real de cada herramienta: whatweb (``--log-json``), webanalyze (``-output json``) y
wpscan (``--format json``, tanto "no es WordPress" como WordPress detectado). Fijan que:
  - ``parse_whatweb`` extrae plugins+versiones del array ``--log-json``;
  - ``parse_webanalyze`` extracts app_name/version/categories from ``-output json``;
  - ``parse_wpscan`` distingue "no es WordPress" (``scan_aborted``) de WP detectado
    (core+plugins+theme with version) and normalizes to ``techs``;
  - ``cross_reference`` fusiona por nombre, agrega versiones por fuente, y marca
    ``version_conflict`` cuando dos fuentes discrepan y acuerdo cuando coinciden;
  - ``run_webtech`` fails closed on invalid URL and skips (does not fake) a tool
    ausente.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import webtech_scan as wt  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


# --------------------------------------------------------------- parsers


def test_parse_whatweb_fixture():
    techs = wt.parse_whatweb(_read("whatweb_example.json"))
    names = {t["name"] for t in techs}
    assert "HTTPServer" in names and "MetaGenerator" in names
    assert all(t["source"] == "whatweb" for t in techs)
    # The fixture has versioned plugins (jQuery/PHP): their version is extracted.
    by_name = {t["name"]: t["version"] for t in techs}
    assert by_name.get("jQuery") == "3.6.0"


def test_parse_whatweb_versiones():
    raw = '[{"plugins": {"jQuery": {"version": ["3.4.1"]}, "PHP": {"version": ["8.1.2"]}, "HTML5": {}}}]'
    techs = {t["name"]: t["version"] for t in wt.parse_whatweb(raw)}
    assert techs["jQuery"] == "3.4.1"
    assert techs["PHP"] == "8.1.2"
    assert techs["HTML5"] == ""  # no version but present


def test_parse_whatweb_json_roto():
    assert wt.parse_whatweb("no json") == []
    assert wt.parse_whatweb("") == []


def test_parse_webanalyze_fixture():
    techs = wt.parse_webanalyze(_read("webanalyze_example.json"))
    names = {t["name"] for t in techs}
    assert "WordPress" in names
    assert all(t["source"] == "webanalyze" for t in techs)
    # Categories are preserved (WordPress -> CMS) and the version is extracted.
    wp = next(t for t in techs if t["name"] == "WordPress")
    assert wp["version"] == "6.4.8"
    assert any("CMS" in c for c in wp.get("categories", []))


def test_parse_wpscan_no_es_wordpress_fixture():
    res = wt.parse_wpscan(_read("wpscan_not_wordpress.json"))
    assert res["is_wordpress"] is False
    assert (
        "WordPress" in res["aborted_reason"] or "does not seem" in res["aborted_reason"]
    )
    assert res["techs"] == []


def test_parse_wpscan_wordpress_detectado():
    res = wt.parse_wpscan(_read("wpscan_wordpress.json"))
    assert res["is_wordpress"] is True
    assert res["wp_version"] == "6.4.8"
    assert "twentytwentyfour" in res["theme"]
    slugs = {p["slug"] for p in res["plugins"]}
    assert {"contact-form-7", "revslider", "wordpress-seo"}.issubset(slugs)
    # normaliza core+plugins+tema a techs con prefijo plugin:/theme:
    tech_names = {t["name"] for t in res["techs"]}
    assert "WordPress" in tech_names
    assert "plugin:contact-form-7" in tech_names
    cf7 = next(t for t in res["techs"] if t["name"] == "plugin:contact-form-7")
    assert cf7["version"] == "5.9.3"


# --------------------------------------------------------------- cruce de versiones


def test_cross_reference_acuerdo():
    # Two sources see jQuery with the SAME version: no conflict, best = that version.
    a = [{"name": "jQuery", "version": "3.4.1", "source": "whatweb"}]
    b = [{"name": "jquery", "version": "3.4.1", "source": "webanalyze"}]
    out = wt.cross_reference(a, b)
    jq = next(t for t in out["technologies"] if t["name"].lower() == "jquery")
    assert jq["version_conflict"] is False
    assert jq["best_version"] == "3.4.1"
    assert set(jq["sources"]) == {"whatweb", "webanalyze"}
    assert out["conflicts"] == []


def test_cross_reference_conflicto():
    # Two sources disagree on jQuery's version: a conflict is flagged and both are listed.
    a = [{"name": "jQuery", "version": "3.4.1", "source": "whatweb"}]
    b = [{"name": "jQuery", "version": "3.5.0", "source": "webanalyze"}]
    out = wt.cross_reference(a, b)
    jq = next(t for t in out["technologies"] if t["name"].lower() == "jquery")
    assert jq["version_conflict"] is True
    assert set(out["conflicts"][0]["versions"]) == {"3.4.1", "3.5.0"}


def test_cross_reference_orden_por_num_fuentes():
    # The tech seen by more sources comes first.
    a = [{"name": "WordPress", "version": "6.4.8", "source": "whatweb"}]
    b = [{"name": "WordPress", "version": "6.4.8", "source": "wpscan"}]
    c = [{"name": "Nginx", "version": "1.25.3", "source": "whatweb"}]
    out = wt.cross_reference(a, b, c)
    assert out["technologies"][0]["name"] == "WordPress"  # 2 fuentes > 1


def test_cross_reference_tres_fuentes():
    ww = wt.parse_whatweb(_read("whatweb_example.json"))
    wa = wt.parse_webanalyze(_read("webanalyze_example.json"))
    wp = wt.parse_wpscan(_read("wpscan_not_wordpress.json"))["techs"]
    out = wt.cross_reference(ww, wa, wp)
    assert "whatweb" in out["sources"] and "webanalyze" in out["sources"]
    assert len(out["technologies"]) > 0
    # whatweb and webanalyze share the name "jQuery" with the same version -> merged
    # en una sola entrada vista por dos fuentes, sin conflicto.
    jq = next(t for t in out["technologies"] if t["name"].lower() == "jquery")
    assert set(jq["sources"]) == {"whatweb", "webanalyze"}
    assert jq["version_conflict"] is False
    assert jq["best_version"] == "3.6.0"


# --------------------------------------------------------------- orquestador


def test_run_webtech_url_invalida():
    out = wt.run_webtech("")
    assert out["status"] == "failed"


def test_run_webtech_sin_binarios(monkeypatch):
    # If no tool is available, it fails clearly (no faking).
    monkeypatch.setattr(wt, "_which", lambda b: None)
    out = wt.run_webtech("https://example.com")
    assert out["status"] == "failed"
    assert set(out["skipped"]) >= {"whatweb", "webanalyze"}


def test_run_webtech_normaliza_url(monkeypatch):
    # Sin esquema -> se asume https; con ninguna tool disponible seguimos validando la URL.
    monkeypatch.setattr(wt, "_which", lambda b: None)
    out = wt.run_webtech("example.com")
    assert out["url"] == "https://example.com"


# --------------------------------------------------------------- identification (UA)


def _run_webtech_capturing(monkeypatch, signature):
    """Runs ``run_webtech`` with every binary present, capturing the argv of each _run call.

    The fake ``_run`` also creates the JSON output files (whatweb/wpscan write to a path) so
    the parse step does not record a spurious error.
    """
    captured: list[list[str]] = []
    monkeypatch.setattr(wt, "_which", lambda b: "/usr/bin/" + b)
    monkeypatch.setenv("VULNERATOR_SIGNATURE", signature)

    def fake_run(cmd, timeout):
        captured.append(list(cmd))
        for arg in cmd:
            # whatweb writes to --log-json=PATH; wpscan takes the bare path after -o.
            path = arg.split("=", 1)[1] if str(arg).startswith("--log-json=") else arg
            if isinstance(path, str) and path.endswith(".json"):
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("[]")
        return 0, "[]", ""

    monkeypatch.setattr(wt, "_run", fake_run)
    out = wt.run_webtech("https://example.com")
    return out, captured


def test_run_webtech_signature_ua_injected(monkeypatch):
    # Signature set: the three tools are fired with the engagement's own user-agent.
    out, captured = _run_webtech_capturing(
        monkeypatch, "VulneratorAI/2.2.0 (+https://github.com/irraz/vulnerator-ai)"
    )
    assert out["status"] == "done"
    sig = "VulneratorAI/2.2.0 (+https://github.com/irraz/vulnerator-ai)"
    whatweb_cmd = next(c for c in captured if c[0].endswith("whatweb"))
    assert sig in whatweb_cmd
    webanalyze_cmd = next(c for c in captured if c[0].endswith("webanalyze"))
    assert f"User-Agent: {sig}" in webanalyze_cmd
    wpscan_cmd = next(c for c in captured if c[0].endswith("wpscan"))
    assert sig in wpscan_cmd


def test_run_webtech_wpscan_never_random_user_agent(monkeypatch):
    # --random-user-agent is NEVER fired again: it defeats defender attribution.
    out, captured = _run_webtech_capturing(
        monkeypatch, "VulneratorAI/2.2.0 (+https://github.com/irraz/vulnerator-ai)"
    )
    assert out["status"] == "done"
    for cmd in captured:
        assert "--random-user-agent" not in cmd


def test_run_webtech_vacia_deja_default_de_cada_tool(monkeypatch):
    # Empty signature = identification disabled: no UA flags at all (tool defaults).
    out, captured = _run_webtech_capturing(monkeypatch, "")
    assert out["status"] == "done"
    whatweb_cmd = next(c for c in captured if c[0].endswith("whatweb"))
    assert "-U" not in whatweb_cmd
    webanalyze_cmd = next(c for c in captured if c[0].endswith("webanalyze"))
    assert not any(str(a).startswith("User-Agent:") for a in webanalyze_cmd)
    wpscan_cmd = next(c for c in captured if c[0].endswith("wpscan"))
    assert "--user-agent" not in wpscan_cmd and "--random-user-agent" not in wpscan_cmd


def test_signature_user_agent_leer_env(monkeypatch):
    # Read at call time (not import time), trimmed; unset -> empty (disabled).
    monkeypatch.delenv("VULNERATOR_SIGNATURE", raising=False)
    assert wt.signature_user_agent() == ""
    monkeypatch.setenv("VULNERATOR_SIGNATURE", "  VulneratorAI/x  ")
    assert wt.signature_user_agent() == "VulneratorAI/x"
