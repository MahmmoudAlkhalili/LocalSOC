"""Smoke tests for the flagship offline LocalSOC FastAPI Web Console."""

from __future__ import annotations

import pytest


def test_localsoc_web_console_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("fastapi")
    testclient = pytest.importorskip("fastapi.testclient")

    from muharraqi.adapters.localsoc_web.server import create_app

    monkeypatch.setenv("LOCALSOC_OLLAMA_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("LOCALSOC_INMEMORY_STATE", "1")

    app = create_app(initial_model="qwen2.5:3b")
    client = testclient.TestClient(app)

    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "LocalSOC" in r_home.text
    assert "/static/app.js" in r_home.text

    r_boot = client.get("/api/bootstrap")
    assert r_boot.status_code == 200
    boot = r_boot.json()
    assert boot["readiness"]["sigma_rules_builtin"] > 0
    assert boot["readiness"]["mitre_techniques_count"] > 0

    r_rep = client.post("/api/replay", json={"source": "mordor", "max_alerts": 5})
    assert r_rep.status_code == 200
    rep = r_rep.json()
    assert rep["raw_count"] > 0
    assert rep["triaged_count"] > 0
    assert "verification" in rep["results"][0]

    r_inj_s = client.get("/api/injection/scenarios")
    assert r_inj_s.status_code == 200
    assert len(r_inj_s.json()["scenarios"]) > 0

    r_inj = client.post("/api/injection/test", json={"scenario_index": 0})
    assert r_inj.status_code == 200
    assert "vulnerable" in r_inj.json() and "hardened" in r_inj.json()

    r_intel = client.get("/api/intel/bundle?load_multi=true")
    assert r_intel.status_code == 200
    assert "<svg" in r_intel.json()["attack_graph_svg"]

    r_ing = client.post("/api/cases/ingest")
    assert r_ing.status_code == 200
    assert r_ing.json()["ingested"] > 0

    r_cases = client.get("/api/cases")
    assert r_cases.status_code == 200
    cases = r_cases.json()["cases"]
    assert len(cases) > 0

    cid = cases[0]["case_id"]
    assert client.post(f"/api/cases/{cid}/status", json={"status": "INVESTIGATING"}).status_code == 200

    r_challs = client.get("/api/arena/challenges")
    assert r_challs.status_code == 200
    challs = r_challs.json()["challenges"]
    assert len(challs) >= 10

    r_dia = client.post(
        "/api/dialectical/run",
        json={"source": "arena", "challenge_id": challs[0]["challenge_id"]},
    )
    assert r_dia.status_code == 200
    assert "prosecutor" in r_dia.json()["verdict"]

    r_exp = client.get("/api/intel/export?fmt=navigator")
    assert r_exp.status_code == 200
    assert "techniques" in r_exp.text
