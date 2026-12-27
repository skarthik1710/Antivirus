"""Tests for the FastAPI local web dashboard endpoints."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from sentinel_av.config import SentinelConfig
from sentinel_av.scanner.engine import generate_eicar_bytes
from sentinel_av.web.app import create_app


def test_web_dashboard_and_api_flow(tmp_path: Path) -> None:
    cfg = SentinelConfig(data_dir=tmp_path / "data")
    app = create_app(cfg)
    client = TestClient(app)

    # 1. Dashboard HTML renders
    home = client.get("/")
    assert home.status_code == 200
    assert "Sentinel" in home.text

    # 2. Status endpoint
    status = client.get("/api/status")
    assert status.status_code == 200
    s_data = status.json()
    assert s_data["signatures_loaded"] >= 2
    assert s_data["yara_rules_loaded"] >= 5

    # 3. Scan directory containing an EICAR file with auto_quarantine=True
    scan_dir = tmp_path / "downloads"
    scan_dir.mkdir()
    threat_file = scan_dir / "test_eicar.txt"
    threat_file.write_bytes(generate_eicar_bytes())

    scan_resp = client.post(
        "/api/scan",
        json={"path": str(scan_dir), "recursive": True, "auto_quarantine": True},
    )
    assert scan_resp.status_code == 200
    scan_data = scan_resp.json()
    assert scan_data["threats_found"] == 1
    assert not threat_file.exists()

    # 4. Quarantine list shows the isolated file, then delete it
    q_list = client.get("/api/quarantine").json()["entries"]
    assert len(q_list) == 1
    qid = q_list[0]["quarantine_id"]

    del_resp = client.delete(f"/api/quarantine/{qid}")
    assert del_resp.status_code == 200
    assert client.get("/api/quarantine").json()["entries"] == []

    # 5. Vulnerability audit endpoint
    vuln_resp = client.post("/api/vuln-check", json={"check_packages": False})
    assert vuln_resp.status_code == 200
    v_data = vuln_resp.json()
    assert 0 <= v_data["risk_score"] <= 100
    assert len(v_data["findings"]) >= 2
