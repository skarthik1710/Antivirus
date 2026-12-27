"""Tests for SentinelAV v0.5 Desktop App launcher and Smart Scan endpoint."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from sentinel_av.config import SentinelConfig
from sentinel_av.desktop import find_free_port
from sentinel_av.web.app import create_app


def test_find_free_port() -> None:
    port = find_free_port("127.0.0.1", preferred=0)
    assert isinstance(port, int) and port > 0


def test_smart_scan_and_desktop_ui(tmp_path: Path) -> None:
    cfg = SentinelConfig(data_dir=tmp_path / "data")
    client = TestClient(create_app(cfg))

    home = client.get("/")
    assert home.status_code == 200
    assert "One-Click Smart Scan" in home.text
    assert "browseFolder" in home.text

    smart = client.post("/api/smart-scan")
    assert smart.status_code == 200
    data = smart.json()
    assert "vuln" in data
    assert "edr" in data
    assert "health" in data
    assert "junk" in data
    assert 0 <= data["health"]["health_score"] <= 100
