"""Tests for SentinelAV v0.2 modules: Threat Intel, Ransomware Canary, EDR, and Hardening."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from sentinel_av.canary.shield import RansomwareCanaryShield
from sentinel_av.config import SentinelConfig
from sentinel_av.edr.inspector import ProcessNetworkInspector
from sentinel_av.hardening.windows import HostsShield, WindowsHardeningManager
from sentinel_av.threat_intel.feeds import (
    ThreatIntelManager,
    parse_hostfile_domains,
    parse_ip_blocklist,
    parse_sha256_feed,
)
from sentinel_av.web.app import create_app


def test_threat_intel_parsers() -> None:
    sample_hash = "a" * 64
    hashes = parse_sha256_feed(f"# comment\n{sample_hash}\nnot-a-hash\n")
    assert sample_hash in hashes

    ips = parse_ip_blocklist("# Feodo\n192.0.2.10\n198.51.100.5\n192.0.2.10\ninvalid\n")
    assert ips == ["192.0.2.10", "198.51.100.5"]

    domains = parse_hostfile_domains(
        "# URLhaus\n127.0.0.1 evil-phish.example\n0.0.0.0 malware-drop.test\n127.0.0.1 localhost\n"
    )
    assert domains == ["evil-phish.example", "malware-drop.test"]


def test_threat_intel_unconfigured_virustotal(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    cfg = SentinelConfig(data_dir=tmp_path / "data")
    mgr = ThreatIntelManager(cfg)
    res = mgr.lookup_virustotal("b" * 64)
    assert res["status"] == "unconfigured"


def test_ransomware_canary_detects_tampering(tmp_path: Path) -> None:
    docs = tmp_path / "Documents"
    docs.mkdir()

    shield = RansomwareCanaryShield()
    alerted = threading.Event()

    def _on_alert(_alert) -> None:
        alerted.set()

    shield.add_listener(_on_alert)
    shield.start([docs], auto_contain=False)
    try:
        time.sleep(0.2)
        canary_file = docs / ".sentinel_canary_01.txt"
        assert canary_file.exists()
        # Simulate ransomware encrypting the decoy file
        canary_file.write_bytes(b"ENCRYPTED_BY_TEST_RANSOMWARE!!!")

        assert alerted.wait(timeout=5.0), "Canary shield did not fire alert on modification"
        alerts = shield.recent_alerts()
        assert len(alerts) >= 1
        assert alerts[0].severity == "critical"
    finally:
        removed = shield.cleanup()
        assert removed >= 1


def test_edr_inspector_runs_cleanly(tmp_path: Path) -> None:
    cfg = SentinelConfig(data_dir=tmp_path / "data")
    cfg.ensure_dirs()
    cfg.malicious_ips_file.write_text(
        json.dumps({"ips": ["192.0.2.99"]}), encoding="utf-8"
    )
    inspector = ProcessNetworkInspector(cfg)
    report = inspector.inspect()
    assert report.processes_inspected >= 1
    assert report.malicious_ips_loaded == 1


def test_hosts_shield_apply_and_remove_reversibly(tmp_path: Path) -> None:
    fake_hosts = tmp_path / "hosts"
    original = "127.0.0.1 localhost\n"
    fake_hosts.write_text(original, encoding="utf-8")

    res = HostsShield.apply_blocklist(["bad1.example", "bad2.example"], hosts_path=fake_hosts)
    assert res["domains_blocked"] == 2
    updated = fake_hosts.read_text(encoding="utf-8")
    assert "0.0.0.0 bad1.example" in updated
    assert "BEGIN SENTINELAV BLOCKLIST" in updated

    rem = HostsShield.remove_blocklist(hosts_path=fake_hosts)
    assert rem["removed"] is True
    assert fake_hosts.read_text(encoding="utf-8") == original


def test_hardening_manager_and_v2_web_endpoints(tmp_path: Path) -> None:
    mgr = WindowsHardeningManager(target_platform="Linux")
    status = mgr.get_defender_status()
    assert status["supported"] is False
    assert len(status["controls"]) >= 6

    cfg = SentinelConfig(data_dir=tmp_path / "data")
    client = TestClient(create_app(cfg))

    edr_resp = client.post("/api/edr/inspect")
    assert edr_resp.status_code == 200
    assert edr_resp.json()["processes_inspected"] >= 1

    hard_resp = client.get("/api/hardening")
    assert hard_resp.status_code == 200
    assert len(hard_resp.json()["controls"]) >= 6
