"""Tests for SentinelAV v0.4 modules: Wi-Fi/LAN Scanner, Breach/Secrets Checker, and Scheduler."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from sentinel_av.breach.checker import (
    check_password_strength,
    parse_hibp_range_response,
    scan_exposed_secrets,
)
from sentinel_av.config import SentinelConfig
from sentinel_av.network.lan_scanner import (
    NetworkSecurityScanner,
    parse_arp_output,
    parse_windows_wifi_output,
)
from sentinel_av.scheduler.tasks import TaskSchedulerManager
from sentinel_av.web.app import create_app


def test_network_parsers_and_trusted_devices(tmp_path: Path) -> None:
    win_arp = """
Interface: 192.168.1.5 --- 0x10
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""
    devices = parse_arp_output(win_arp)
    assert len(devices) == 1
    assert devices[0]["ip"] == "192.168.1.1"
    assert devices[0]["mac"] == "aa:bb:cc:dd:ee:01"

    wpa3 = parse_windows_wifi_output("SSID : HomeNet\nAuthentication : WPA3-Personal\nCipher : CCMP\nSignal : 95%")
    assert wpa3["status"] == "pass"

    open_wifi = parse_windows_wifi_output("SSID : FreeAirport\nAuthentication : Open\nCipher : None")
    assert open_wifi["status"] == "fail"

    cfg = SentinelConfig(data_dir=tmp_path / "data")
    scanner = NetworkSecurityScanner(cfg)
    res = scanner.trust_device("aa-bb-cc-dd-ee-01", label="Home Router")
    assert res["mac"] == "aa:bb:cc:dd:ee:01"
    assert res["trusted_count"] == 1


def test_password_strength_hibp_parser_and_exposed_secrets(tmp_path: Path) -> None:
    weak = check_password_strength("12345")
    assert weak["rating"] == "weak"

    strong = check_password_strength("Tr0ub4dor&Horse!2026#Safe")
    assert strong["rating"] == "strong"
    assert strong["score"] >= 80

    hibp_sample = "003D68EB55068C33ACE09247EE4C639306B:3\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\n"
    assert parse_hibp_range_response(hibp_sample, "1E4C9B93F3F0682250B6CF8331B7EE68FD8") == 3861493
    assert parse_hibp_range_response(hibp_sample, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF") == 0

    (tmp_path / "my_passwords.txt").write_text("bank: secret123", encoding="utf-8")
    (tmp_path / "clean_notes.txt").write_text("grocery list: apples, milk", encoding="utf-8")
    (tmp_path / "aws_demo.txt").write_text("key = AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")

    exposed = scan_exposed_secrets(tmp_path)
    assert exposed["exposed_count"] == 2


def test_scheduler_and_v4_web_endpoints(tmp_path: Path) -> None:
    mgr = TaskSchedulerManager(target_platform="Linux")
    jobs = mgr.list_jobs()
    assert len(jobs["jobs"]) == 3
    assert all("schtasks /Create" in j["schtasks_command"] for j in jobs["jobs"])

    cfg = SentinelConfig(data_dir=tmp_path / "data")
    client = TestClient(create_app(cfg))

    net = client.get("/api/network/scan")
    assert net.status_code == 200
    assert "dns_tip" in net.json()

    sched = client.get("/api/schedule")
    assert sched.status_code == 200
    assert len(sched.json()["jobs"]) == 3

    desktop = tmp_path / "desktop"
    desktop.mkdir()
    (desktop / "id_rsa").write_text("-----BEGIN RSA PRIVATE KEY-----\nfake\n", encoding="utf-8")
    exp = client.post("/api/breach/exposed", json={"path": str(desktop)})
    assert exp.status_code == 200
    assert exp.json()["exposed_count"] == 1
