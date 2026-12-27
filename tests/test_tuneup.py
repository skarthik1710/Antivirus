"""Tests for SentinelAV v0.3 Tune-Up modules (Disk Cleanup, Duplicates, Performance, Privacy)."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from sentinel_av.config import SentinelConfig
from sentinel_av.tuneup.disk_cleaner import DiskCleaner
from sentinel_av.tuneup.performance import PerformanceOptimizer
from sentinel_av.tuneup.privacy import PrivacyAuditor
from sentinel_av.web.app import create_app


def test_disk_cleaner_dry_run_and_apply(tmp_path: Path) -> None:
    junk_dir = tmp_path / "temp_cache"
    junk_dir.mkdir()
    f1 = junk_dir / "old1.tmp"
    f2 = junk_dir / "old2.cache"
    f1.write_bytes(b"A" * 2048)
    f2.write_bytes(b"B" * 4096)

    cleaner = DiskCleaner(targets=[("Test Cache", junk_dir)], min_age_seconds=0)

    preview = cleaner.scan_or_clean(apply=False)
    assert preview.dry_run is True
    assert preview.total_files == 2
    assert preview.total_bytes == 6144
    assert preview.freed_bytes == 0
    assert f1.exists() and f2.exists()

    cleaned = cleaner.scan_or_clean(apply=True)
    assert cleaned.dry_run is False
    assert cleaned.freed_bytes == 6144
    assert not f1.exists() and not f2.exists()


def test_duplicate_and_large_file_finders(tmp_path: Path) -> None:
    payload = b"duplicate-content-" * 200  # 3600 bytes
    (tmp_path / "a.bin").write_bytes(payload)
    (tmp_path / "b.bin").write_bytes(payload)
    (tmp_path / "unique.bin").write_bytes(b"Z" * 5000)

    dups = DiskCleaner.find_duplicates(tmp_path, min_size_bytes=1024)
    assert dups["duplicate_groups"] == 1
    assert dups["reclaimable_bytes"] == len(payload)
    assert len(dups["groups"][0]["files"]) == 2

    large = DiskCleaner.find_large_files(tmp_path, min_size_mb=0.004)
    assert len(large) == 1
    assert large[0]["path"].endswith("unique.bin")


def test_performance_health_and_startup_and_privacy() -> None:
    opt = PerformanceOptimizer()
    health = opt.get_system_health()
    assert 0 <= health["health_score"] <= 100
    assert health["cpu"]["logical_cores"] >= 1
    assert health["memory"]["total_bytes"] > 0
    assert len(health["recommendations"]) >= 1

    startup = opt.list_startup_apps()
    assert len(startup["maintenance_commands"]) >= 3

    priv = PrivacyAuditor().audit()
    assert len(priv["checks"]) >= 1


def test_v3_tuneup_web_endpoints(tmp_path: Path) -> None:
    cfg = SentinelConfig(data_dir=tmp_path / "data")
    client = TestClient(create_app(cfg))

    h = client.get("/api/tuneup/health")
    assert h.status_code == 200
    assert 0 <= h.json()["health_score"] <= 100

    p = client.get("/api/tuneup/privacy")
    assert p.status_code == 200
    assert len(p.json()["checks"]) >= 1

    s = client.get("/api/tuneup/startup")
    assert s.status_code == 200
    assert "maintenance_commands" in s.json()

    (tmp_path / "x.dat").write_bytes(b"1234" * 500)
    (tmp_path / "y.dat").write_bytes(b"1234" * 500)
    d = client.post("/api/tuneup/duplicates", json={"path": str(tmp_path)})
    assert d.status_code == 200
    assert d.json()["duplicate_groups"] == 1
