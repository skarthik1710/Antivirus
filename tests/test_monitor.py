"""Tests for real-time FolderMonitor with auto-quarantine."""

from __future__ import annotations

import threading
import time
from pathlib import Path

from sentinel_av.config import SentinelConfig
from sentinel_av.monitor.watcher import FolderMonitor
from sentinel_av.scanner.engine import generate_eicar_bytes


def test_folder_monitor_detects_and_auto_quarantines(tmp_path: Path) -> None:
    watch_dir = tmp_path / "watch"
    watch_dir.mkdir()

    cfg = SentinelConfig(data_dir=tmp_path / "data")
    monitor = FolderMonitor(cfg)

    detected_event = threading.Event()

    def _listener(res) -> None:
        if res.status == "infected":
            detected_event.set()

    monitor.add_listener(_listener)
    monitor.start([watch_dir], auto_quarantine=True)
    try:
        # Give watchdog observer a moment to attach
        time.sleep(0.2)
        dropped = watch_dir / "dropped_eicar.txt"
        dropped.write_bytes(generate_eicar_bytes())

        assert detected_event.wait(timeout=5.0), "Monitor did not detect dropped threat in time"
        assert not dropped.exists(), "Auto-quarantine should have isolated the infected file"
        assert len(monitor.vault.list_entries()) == 1
        assert len(monitor.recent_events()) >= 1
    finally:
        monitor.stop()
        assert not monitor.is_running
