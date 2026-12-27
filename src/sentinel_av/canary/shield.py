"""Ransomware Canary / Honeypot Shield.

Deploys decoy canary files into user directories and monitors them in real time.
Ransomware typically enumerates and encrypts documents alphabetically; touching
a canary file immediately triggers a CRITICAL alert and optionally suspends the
offending non-system process.
"""

from __future__ import annotations

import hashlib
import os
import threading
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import psutil
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from sentinel_av.models import utc_now_iso

CANARY_TEMPLATES: tuple[tuple[str, bytes], ...] = (
    (
        ".sentinel_canary_01.txt",
        b"SentinelAV Ransomware Canary Decoy File - Do not modify or delete.\n",
    ),
    (
        ".sentinel_canary_02.docx",
        b"SENTINEL_CANARY_DOCX_TRIPWIRE_V1\x00\x01\x02\x03Do not modify.",
    ),
    (
        ".sentinel_canary_03.xlsx",
        b"SENTINEL_CANARY_XLSX_TRIPWIRE_V1\x00\x01\x02\x03Do not modify.",
    ),
)

PROTECTED_PROCESS_NAMES = {
    "system",
    "system idle process",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "msmpeng.exe",
    "systemd",
    "init",
}


@dataclass
class CanaryAlert:
    """Alert emitted when a ransomware canary decoy is tampered with."""

    canary_path: str
    event_type: str  # "modified" | "deleted" | "moved" | "integrity_mismatch"
    severity: str = "critical"
    detected_at: str = field(default_factory=utc_now_iso)
    message: str = ""
    contained_pids: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _find_and_optionally_suspend_suspects(target_dir: Path, auto_contain: bool) -> list[int]:
    """Identify (and optionally suspend) non-system processes holding handles in target_dir."""
    contained: list[int] = []
    if not auto_contain:
        return contained

    my_pid = os.getpid()
    dir_str = str(target_dir.resolve()).lower()
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            pid = proc.info["pid"]
            name = (proc.info.get("name") or "").lower()
            if pid <= 4 or pid == my_pid or name in PROTECTED_PROCESS_NAMES:
                continue
            for of in proc.open_files():
                if of.path.lower().startswith(dir_str):
                    proc.suspend()
                    contained.append(pid)
                    break
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            continue
    return contained


class _CanaryEventHandler(FileSystemEventHandler):
    def __init__(
        self,
        canary_hashes: dict[Path, str],
        auto_contain: bool,
        on_alert: Callable[[CanaryAlert], None],
    ) -> None:
        super().__init__()
        self.canary_hashes = canary_hashes
        self.auto_contain = auto_contain
        self.on_alert = on_alert

    def _check_event(self, raw_path: str, event_type: str) -> None:
        path = Path(raw_path).resolve()
        expected_hash = self.canary_hashes.get(path)
        if not expected_hash:
            return

        if event_type == "modified" and path.exists():
            try:
                current_hash = hashlib.sha256(path.read_bytes()).hexdigest()
                if current_hash == expected_hash:
                    return  # Metadata-only touch, content unchanged
            except OSError:
                pass

        contained = _find_and_optionally_suspend_suspects(path.parent, self.auto_contain)
        alert = CanaryAlert(
            canary_path=str(path),
            event_type=event_type,
            message=(
                f"Ransomware tripwire triggered! Canary file '{path.name}' was {event_type}."
            ),
            contained_pids=contained,
        )
        self.on_alert(alert)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._check_event(event.src_path, "modified")

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._check_event(event.src_path, "deleted")

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._check_event(event.src_path, "moved")


class RansomwareCanaryShield:
    """Deploys and watches decoy canary files to detect ransomware activity."""

    def __init__(self, max_alerts: int = 100) -> None:
        self._canary_hashes: dict[Path, str] = {}
        self._watched_dirs: list[Path] = []
        self._observer: Observer | None = None
        self._auto_contain: bool = False
        self._alerts: deque[CanaryAlert] = deque(maxlen=max_alerts)
        self._listeners: list[Callable[[CanaryAlert], None]] = []
        self._lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        return self._observer is not None and self._observer.is_alive()

    @property
    def watched_dirs(self) -> list[str]:
        return [str(d) for d in self._watched_dirs]

    @property
    def deployed_canaries(self) -> list[str]:
        return [str(p) for p in self._canary_hashes]

    def add_listener(self, callback: Callable[[CanaryAlert], None]) -> None:
        self._listeners.append(callback)

    def recent_alerts(self) -> list[CanaryAlert]:
        with self._lock:
            return list(self._alerts)

    def _record_alert(self, alert: CanaryAlert) -> None:
        with self._lock:
            self._alerts.appendleft(alert)
        for listener in self._listeners:
            try:
                listener(alert)
            except Exception:
                pass

    def deploy(self, directories: list[str | Path]) -> list[str]:
        """Plant decoy canary files inside each target directory."""
        deployed: list[str] = []
        for raw_dir in directories:
            d = Path(raw_dir).expanduser().resolve()
            if not d.exists() or not d.is_dir():
                continue
            for filename, content in CANARY_TEMPLATES:
                canary_path = (d / filename).resolve()
                canary_path.write_bytes(content)
                self._canary_hashes[canary_path] = hashlib.sha256(content).hexdigest()
                deployed.append(str(canary_path))
        if not deployed:
            raise ValueError("No valid directories provided for canary deployment.")
        return deployed

    def verify_integrity(self) -> list[CanaryAlert]:
        """Synchronously verify all deployed canaries remain intact."""
        issues: list[CanaryAlert] = []
        for path, expected_hash in list(self._canary_hashes.items()):
            if not path.exists():
                alert = CanaryAlert(
                    canary_path=str(path),
                    event_type="deleted",
                    message=f"Canary file '{path.name}' is missing.",
                )
                issues.append(alert)
                self._record_alert(alert)
                continue
            current_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            if current_hash != expected_hash:
                alert = CanaryAlert(
                    canary_path=str(path),
                    event_type="integrity_mismatch",
                    message=f"Canary file '{path.name}' was altered (possible encryption).",
                )
                issues.append(alert)
                self._record_alert(alert)
        return issues

    def start(self, directories: list[str | Path], auto_contain: bool = False) -> list[str]:
        """Deploy canaries (if needed) and start real-time ransomware tripwire monitoring."""
        if self.is_running:
            self.stop()

        valid_dirs = [
            Path(d).expanduser().resolve()
            for d in directories
            if Path(d).expanduser().resolve().is_dir()
        ]
        if not valid_dirs:
            raise ValueError("No valid directories provided for canary shield.")

        self.deploy(valid_dirs)
        self._auto_contain = auto_contain

        handler = _CanaryEventHandler(
            canary_hashes=self._canary_hashes,
            auto_contain=auto_contain,
            on_alert=self._record_alert,
        )
        observer = Observer()
        for d in valid_dirs:
            observer.schedule(handler, str(d), recursive=False)
        observer.daemon = True
        observer.start()

        self._observer = observer
        self._watched_dirs = valid_dirs
        return self.watched_dirs

    def stop(self) -> None:
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._observer = None
        self._watched_dirs = []

    def cleanup(self) -> int:
        """Stop watching and remove deployed canary files."""
        self.stop()
        removed = 0
        for path in list(self._canary_hashes.keys()):
            if path.exists():
                path.unlink(missing_ok=True)
                removed += 1
        self._canary_hashes.clear()
        return removed
