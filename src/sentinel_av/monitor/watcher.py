"""Real-time folder monitor powered by watchdog.

Watches specified directories (such as Downloads or Desktop) and scans newly
created or modified files automatically, optionally quarantining detected threats.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from sentinel_av.config import SentinelConfig
from sentinel_av.models import FileScanResult
from sentinel_av.quarantine.vault import QuarantineVault
from sentinel_av.scanner.engine import FileScanner

TEMP_DOWNLOAD_SUFFIXES = (".crdownload", ".part", ".tmp", ".download", ".qvault")


class _ScanEventHandler(FileSystemEventHandler):
    """Watchdog event handler that debounces and scans new/modified files."""

    def __init__(
        self,
        scanner: FileScanner,
        vault: QuarantineVault,
        auto_quarantine: bool,
        on_event: Callable[[FileScanResult], None],
        debounce_seconds: float = 0.5,
    ) -> None:
        super().__init__()
        self.scanner = scanner
        self.vault = vault
        self.auto_quarantine = auto_quarantine
        self.on_event = on_event
        self.debounce_seconds = debounce_seconds
        self._last_seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._handle_path(Path(event.src_path))

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._handle_path(Path(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory and hasattr(event, "dest_path"):
            self._handle_path(Path(event.dest_path))

    def _handle_path(self, path: Path) -> None:
        try:
            resolved = path.resolve()
        except OSError:
            return

        # Ignore temp download artifacts and vault internals
        if resolved.name.lower().endswith(TEMP_DOWNLOAD_SUFFIXES):
            return
        if self.vault.vault_dir in resolved.parents:
            return
        if not resolved.exists() or not resolved.is_file():
            return

        now = time.monotonic()
        key = str(resolved)
        with self._lock:
            prev = self._last_seen.get(key, 0.0)
            if now - prev < self.debounce_seconds:
                return
            self._last_seen[key] = now

        result = self.scanner.scan_file(resolved)
        if result.status == "infected" and self.auto_quarantine:
            try:
                reason = ", ".join(f.rule_name for f in result.findings) or "Real-time threat"
                severity = result.findings[0].severity if result.findings else "high"
                entry = self.vault.quarantine_file(resolved, reason=reason, severity=severity)
                result.quarantined = True
                result.quarantine_id = entry.quarantine_id
            except OSError:
                pass

        self.on_event(result)


class FolderMonitor:
    """Manages real-time directory watching in a background thread."""

    def __init__(
        self,
        config: SentinelConfig | None = None,
        scanner: FileScanner | None = None,
        vault: QuarantineVault | None = None,
        max_events: int = 200,
    ) -> None:
        self.config = config or SentinelConfig()
        self.scanner = scanner or FileScanner(self.config)
        self.vault = vault or QuarantineVault(self.config)
        self._observer: Observer | None = None
        self._watched_paths: list[str] = []
        self._auto_quarantine: bool = self.config.auto_quarantine
        self._events: deque[FileScanResult] = deque(maxlen=max_events)
        self._listeners: list[Callable[[FileScanResult], None]] = []
        self._lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        return self._observer is not None and self._observer.is_alive()

    @property
    def watched_paths(self) -> list[str]:
        return list(self._watched_paths)

    @property
    def auto_quarantine(self) -> bool:
        return self._auto_quarantine

    def add_listener(self, callback: Callable[[FileScanResult], None]) -> None:
        self._listeners.append(callback)

    def recent_events(self) -> list[FileScanResult]:
        with self._lock:
            return list(self._events)

    def _record_event(self, result: FileScanResult) -> None:
        with self._lock:
            self._events.appendleft(result)
        for listener in self._listeners:
            try:
                listener(result)
            except Exception:
                pass

    def start(
        self,
        paths: list[str | Path],
        recursive: bool = True,
        auto_quarantine: bool = False,
    ) -> list[str]:
        """Start monitoring one or more directories."""
        if self.is_running:
            self.stop()

        valid_paths: list[Path] = []
        for p in paths:
            resolved = Path(p).expanduser().resolve()
            if resolved.exists() and resolved.is_dir():
                valid_paths.append(resolved)

        if not valid_paths:
            raise ValueError("No valid directories provided to monitor.")

        self._auto_quarantine = auto_quarantine
        handler = _ScanEventHandler(
            scanner=self.scanner,
            vault=self.vault,
            auto_quarantine=auto_quarantine,
            on_event=self._record_event,
        )

        observer = Observer()
        for directory in valid_paths:
            observer.schedule(handler, str(directory), recursive=recursive)
        observer.daemon = True
        observer.start()

        self._observer = observer
        self._watched_paths = [str(p) for p in valid_paths]
        return self._watched_paths

    def stop(self) -> None:
        """Stop the active folder monitor."""
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._observer = None
        self._watched_paths = []
