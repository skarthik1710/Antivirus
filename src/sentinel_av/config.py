"""Configuration and default paths for SentinelAV."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _default_repo_root() -> Path:
    # src/sentinel_av/config.py -> repo root is 3 levels up
    return Path(__file__).resolve().parents[2]


def _default_data_dir() -> Path:
    env_dir = os.environ.get("SENTINEL_AV_DATA_DIR")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return Path.home() / ".sentinel_av"


@dataclass
class SentinelConfig:
    """Runtime configuration for SentinelAV."""

    data_dir: Path = field(default_factory=_default_data_dir)
    rules_dir: Path = field(default_factory=lambda: _default_repo_root() / "rules")
    max_file_size_bytes: int = 50 * 1024 * 1024  # 50 MB per file scan cap
    entropy_threshold: float = 7.45  # High Shannon entropy threshold for packed/encrypted binaries
    auto_quarantine: bool = False
    excluded_dir_names: tuple[str, ...] = (
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        ".sentinel_av",
        "quarantine",
    )

    @property
    def quarantine_dir(self) -> Path:
        return self.data_dir / "quarantine"

    @property
    def signatures_file(self) -> Path:
        return self.rules_dir / "default_signatures.json"

    @property
    def custom_signatures_file(self) -> Path:
        return self.data_dir / "custom_signatures.json"

    @property
    def yara_rules_file(self) -> Path:
        return self.rules_dir / "default_rules.yar"

    @property
    def scan_history_file(self) -> Path:
        return self.data_dir / "scan_history.json"

    @property
    def threat_intel_dir(self) -> Path:
        return self.data_dir / "threat_intel"

    @property
    def feed_signatures_file(self) -> Path:
        return self.threat_intel_dir / "feed_signatures.json"

    @property
    def malicious_ips_file(self) -> Path:
        return self.threat_intel_dir / "malicious_ips.json"

    @property
    def malicious_domains_file(self) -> Path:
        return self.threat_intel_dir / "malicious_domains.json"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.threat_intel_dir.mkdir(parents=True, exist_ok=True)
