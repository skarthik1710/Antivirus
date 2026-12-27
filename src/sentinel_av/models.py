"""Shared data models for SentinelAV."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class ThreatFinding:
    """A single detection match on a file."""

    engine: str  # "hash" | "yara" | "heuristic"
    rule_name: str
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    category: str
    description: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FileScanResult:
    """Result of scanning a single file."""

    file_path: str
    sha256: str
    size_bytes: int
    status: str  # "clean" | "infected" | "suspicious" | "skipped" | "error"
    findings: list[ThreatFinding] = field(default_factory=list)
    scanned_at: str = field(default_factory=utc_now_iso)
    error: str | None = None
    quarantined: bool = False
    quarantine_id: str | None = None

    @property
    def is_threat(self) -> bool:
        return self.status in {"infected", "suspicious"}

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "status": self.status,
            "findings": [f.to_dict() for f in self.findings],
            "scanned_at": self.scanned_at,
            "error": self.error,
            "quarantined": self.quarantined,
            "quarantine_id": self.quarantine_id,
        }


@dataclass
class ScanSummary:
    """Aggregate summary of a file or directory scan."""

    target: str
    started_at: str
    finished_at: str
    files_scanned: int
    files_skipped: int
    threats_found: int
    suspicious_found: int
    errors: int
    results: list[FileScanResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "threats_found": self.threats_found,
            "suspicious_found": self.suspicious_found,
            "errors": self.errors,
            "results": [r.to_dict() for r in self.results],
        }


@dataclass
class QuarantineEntry:
    """Metadata for a file isolated inside the Quarantine Vault."""

    quarantine_id: str
    original_path: str
    original_name: str
    sha256: str
    size_bytes: int
    reason: str
    severity: str
    quarantined_at: str
    vault_filename: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VulnFinding:
    """A single system security or vulnerability audit finding."""

    check_id: str
    title: str
    category: str  # "network" | "firewall" | "os-hardening" | "persistence" | "permissions" | "packages"
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    status: str  # "pass" | "warn" | "fail" | "info"
    description: str
    remediation: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VulnReport:
    """Complete system vulnerability audit report."""

    platform: str
    hostname: str
    generated_at: str
    risk_score: int  # 0 (best) to 100 (highest risk)
    findings: list[VulnFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "hostname": self.hostname,
            "generated_at": self.generated_at,
            "risk_score": self.risk_score,
            "findings": [f.to_dict() for f in self.findings],
        }
