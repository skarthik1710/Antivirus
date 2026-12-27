"""SHA-256 signature database for known malware and test signatures."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from sentinel_av.models import ThreatFinding


def compute_sha256(file_path: Path, chunk_size: int = 65536) -> str:
    """Compute the SHA-256 hex digest of a file using streaming reads."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


class HashDatabase:
    """Manages default and custom SHA-256 threat signatures."""

    def __init__(
        self,
        default_db_path: Path | None = None,
        custom_db_path: Path | None = None,
        extra_db_paths: list[Path] | None = None,
    ) -> None:
        self.default_db_path = default_db_path
        self.custom_db_path = custom_db_path
        self.extra_db_paths = extra_db_paths or []
        self._signatures: dict[str, dict[str, Any]] = {}
        self.reload()

    def reload(self) -> None:
        """Load signatures from default, feed, and custom JSON databases."""
        self._signatures.clear()
        sources = [self.default_db_path, *self.extra_db_paths, self.custom_db_path]
        for path in sources:
            if path and path.exists():
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    sigs = data.get("signatures", {})
                    for digest, meta in sigs.items():
                        self._signatures[digest.lower().strip()] = meta
                except (OSError, json.JSONDecodeError):
                    continue

    @property
    def count(self) -> int:
        return len(self._signatures)

    def lookup(self, sha256_hex: str) -> ThreatFinding | None:
        """Check whether a SHA-256 digest matches a known threat signature."""
        meta = self._signatures.get(sha256_hex.lower().strip())
        if not meta:
            return None
        return ThreatFinding(
            engine="hash",
            rule_name=meta.get("name", "Known-Malware-Hash"),
            severity=meta.get("severity", "high"),
            category=meta.get("category", "malware"),
            description=meta.get("description", "Matched known SHA-256 malware signature."),
            details={"sha256": sha256_hex.lower()},
        )

    def add_custom_signature(
        self,
        sha256_hex: str,
        name: str,
        severity: str = "high",
        category: str = "custom",
        description: str = "User-added SHA-256 threat signature.",
    ) -> None:
        """Persist a custom SHA-256 signature to the user's custom signature database."""
        normalized = sha256_hex.lower().strip()
        if len(normalized) != 64 or any(c not in "0123456789abcdef" for c in normalized):
            raise ValueError("Invalid SHA-256 hex digest (must be 64 hex characters).")

        entry = {
            "name": name,
            "severity": severity,
            "category": category,
            "description": description,
        }
        self._signatures[normalized] = entry

        if self.custom_db_path:
            self.custom_db_path.parent.mkdir(parents=True, exist_ok=True)
            existing: dict[str, Any] = {"version": "1.0.0", "signatures": {}}
            if self.custom_db_path.exists():
                try:
                    existing = json.loads(self.custom_db_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    pass
            existing.setdefault("signatures", {})[normalized] = entry
            self.custom_db_path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
