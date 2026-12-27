"""Safe Quarantine Vault that isolates threats in non-executable obfuscated containers.

Why XOR-obfuscation?
1. Quarantined files cannot be accidentally executed by double-clicking.
2. Coexists cleanly with Norton or Windows Defender so they do not lock or delete
   files already isolated inside SentinelAV's vault.
3. Restoring a file verifies its original SHA-256 digest before writing it back.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import uuid
from pathlib import Path

from sentinel_av.config import SentinelConfig
from sentinel_av.models import QuarantineEntry, utc_now_iso


def _derive_keystream(master_key: bytes, salt: bytes, length: int) -> bytes:
    """Generate a deterministic keystream using SHA-256 in counter mode."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(master_key + salt + counter.to_bytes(4, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _xor_transform(data: bytes, master_key: bytes, salt: bytes) -> bytes:
    if not data:
        return b""
    keystream = _derive_keystream(master_key, salt, len(data))
    return bytes(a ^ b for a, b in zip(data, keystream))


class QuarantineVault:
    """Manages quarantining, listing, restoring, and deleting isolated files."""

    def __init__(self, config: SentinelConfig | None = None) -> None:
        self.config = config or SentinelConfig()
        self.vault_dir = self.config.quarantine_dir
        self.manifest_path = self.vault_dir / "manifest.json"
        self.key_path = self.vault_dir / "vault.key"
        self._lock = threading.Lock()
        self._ensure_initialized()

    def _ensure_initialized(self) -> None:
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        if not self.key_path.exists():
            self.key_path.write_bytes(secrets.token_bytes(32))
            try:
                os.chmod(self.key_path, 0o600)
            except OSError:
                pass
        if not self.manifest_path.exists():
            self.manifest_path.write_text(json.dumps({"entries": []}, indent=2), encoding="utf-8")

    def _master_key(self) -> bytes:
        return self.key_path.read_bytes()

    def _load_manifest(self) -> list[dict]:
        try:
            data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            return list(data.get("entries", []))
        except (OSError, json.JSONDecodeError):
            return []

    def _save_manifest(self, entries: list[dict]) -> None:
        self.manifest_path.write_text(json.dumps({"entries": entries}, indent=2), encoding="utf-8")

    def list_entries(self) -> list[QuarantineEntry]:
        """Return all currently quarantined files."""
        with self._lock:
            return [QuarantineEntry(**item) for item in self._load_manifest()]

    def quarantine_file(
        self,
        file_path: str | Path,
        reason: str = "Detected threat",
        severity: str = "high",
    ) -> QuarantineEntry:
        """Move a file into the obfuscated quarantine vault and remove the original."""
        src = Path(file_path).resolve()
        if not src.exists() or not src.is_file():
            raise FileNotFoundError(f"Cannot quarantine missing file: {src}")

        with self._lock:
            raw = src.read_bytes()
            sha256_hex = hashlib.sha256(raw).hexdigest()
            quarantine_id = uuid.uuid4().hex[:12]
            vault_filename = f"{quarantine_id}.qvault"
            vault_file = self.vault_dir / vault_filename

            encoded = _xor_transform(raw, self._master_key(), quarantine_id.encode("ascii"))
            vault_file.write_bytes(encoded)

            # Remove original file after vault copy succeeds
            src.unlink()

            entry = QuarantineEntry(
                quarantine_id=quarantine_id,
                original_path=str(src),
                original_name=src.name,
                sha256=sha256_hex,
                size_bytes=len(raw),
                reason=reason,
                severity=severity,
                quarantined_at=utc_now_iso(),
                vault_filename=vault_filename,
            )
            entries = self._load_manifest()
            entries.append(entry.to_dict())
            self._save_manifest(entries)
            return entry

    def restore_file(
        self,
        quarantine_id: str,
        destination: str | Path | None = None,
    ) -> Path:
        """Restore a quarantined file back to its original path (or a custom destination)."""
        with self._lock:
            entries = self._load_manifest()
            target_idx = next(
                (i for i, e in enumerate(entries) if e.get("quarantine_id") == quarantine_id),
                None,
            )
            if target_idx is None:
                raise KeyError(f"Quarantine entry not found: {quarantine_id}")

            entry = QuarantineEntry(**entries[target_idx])
            vault_file = self.vault_dir / entry.vault_filename
            if not vault_file.exists():
                raise FileNotFoundError(f"Vault payload missing: {vault_file}")

            encoded = vault_file.read_bytes()
            restored_bytes = _xor_transform(
                encoded, self._master_key(), entry.quarantine_id.encode("ascii")
            )

            restored_sha = hashlib.sha256(restored_bytes).hexdigest()
            if restored_sha != entry.sha256:
                raise ValueError("Integrity check failed: restored file SHA-256 mismatch.")

            dest_path = Path(destination).resolve() if destination else Path(entry.original_path)
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_bytes(restored_bytes)

            vault_file.unlink(missing_ok=True)
            entries.pop(target_idx)
            self._save_manifest(entries)
            return dest_path

    def delete_entry(self, quarantine_id: str) -> bool:
        """Permanently delete a quarantined file from the vault."""
        with self._lock:
            entries = self._load_manifest()
            target_idx = next(
                (i for i, e in enumerate(entries) if e.get("quarantine_id") == quarantine_id),
                None,
            )
            if target_idx is None:
                return False

            entry = entries.pop(target_idx)
            vault_file = self.vault_dir / entry["vault_filename"]
            vault_file.unlink(missing_ok=True)
            self._save_manifest(entries)
            return True
