"""Unified FileScanner combining SHA-256 hashes, YARA rules, and heuristics."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Callable

from sentinel_av.config import SentinelConfig
from sentinel_av.models import FileScanResult, ScanSummary, ThreatFinding, utc_now_iso
from sentinel_av.scanner.hash_db import HashDatabase, compute_sha256
from sentinel_av.scanner.heuristics import HeuristicAnalyzer
from sentinel_av.scanner.rule_engine import RuleEngine


def generate_eicar_bytes() -> bytes:
    """Assemble the standard EICAR antivirus test string dynamically in memory.

    Split into parts so that antivirus software (such as Norton) does not
    quarantine SentinelAV's own source files on disk.
    """
    parts = [
        "X5O!P%@AP[4\\PZX54(P^)",
        "7CC)7}$EICAR-STANDARD-",
        "ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    return "".join(parts).encode("ascii")


class FileScanner:
    """Scans individual files or directory trees for malware and suspicious indicators."""

    def __init__(self, config: SentinelConfig | None = None) -> None:
        self.config = config or SentinelConfig()
        self.hash_db = HashDatabase(
            default_db_path=self.config.signatures_file,
            custom_db_path=self.config.custom_signatures_file,
            extra_db_paths=[self.config.feed_signatures_file],
        )
        self.rule_engine = RuleEngine(rules_path=self.config.yara_rules_file)
        self.heuristics = HeuristicAnalyzer(entropy_threshold=self.config.entropy_threshold)

    def scan_file(self, target: str | Path) -> FileScanResult:
        """Scan a single file and return a structured FileScanResult."""
        path = Path(target).resolve()
        if not path.exists() or not path.is_file():
            return FileScanResult(
                file_path=str(path),
                sha256="",
                size_bytes=0,
                status="error",
                error="File does not exist or is not a regular file.",
            )

        try:
            size_bytes = path.stat().st_size
        except OSError as exc:
            return FileScanResult(
                file_path=str(path),
                sha256="",
                size_bytes=0,
                status="error",
                error=str(exc),
            )

        if size_bytes > self.config.max_file_size_bytes:
            return FileScanResult(
                file_path=str(path),
                sha256="",
                size_bytes=size_bytes,
                status="skipped",
                error=f"File exceeds max scan size ({self.config.max_file_size_bytes} bytes).",
            )

        try:
            sha256_hex = compute_sha256(path)
            data = path.read_bytes()
        except OSError as exc:
            return FileScanResult(
                file_path=str(path),
                sha256="",
                size_bytes=size_bytes,
                status="error",
                error=str(exc),
            )

        findings: list[ThreatFinding] = []

        # 1. Exact SHA-256 signature match
        hash_finding = self.hash_db.lookup(sha256_hex)
        if hash_finding:
            findings.append(hash_finding)

        # 2. YARA / rule-engine scan
        findings.extend(self.rule_engine.scan_bytes(data))

        # 3. Heuristic analysis
        findings.extend(self.heuristics.analyze(path, data))

        status = self._classify_status(findings)
        return FileScanResult(
            file_path=str(path),
            sha256=sha256_hex,
            size_bytes=size_bytes,
            status=status,
            findings=findings,
        )

    def scan_path(
        self,
        target: str | Path,
        recursive: bool = True,
        on_result: Callable[[FileScanResult], None] | None = None,
    ) -> ScanSummary:
        """Scan a file or directory and return a ScanSummary."""
        started_at = utc_now_iso()
        root = Path(target).resolve()
        results: list[FileScanResult] = []
        files_scanned = 0
        files_skipped = 0
        threats_found = 0
        suspicious_found = 0
        errors = 0

        if root.is_file():
            file_iter = [root]
        elif root.is_dir():
            file_iter = self._iter_directory(root, recursive=recursive)
        else:
            return ScanSummary(
                target=str(root),
                started_at=started_at,
                finished_at=utc_now_iso(),
                files_scanned=0,
                files_skipped=0,
                threats_found=0,
                suspicious_found=0,
                errors=1,
                results=[
                    FileScanResult(
                        file_path=str(root),
                        sha256="",
                        size_bytes=0,
                        status="error",
                        error="Target path does not exist.",
                    )
                ],
            )

        for file_path in file_iter:
            res = self.scan_file(file_path)
            if res.status == "skipped":
                files_skipped += 1
            elif res.status == "error":
                errors += 1
            else:
                files_scanned += 1
                if res.status == "infected":
                    threats_found += 1
                elif res.status == "suspicious":
                    suspicious_found += 1

            # Store threat/error results and up to 500 clean results for summary readability
            if res.status != "clean" or len(results) < 500:
                results.append(res)

            if on_result:
                on_result(res)

        return ScanSummary(
            target=str(root),
            started_at=started_at,
            finished_at=utc_now_iso(),
            files_scanned=files_scanned,
            files_skipped=files_skipped,
            threats_found=threats_found,
            suspicious_found=suspicious_found,
            errors=errors,
            results=results,
        )

    def _iter_directory(self, root: Path, recursive: bool) -> list[Path]:
        excluded = set(self.config.excluded_dir_names)
        collected: list[Path] = []
        if not recursive:
            for item in root.iterdir():
                if item.is_file():
                    collected.append(item)
            return collected

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in excluded]
            base = Path(dirpath)
            for fname in filenames:
                collected.append(base / fname)
        return collected

    @staticmethod
    def _classify_status(findings: list[ThreatFinding]) -> str:
        if not findings:
            return "clean"
        severities = {f.severity.lower() for f in findings}
        engines = {f.engine for f in findings}
        if "critical" in severities or "high" in severities or "hash" in engines:
            return "infected"
        return "suspicious"
