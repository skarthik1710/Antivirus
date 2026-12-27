"""Safe Disk Cleanup, Large File Finder, and Duplicate File Finder.

Replaces Norton Disk Cleanup / Junk Cleaner with full transparency:
- Dry-run analysis by default (never deletes anything unless `apply=True`).
- Only targets safe temporary/cache directories (never touches documents,
  browser passwords, bookmarks, or cookies).
- Finds large files and exact duplicate files (size + SHA-256) to reclaim space.
"""

from __future__ import annotations

import hashlib
import os
import platform
import tempfile
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


def format_bytes(num_bytes: int) -> str:
    """Format byte count into human-readable string."""
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


@dataclass
class JunkCategorySummary:
    """Summary of reclaimable junk in a single category."""

    category: str
    path: str
    file_count: int
    size_bytes: int
    size_human: str
    deleted_count: int = 0
    freed_bytes: int = 0
    errors: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DiskCleanupReport:
    """Full dry-run or executed disk cleanup report."""

    dry_run: bool
    total_files: int
    total_bytes: int
    total_human: str
    freed_bytes: int
    freed_human: str
    categories: list[JunkCategorySummary] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "total_files": self.total_files,
            "total_bytes": self.total_bytes,
            "total_human": self.total_human,
            "freed_bytes": self.freed_bytes,
            "freed_human": self.freed_human,
            "categories": [c.to_dict() for c in self.categories],
        }


def _default_junk_targets() -> list[tuple[str, Path]]:
    """Return safe OS-appropriate temporary and cache directories."""
    targets: list[tuple[str, Path]] = []
    home = Path.home()
    os_name = platform.system()

    # User temp folder
    targets.append(("User Temp Files", Path(tempfile.gettempdir())))

    if os_name == "Windows":
        local_app = Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")))
        targets.extend(
            [
                ("Windows Temp Files", Path(r"C:\Windows\Temp")),
                ("Chrome Cache", local_app / "Google" / "Chrome" / "User Data" / "Default" / "Cache" / "Cache_Data"),
                ("Edge Cache", local_app / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache" / "Cache_Data"),
                ("pip Package Cache", local_app / "pip" / "Cache"),
                ("npm Cache", local_app / "npm-cache"),
                ("Windows Crash Dumps", local_app / "CrashDumps"),
            ]
        )
    else:
        targets.extend(
            [
                ("pip Package Cache", home / ".cache" / "pip"),
                ("Chrome Cache", home / ".cache" / "google-chrome" / "Default" / "Cache"),
                ("Thumbnails Cache", home / ".cache" / "thumbnails"),
            ]
        )

    # Deduplicate resolved paths
    seen: set[Path] = set()
    unique: list[tuple[str, Path]] = []
    for name, p in targets:
        try:
            res = p.resolve()
        except OSError:
            continue
        if res not in seen:
            seen.add(res)
            unique.append((name, res))
    return unique


class DiskCleaner:
    """Scans and safely cleans temporary junk, large files, and duplicates."""

    def __init__(
        self,
        targets: list[tuple[str, Path]] | None = None,
        min_age_seconds: int = 3600,
    ) -> None:
        self.targets = targets if targets is not None else _default_junk_targets()
        self.min_age_seconds = min_age_seconds

    def scan_or_clean(self, apply: bool = False) -> DiskCleanupReport:
        """Scan junk locations (dry-run by default) or delete safe files when apply=True."""
        now = time.time()
        categories: list[JunkCategorySummary] = []
        total_files = 0
        total_bytes = 0
        freed_bytes = 0

        for label, folder in self.targets:
            if not folder.exists() or not folder.is_dir():
                continue

            cat_files = 0
            cat_bytes = 0
            deleted = 0
            cat_freed = 0
            errors = 0

            for root, _dirs, files in os.walk(folder):
                base = Path(root)
                for fname in files:
                    fpath = base / fname
                    try:
                        st = fpath.stat()
                        # Skip very recent files that may still be in use
                        if self.min_age_seconds > 0 and (now - st.st_mtime) < self.min_age_seconds:
                            continue
                        fsize = st.st_size
                        cat_files += 1
                        cat_bytes += fsize
                        if apply:
                            fpath.unlink()
                            deleted += 1
                            cat_freed += fsize
                    except OSError:
                        errors += 1

            total_files += cat_files
            total_bytes += cat_bytes
            freed_bytes += cat_freed
            categories.append(
                JunkCategorySummary(
                    category=label,
                    path=str(folder),
                    file_count=cat_files,
                    size_bytes=cat_bytes,
                    size_human=format_bytes(cat_bytes),
                    deleted_count=deleted,
                    freed_bytes=cat_freed,
                    errors=errors,
                )
            )

        return DiskCleanupReport(
            dry_run=not apply,
            total_files=total_files,
            total_bytes=total_bytes,
            total_human=format_bytes(total_bytes),
            freed_bytes=freed_bytes,
            freed_human=format_bytes(freed_bytes),
            categories=categories,
        )

    @staticmethod
    def find_large_files(
        directory: str | Path,
        min_size_mb: float = 100.0,
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        """Find the largest files above `min_size_mb` in a directory tree."""
        root = Path(directory).expanduser().resolve()
        if not root.exists() or not root.is_dir():
            raise FileNotFoundError(f"Directory not found: {directory}")

        min_bytes = int(min_size_mb * 1024 * 1024)
        matches: list[tuple[int, str]] = []
        skip_dirs = {".git", ".venv", "venv", "node_modules", "__pycache__"}

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in skip_dirs]
            base = Path(dirpath)
            for fname in filenames:
                fpath = base / fname
                try:
                    size = fpath.stat().st_size
                    if size >= min_bytes:
                        matches.append((size, str(fpath)))
                except OSError:
                    continue

        matches.sort(key=lambda x: x[0], reverse=True)
        return [
            {"path": p, "size_bytes": sz, "size_human": format_bytes(sz)}
            for sz, p in matches[:limit]
        ]

    @staticmethod
    def find_duplicates(
        directory: str | Path,
        min_size_bytes: int = 1024,
        max_groups: int = 50,
    ) -> dict[str, Any]:
        """Find exact duplicate files by grouping on file size first, then SHA-256."""
        root = Path(directory).expanduser().resolve()
        if not root.exists() or not root.is_dir():
            raise FileNotFoundError(f"Directory not found: {directory}")

        by_size: dict[int, list[Path]] = defaultdict(list)
        skip_dirs = {".git", ".venv", "venv", "node_modules", "__pycache__"}

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in skip_dirs]
            base = Path(dirpath)
            for fname in filenames:
                fpath = base / fname
                try:
                    size = fpath.stat().st_size
                    if size >= min_size_bytes:
                        by_size[size].append(fpath)
                except OSError:
                    continue

        dup_groups: list[dict[str, Any]] = []
        reclaimable_bytes = 0

        for size, paths in by_size.items():
            if len(paths) < 2:
                continue
            by_hash: dict[str, list[str]] = defaultdict(list)
            for p in paths:
                try:
                    h = hashlib.sha256()
                    with p.open("rb") as fh:
                        while chunk := fh.read(65536):
                            h.update(chunk)
                    by_hash[h.hexdigest()].append(str(p))
                except OSError:
                    continue

            for digest, dup_paths in by_hash.items():
                if len(dup_paths) >= 2:
                    wasted = size * (len(dup_paths) - 1)
                    reclaimable_bytes += wasted
                    dup_groups.append(
                        {
                            "sha256": digest,
                            "size_bytes": size,
                            "size_human": format_bytes(size),
                            "wasted_bytes": wasted,
                            "wasted_human": format_bytes(wasted),
                            "files": dup_paths,
                        }
                    )

        dup_groups.sort(key=lambda g: g["wasted_bytes"], reverse=True)
        return {
            "directory": str(root),
            "duplicate_groups": len(dup_groups),
            "reclaimable_bytes": reclaimable_bytes,
            "reclaimable_human": format_bytes(reclaimable_bytes),
            "groups": dup_groups[:max_groups],
        }
