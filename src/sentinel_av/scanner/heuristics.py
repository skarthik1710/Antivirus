"""Heuristic static analysis for suspicious files, extensions, headers, and entropy."""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path

from sentinel_av.models import ThreatFinding

EXECUTABLE_EXTENSIONS = {
    ".exe",
    ".dll",
    ".scr",
    ".com",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".msi",
    ".hta",
    ".pif",
}

DECOY_DOCUMENT_EXTENSIONS = {
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".txt",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".mp3",
    ".mp4",
    ".zip",
}

# Formats that naturally have high entropy due to compression/media encoding
HIGH_ENTROPY_SAFE_EXTENSIONS = {
    ".zip",
    ".gz",
    ".tar",
    ".tgz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".mp3",
    ".mp4",
    ".mkv",
    ".avi",
    ".mov",
    ".pdf",
    ".docx",
    ".xlsx",
    ".pptx",
    ".whl",
    ".jar",
    ".apk",
    ".woff",
    ".woff2",
    ".pyc",
}


def calculate_shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


class HeuristicAnalyzer:
    """Runs static heuristics on filenames and file contents."""

    def __init__(self, entropy_threshold: float = 7.45) -> None:
        self.entropy_threshold = entropy_threshold

    def analyze(self, file_path: Path, data: bytes) -> list[ThreatFinding]:
        findings: list[ThreatFinding] = []
        suffixes = [s.lower() for s in file_path.suffixes]
        final_ext = suffixes[-1] if suffixes else ""

        # 1. Double-extension masquerading (e.g., invoice.pdf.exe)
        if len(suffixes) >= 2:
            prev_ext = suffixes[-2]
            if prev_ext in DECOY_DOCUMENT_EXTENSIONS and final_ext in EXECUTABLE_EXTENSIONS:
                findings.append(
                    ThreatFinding(
                        engine="heuristic",
                        rule_name="Double_Extension_Masquerade",
                        severity="high",
                        category="masquerading",
                        description=(
                            f"File uses a deceptive double extension ({prev_ext}{final_ext}) "
                            "commonly used to disguise executables as documents."
                        ),
                        details={"filename": file_path.name, "suffixes": suffixes},
                    )
                )

        # 2. Windows PE executable header (MZ) disguised with a non-executable extension
        if len(data) >= 64 and data[:2] == b"MZ" and final_ext in DECOY_DOCUMENT_EXTENSIONS:
            findings.append(
                ThreatFinding(
                    engine="heuristic",
                    rule_name="Disguised_PE_Executable",
                    severity="high",
                    category="masquerading",
                    description=(
                        f"File has a Windows PE executable header (MZ) but uses a '{final_ext}' extension."
                    ),
                    details={"extension": final_ext, "magic_bytes": "4D5A"},
                )
            )

        # 3. High Shannon entropy in executables/scripts (possible packer/crypter)
        if (
            len(data) >= 4096
            and final_ext in EXECUTABLE_EXTENSIONS
            and final_ext not in HIGH_ENTROPY_SAFE_EXTENSIONS
        ):
            entropy = calculate_shannon_entropy(data[:262144])  # inspect up to first 256 KB
            if entropy >= self.entropy_threshold:
                findings.append(
                    ThreatFinding(
                        engine="heuristic",
                        rule_name="High_Entropy_Executable",
                        severity="medium",
                        category="obfuscation",
                        description=(
                            f"Executable/script exhibits unusually high entropy ({entropy} bits/byte), "
                            "which may indicate packing or encryption."
                        ),
                        details={"entropy": entropy, "threshold": self.entropy_threshold},
                    )
                )

        return findings
