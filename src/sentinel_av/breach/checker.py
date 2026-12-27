"""Privacy-preserving Password Breach Checker (HIBP k-Anonymity) & Exposed Secrets Scanner.

Replaces Norton Dark Web Monitoring / Password Hygiene checks:
- Password breach check uses Have I Been Pwned's k-Anonymity API: only the first
  5 characters of the SHA-1 digest ever leave your computer. Your password is
  never transmitted or stored.
- Exposed Secrets Scanner checks folders like Desktop or Downloads for
  accidentally saved plaintext password files, private keys, or API tokens
  (without printing secret values).
"""

from __future__ import annotations

import hashlib
import math
import os
import re
from pathlib import Path
from typing import Any

import httpx

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"

SENSITIVE_FILENAME_KEYWORDS = (
    "password",
    "passwd",
    "credentials",
    "secret",
    "recovery_codes",
    "backup_codes",
    "seed_phrase",
)

SENSITIVE_EXACT_NAMES = {
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "credentials.json",
}

SECRET_CONTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Personal Access Token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
)


def check_password_strength(password: str) -> dict[str, Any]:
    """Evaluate password strength locally using length, character diversity, and entropy."""
    if not password:
        return {"score": 0, "rating": "empty", "entropy_bits": 0.0, "feedback": ["Enter a password to evaluate."]}

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    charset_size = (
        (26 if has_lower else 0)
        + (26 if has_upper else 0)
        + (10 if has_digit else 0)
        + (32 if has_symbol else 0)
    )
    entropy_bits = round(len(password) * math.log2(max(charset_size, 1)), 1)

    feedback: list[str] = []
    score = 0
    if len(password) >= 16:
        score += 40
    elif len(password) >= 12:
        score += 30
    elif len(password) >= 8:
        score += 15
        feedback.append("Use at least 12-16 characters.")
    else:
        feedback.append("Too short: use at least 12 characters.")

    classes = sum([has_lower, has_upper, has_digit, has_symbol])
    score += classes * 15
    if not has_upper:
        feedback.append("Add uppercase letters.")
    if not has_digit:
        feedback.append("Add numbers.")
    if not has_symbol:
        feedback.append("Add special symbols.")

    score = min(100, score)
    rating = "strong" if score >= 80 else "moderate" if score >= 55 else "weak"
    if not feedback:
        feedback.append("Strong local password composition.")

    return {
        "score": score,
        "rating": rating,
        "length": len(password),
        "entropy_bits": entropy_bits,
        "feedback": feedback,
    }


def parse_hibp_range_response(response_text: str, suffix_upper: str) -> int:
    """Parse HIBP k-Anonymity range response (`SUFFIX:COUNT`) and return match count."""
    target = suffix_upper.strip().upper()
    for line in response_text.splitlines():
        if ":" not in line:
            continue
        sfx, count_str = line.strip().split(":", 1)
        if sfx.upper() == target:
            try:
                return int(count_str)
            except ValueError:
                return 0
    return 0


def check_password_breach(password: str, timeout: float = 10.0) -> dict[str, Any]:
    """Check password strength locally AND query HIBP k-Anonymity API for known breaches.

    Only the first 5 hex characters of SHA-1(password) are transmitted.
    """
    strength = check_password_strength(password)
    sha1_hex = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hex[:5], sha1_hex[5:]

    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(
                HIBP_RANGE_URL.format(prefix=prefix),
                headers={"User-Agent": "SentinelAV/0.4", "Add-Padding": "true"},
            )
            resp.raise_for_status()
            breach_count = parse_hibp_range_response(resp.text, suffix)
        return {
            "strength": strength,
            "breach_check_status": "checked",
            "pwned": breach_count > 0,
            "breach_count": breach_count,
            "advice": (
                f"COMPROMISED: This password appeared in {breach_count:,} known data breach(es). Change it immediately!"
                if breach_count > 0
                else "Good news: This password was not found in Have I Been Pwned's breach corpus."
            ),
        }
    except Exception as exc:
        return {
            "strength": strength,
            "breach_check_status": "error",
            "pwned": None,
            "breach_count": None,
            "advice": f"Could not reach HIBP API ({exc}). Local strength score is still shown.",
        }


def scan_exposed_secrets(
    directory: str | Path,
    max_file_bytes: int = 512 * 1024,
) -> dict[str, Any]:
    """Scan a user folder (e.g., Desktop/Downloads) for accidentally exposed plaintext credentials/keys."""
    root = Path(directory).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Directory not found: {directory}")

    findings: list[dict[str, Any]] = []
    skip_dirs = {".git", ".venv", "venv", "node_modules", "__pycache__", ".sentinel_av"}
    scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        base = Path(dirpath)
        for fname in filenames:
            if fname == "vault.key":
                continue
            fpath = base / fname
            scanned += 1
            fname_l = fname.lower()
            reasons: list[str] = []

            if fname_l in SENSITIVE_EXACT_NAMES or fpath.suffix.lower() in (".pem", ".key", ".pfx", ".p12"):
                reasons.append(f"Sensitive credential/key filename ({fname})")
            elif any(kw in fname_l for kw in SENSITIVE_FILENAME_KEYWORDS) and fpath.suffix.lower() in (
                ".txt",
                ".csv",
                ".json",
                ".doc",
                ".docx",
                ".xls",
                ".xlsx",
                ".md",
            ):
                reasons.append(f"Plaintext file name suggests stored passwords/secrets ({fname})")

            # Inspect small text-like files for high-confidence token/key patterns
            try:
                if fpath.stat().st_size <= max_file_bytes:
                    raw = fpath.read_bytes()
                    if b"\x00" not in raw[:1024]:  # skip binary files
                        text = raw.decode("utf-8", errors="ignore")
                        for label, pattern in SECRET_CONTENT_PATTERNS:
                            if pattern.search(text):
                                reasons.append(f"Contains {label}")
            except OSError:
                pass

            if reasons:
                findings.append(
                    {
                        "file_path": str(fpath),
                        "severity": "high" if any("Contains" in r or "key" in r.lower() for r in reasons) else "medium",
                        "reasons": reasons,
                        "remediation": "Move secrets into an encrypted password manager (e.g. Bitwarden/KeePassXC) and securely delete plaintext copies.",
                    }
                )

    return {
        "directory": str(root),
        "files_scanned": scanned,
        "exposed_count": len(findings),
        "findings": findings,
    }
