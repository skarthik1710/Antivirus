"""Live Threat Intelligence feed sync & hash reputation lookup.

Supported free public feeds (no API key required):
- Feodo Tracker (abuse.ch): Active botnet C2 IP blocklist
- URLhaus (abuse.ch): Active malware distribution hostnames/domains
- MalwareBazaar (abuse.ch): Recent malware SHA-256 hash list

Optional API lookup:
- VirusTotal v3 API (when `VT_API_KEY` environment variable is set)
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import httpx

from sentinel_av.config import SentinelConfig
from sentinel_av.models import utc_now_iso

FEODO_IPS_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
URLHAUS_HOSTFILE_URL = "https://urlhaus.abuse.ch/downloads/hostfile/"
MALWAREBAZAAR_SHA256_URL = "https://bazaar.abuse.ch/export/txt/sha256/recent/"
VIRUSTOTAL_FILE_URL = "https://www.virustotal.com/api/v3/files/{sha256}"

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def parse_sha256_feed(text: str, limit: int = 5000) -> dict[str, dict[str, str]]:
    """Parse newline-delimited SHA-256 hashes (ignoring comment lines)."""
    sigs: dict[str, dict[str, str]] = {}
    for line in text.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        if _SHA256_RE.fullmatch(clean):
            sigs[clean.lower()] = {
                "name": "MalwareBazaar-Recent-Sample",
                "severity": "high",
                "category": "threat-intel-feed",
                "description": "Matched recent SHA-256 malware hash from abuse.ch MalwareBazaar.",
            }
            if len(sigs) >= limit:
                break
    return sigs


def parse_ip_blocklist(text: str) -> list[str]:
    """Parse newline-delimited IPv4 blocklist."""
    ips: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        if _IPV4_RE.fullmatch(clean) and clean not in seen:
            seen.add(clean)
            ips.append(clean)
    return ips


def parse_hostfile_domains(text: str, limit: int = 5000) -> list[str]:
    """Parse hosts-format domain blocklist (e.g. `127.0.0.1 evil.example`)."""
    domains: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        parts = clean.split()
        domain = parts[1].lower() if len(parts) >= 2 else parts[0].lower()
        if (
            "." in domain
            and domain not in ("localhost", "localhost.localdomain")
            and not _IPV4_RE.fullmatch(domain)
            and domain not in seen
        ):
            seen.add(domain)
            domains.append(domain)
            if len(domains) >= limit:
                break
    return domains


class ThreatIntelManager:
    """Syncs free threat intelligence feeds and queries optional VirusTotal reputation."""

    def __init__(self, config: SentinelConfig | None = None, timeout: float = 15.0) -> None:
        self.config = config or SentinelConfig()
        self.config.ensure_dirs()
        self.timeout = timeout

    def _fetch_text(self, url: str) -> str:
        with httpx.Client(timeout=self.timeout, follow_redirects=True) as client:
            resp = client.get(url, headers={"User-Agent": "SentinelAV/0.2"})
            resp.raise_for_status()
            return resp.text

    def sync_all_feeds(self) -> dict[str, Any]:
        """Download and cache MalwareBazaar hashes, Feodo C2 IPs, and URLhaus domains."""
        summary: dict[str, Any] = {
            "synced_at": utc_now_iso(),
            "hashes_loaded": 0,
            "malicious_ips_loaded": 0,
            "malicious_domains_loaded": 0,
            "errors": [],
        }

        # 1. MalwareBazaar recent SHA-256 hashes
        try:
            raw_hashes = self._fetch_text(MALWAREBAZAAR_SHA256_URL)
            sigs = parse_sha256_feed(raw_hashes)
            self.config.feed_signatures_file.write_text(
                json.dumps(
                    {
                        "source": "abuse.ch MalwareBazaar",
                        "updated_at": summary["synced_at"],
                        "signatures": sigs,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            summary["hashes_loaded"] = len(sigs)
        except Exception as exc:
            summary["errors"].append(f"MalwareBazaar: {exc}")

        # 2. Feodo Tracker botnet C2 IPs
        try:
            raw_ips = self._fetch_text(FEODO_IPS_URL)
            ips = parse_ip_blocklist(raw_ips)
            self.config.malicious_ips_file.write_text(
                json.dumps(
                    {
                        "source": "abuse.ch Feodo Tracker",
                        "updated_at": summary["synced_at"],
                        "ips": ips,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            summary["malicious_ips_loaded"] = len(ips)
        except Exception as exc:
            summary["errors"].append(f"Feodo Tracker: {exc}")

        # 3. URLhaus malicious domains
        try:
            raw_hosts = self._fetch_text(URLHAUS_HOSTFILE_URL)
            domains = parse_hostfile_domains(raw_hosts)
            self.config.malicious_domains_file.write_text(
                json.dumps(
                    {
                        "source": "abuse.ch URLhaus",
                        "updated_at": summary["synced_at"],
                        "domains": domains,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            summary["malicious_domains_loaded"] = len(domains)
        except Exception as exc:
            summary["errors"].append(f"URLhaus: {exc}")

        return summary

    def load_malicious_ips(self) -> set[str]:
        if not self.config.malicious_ips_file.exists():
            return set()
        try:
            data = json.loads(self.config.malicious_ips_file.read_text(encoding="utf-8"))
            return set(data.get("ips", []))
        except (OSError, json.JSONDecodeError):
            return set()

    def load_malicious_domains(self) -> list[str]:
        if not self.config.malicious_domains_file.exists():
            return []
        try:
            data = json.loads(self.config.malicious_domains_file.read_text(encoding="utf-8"))
            return list(data.get("domains", []))
        except (OSError, json.JSONDecodeError):
            return []

    def get_feed_status(self) -> dict[str, Any]:
        """Return cached feed counts and timestamps."""
        def _read_meta(path: Path, key: str) -> tuple[int, str | None]:
            if not path.exists():
                return 0, None
            try:
                d = json.loads(path.read_text(encoding="utf-8"))
                items = d.get(key, {})
                return len(items), d.get("updated_at")
            except (OSError, json.JSONDecodeError):
                return 0, None

        h_cnt, h_ts = _read_meta(self.config.feed_signatures_file, "signatures")
        ip_cnt, ip_ts = _read_meta(self.config.malicious_ips_file, "ips")
        dom_cnt, dom_ts = _read_meta(self.config.malicious_domains_file, "domains")
        return {
            "feed_hashes": h_cnt,
            "feed_hashes_updated": h_ts,
            "malicious_ips": ip_cnt,
            "malicious_ips_updated": ip_ts,
            "malicious_domains": dom_cnt,
            "malicious_domains_updated": dom_ts,
            "virustotal_configured": bool(os.environ.get("VT_API_KEY")),
        }

    def lookup_virustotal(self, sha256_hex: str, api_key: str | None = None) -> dict[str, Any]:
        """Look up a SHA-256 hash against VirusTotal v3 (requires VT_API_KEY)."""
        clean_hash = sha256_hex.strip().lower()
        if not _SHA256_RE.fullmatch(clean_hash):
            raise ValueError("Invalid SHA-256 hash (must be 64 hex characters).")

        key = api_key or os.environ.get("VT_API_KEY")
        if not key:
            return {
                "sha256": clean_hash,
                "status": "unconfigured",
                "message": "Set the VT_API_KEY environment variable to enable VirusTotal lookups.",
            }

        url = VIRUSTOTAL_FILE_URL.format(sha256=clean_hash)
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(url, headers={"x-apikey": key})
            if resp.status_code == 404:
                return {
                    "sha256": clean_hash,
                    "status": "not_found",
                    "message": "Hash not found in VirusTotal database.",
                }
            resp.raise_for_status()
            payload = resp.json()

        attrs = payload.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))

        return {
            "sha256": clean_hash,
            "status": "malicious" if malicious > 0 else "suspicious" if suspicious > 0 else "clean",
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "meaningful_name": attrs.get("meaningful_name", ""),
            "reputation": attrs.get("reputation", 0),
        }
