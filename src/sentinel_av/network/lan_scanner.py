"""Wi-Fi Encryption, DNS Security, and Home LAN Device Scanner.

Replaces Norton Wi-Fi Security / Home Network Inspector:
- Audits active Wi-Fi encryption on Windows (`netsh wlan show interfaces`) to flag Open/WEP networks.
- Discovers devices on the local LAN via the OS ARP table (`arp -a`) without needing raw sockets/admin.
- Tracks a persistent user allowlist of trusted home devices (`known_devices.json`) so unknown devices stand out.
- Recommends secure malware-blocking DNS (Quad9 9.9.9.9 / Cloudflare 1.1.1.2).
"""

from __future__ import annotations

import json
import platform
import re
import subprocess
from pathlib import Path
from typing import Any

from sentinel_av.config import SentinelConfig
from sentinel_av.models import utc_now_iso

_ARP_WIN_RE = re.compile(
    r"^\s*((?:\d{1,3}\.){3}\d{1,3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)",
    re.MULTILINE,
)
_ARP_UNIX_RE = re.compile(
    r"\(((?:\d{1,3}\.){3}\d{1,3})\)\s+at\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})",
)


def parse_arp_output(output: str) -> list[dict[str, str]]:
    """Parse `arp -a` output on Windows or Linux/macOS into IP/MAC device records."""
    devices: list[dict[str, str]] = []
    seen_macs: set[str] = set()

    for ip, mac, kind in _ARP_WIN_RE.findall(output):
        norm_mac = mac.lower().replace("-", ":")
        if norm_mac == "ff:ff:ff:ff:ff:ff" or ip.startswith(("224.", "239.", "255.")):
            continue
        if norm_mac not in seen_macs:
            seen_macs.add(norm_mac)
            devices.append({"ip": ip, "mac": norm_mac, "type": kind.lower()})

    if not devices:
        for ip, mac in _ARP_UNIX_RE.findall(output):
            norm_mac = mac.lower()
            if norm_mac == "ff:ff:ff:ff:ff:ff" or ip.startswith(("224.", "239.", "255.")):
                continue
            if norm_mac not in seen_macs:
                seen_macs.add(norm_mac)
                devices.append({"ip": ip, "mac": norm_mac, "type": "dynamic"})

    return devices


def parse_windows_wifi_output(output: str) -> dict[str, Any]:
    """Parse `netsh wlan show interfaces` for SSID, authentication, and cipher strength."""
    fields: dict[str, str] = {}
    for line in output.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            fields[k.strip().lower()] = v.strip()

    ssid = fields.get("ssid", "")
    auth = fields.get("authentication", "")
    cipher = fields.get("cipher", "")
    signal = fields.get("signal", "")

    if not ssid:
        return {
            "connected": False,
            "status": "info",
            "message": "No active Wi-Fi interface detected (may be using Ethernet).",
        }

    auth_l = auth.lower()
    if "open" in auth_l or "wep" in auth_l or "none" in cipher.lower():
        status = "fail"
        advice = "WARNING: Unencrypted or legacy WEP Wi-Fi! Avoid banking/logins or enable a VPN."
    elif "wpa3" in auth_l:
        status = "pass"
        advice = "Excellent: Wi-Fi is protected with modern WPA3 encryption."
    elif "wpa2" in auth_l:
        status = "pass"
        advice = "Good: Wi-Fi is protected with WPA2 encryption."
    else:
        status = "warn"
        advice = f"Verify router encryption settings (reported: {auth or 'Unknown'})."

    return {
        "connected": True,
        "ssid": ssid,
        "authentication": auth,
        "cipher": cipher,
        "signal": signal,
        "status": status,
        "advice": advice,
    }


class NetworkSecurityScanner:
    """Audits Wi-Fi encryption, LAN devices, and DNS security."""

    def __init__(
        self,
        config: SentinelConfig | None = None,
        target_platform: str | None = None,
    ) -> None:
        self.config = config or SentinelConfig()
        self.config.ensure_dirs()
        self.os_name = target_platform or platform.system()
        self.known_devices_file: Path = self.config.data_dir / "known_devices.json"

    def _load_known_devices(self) -> dict[str, str]:
        if not self.known_devices_file.exists():
            return {}
        try:
            data = json.loads(self.known_devices_file.read_text(encoding="utf-8"))
            return dict(data.get("devices", {}))
        except (OSError, json.JSONDecodeError):
            return {}

    def trust_device(self, mac: str, label: str = "Trusted Home Device") -> dict[str, Any]:
        """Save a MAC address to the trusted home network allowlist."""
        norm = mac.strip().lower().replace("-", ":")
        known = self._load_known_devices()
        known[norm] = label
        self.known_devices_file.write_text(
            json.dumps({"updated_at": utc_now_iso(), "devices": known}, indent=2),
            encoding="utf-8",
        )
        return {"mac": norm, "label": label, "trusted_count": len(known)}

    def scan(self) -> dict[str, Any]:
        """Run Wi-Fi encryption check + LAN ARP device discovery."""
        wifi = self._check_wifi()
        devices = self._discover_lan_devices()
        known = self._load_known_devices()

        enriched: list[dict[str, Any]] = []
        unknown_count = 0
        for dev in devices:
            mac = dev["mac"]
            trusted = mac in known
            if not trusted:
                unknown_count += 1
            enriched.append(
                {
                    **dev,
                    "trusted": trusted,
                    "label": known.get(mac, "Unknown Device"),
                }
            )

        return {
            "generated_at": utc_now_iso(),
            "platform": self.os_name,
            "wifi": wifi,
            "lan_devices_count": len(enriched),
            "unknown_devices_count": unknown_count,
            "devices": enriched,
            "dns_tip": (
                "For free network-level malware & phishing blocking (replacing Norton Safe Web), "
                "set your Windows DNS to Quad9 (9.9.9.9 / 149.112.112.112) or Cloudflare Malware-Blocking (1.1.1.2)."
            ),
        }

    def _check_wifi(self) -> dict[str, Any]:
        if self.os_name != "Windows":
            return {
                "connected": False,
                "status": "info",
                "message": "Wi-Fi encryption check via `netsh wlan` runs on Windows.",
            }
        try:
            proc = subprocess.run(
                ["netsh", "wlan", "show", "interfaces"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                return parse_windows_wifi_output(proc.stdout)
            return {
                "connected": False,
                "status": "info",
                "message": proc.stderr.strip() or "No Wi-Fi interface active.",
            }
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"connected": False, "status": "info", "message": str(exc)}

    @staticmethod
    def _discover_lan_devices() -> list[dict[str, str]]:
        try:
            proc = subprocess.run(
                ["arp", "-a"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                return parse_arp_output(proc.stdout)
        except (OSError, subprocess.TimeoutExpired):
            pass
        return []
