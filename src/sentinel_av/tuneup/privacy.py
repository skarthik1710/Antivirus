"""Windows Privacy & Telemetry Auditor (replaces Norton AntiTrack / Privacy Monitor)."""

from __future__ import annotations

import platform
from typing import Any

from sentinel_av.models import utc_now_iso


class PrivacyAuditor:
    """Audits Windows privacy & telemetry settings and provides safe hardening commands."""

    def __init__(self, target_platform: str | None = None) -> None:
        self.os_name = target_platform or platform.system()

    def audit(self) -> dict[str, Any]:
        """Inspect Windows Advertising ID, Telemetry level, and Activity History settings."""
        checks: list[dict[str, Any]] = []

        if self.os_name != "Windows":
            checks.append(
                {
                    "id": "PRIV-INFO",
                    "title": "Windows Privacy Registry Audit",
                    "status": "info",
                    "description": "Live Windows privacy registry inspection runs on Windows 10/11.",
                    "remediation": "Run `sentinel-av tuneup privacy` on your Windows PC.",
                    "powershell_fix": "",
                }
            )
            return {
                "generated_at": utc_now_iso(),
                "platform": self.os_name,
                "checks": checks,
            }

        try:
            import winreg  # type: ignore
        except ImportError:
            return {"generated_at": utc_now_iso(), "platform": self.os_name, "checks": checks}

        # 1. Windows Advertising ID
        ad_enabled = self._read_reg_dword(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
            "Enabled",
            default=1,
        )
        checks.append(
            {
                "id": "PRIV-AD-ID",
                "title": "Windows Advertising ID Tracking",
                "status": "pass" if ad_enabled == 0 else "warn",
                "description": (
                    "Advertising ID is disabled."
                    if ad_enabled == 0
                    else "Windows Advertising ID is enabled, allowing apps to track you for personalized ads."
                ),
                "remediation": "Disable Advertising ID in Settings -> Privacy & security -> General, or run the PowerShell fix.",
                "powershell_fix": r"Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' -Name 'Enabled' -Value 0",
            }
        )

        # 2. Diagnostic Data / Telemetry Level (0=Security, 1=Basic, 2=Enhanced, 3=Full)
        telemetry = self._read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            "AllowTelemetry",
            default=3,
        )
        checks.append(
            {
                "id": "PRIV-TELEMETRY",
                "title": "Windows Diagnostic Telemetry Level",
                "status": "pass" if telemetry <= 1 else "warn",
                "description": (
                    f"Telemetry is minimized (level {telemetry})."
                    if telemetry <= 1
                    else f"Optional/Full Windows diagnostic telemetry is enabled (level {telemetry})."
                ),
                "remediation": "Disable 'Send optional diagnostic data' in Settings -> Privacy & security -> Diagnostics & feedback.",
                "powershell_fix": r"Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'AllowTelemetry' -Value 1",
            }
        )

        # 3. Tailored Experiences with Diagnostic Data
        tailored = self._read_reg_dword(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Privacy",
            "TailoredExperiencesWithDiagnosticDataEnabled",
            default=1,
        )
        checks.append(
            {
                "id": "PRIV-TAILORED",
                "title": "Tailored Experiences & Recommendations",
                "status": "pass" if tailored == 0 else "warn",
                "description": (
                    "Tailored experiences are disabled."
                    if tailored == 0
                    else "Microsoft uses diagnostic data to show personalized tips and ads."
                ),
                "remediation": "Turn off Tailored experiences under Diagnostics & feedback.",
                "powershell_fix": r"Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' -Name 'TailoredExperiencesWithDiagnosticDataEnabled' -Value 0",
            }
        )

        return {
            "generated_at": utc_now_iso(),
            "platform": self.os_name,
            "checks": checks,
        }

    @staticmethod
    def _read_reg_dword(hive: Any, subkey: str, value_name: str, default: int) -> int:
        try:
            import winreg  # type: ignore

            with winreg.OpenKey(hive, subkey) as key:
                val, _ = winreg.QueryValueEx(key, value_name)
                return int(val)
        except OSError:
            return default
