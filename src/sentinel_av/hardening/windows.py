"""Windows Defender Hardening Manager & Reversible Hosts-File Domain Blocker.

Designed for users transitioning off Norton to free, built-in Windows Defender +
SentinelAV: surfaces one-click PowerShell hardening controls (Cloud Protection,
PUA Blocking, Network Protection, Controlled Folder Access anti-ransomware) and
a reversible URLhaus malicious-domain hosts blocker.
"""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

BEGIN_MARKER = "# BEGIN SENTINELAV BLOCKLIST"
END_MARKER = "# END SENTINELAV BLOCKLIST"


@dataclass(frozen=True)
class HardeningControl:
    """A single Windows Defender or OS hardening action."""

    control_id: str
    title: str
    category: str
    requires_admin: bool
    description: str
    powershell_command: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


HARDENING_CONTROLS: tuple[HardeningControl, ...] = (
    HardeningControl(
        control_id="DEF-REALTIME",
        title="Enable Windows Defender Real-Time Protection",
        category="defender",
        requires_admin=True,
        description="Ensures kernel-level real-time file and process scanning is active.",
        powershell_command="Set-MpPreference -DisableRealtimeMonitoring $false",
    ),
    HardeningControl(
        control_id="DEF-CLOUD",
        title="Enable Cloud-Delivered Protection (MAPS Advanced)",
        category="defender",
        requires_admin=True,
        description="Turns on Microsoft cloud ML detection for zero-day threats.",
        powershell_command="Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples",
    ),
    HardeningControl(
        control_id="DEF-PUA",
        title="Block Potentially Unwanted Applications (PUA)",
        category="defender",
        requires_admin=True,
        description="Blocks adware, bundleware, and crypto-miners automatically.",
        powershell_command="Set-MpPreference -PUAProtection Enabled",
    ),
    HardeningControl(
        control_id="DEF-NETPROT",
        title="Enable Defender Network Protection (Replaces Norton Safe Web)",
        category="defender",
        requires_admin=True,
        description="Blocks outbound connections to phishing, exploit, and malware domains system-wide.",
        powershell_command="Set-MpPreference -EnableNetworkProtection Enabled",
    ),
    HardeningControl(
        control_id="DEF-RANSOMWARE",
        title="Enable Controlled Folder Access (Kernel Anti-Ransomware)",
        category="defender",
        requires_admin=True,
        description="Prevents untrusted apps from modifying or encrypting Documents, Desktop, and Pictures.",
        powershell_command="Set-MpPreference -EnableControlledFolderAccess Enabled",
    ),
    HardeningControl(
        control_id="OS-FIREWALL",
        title="Ensure Windows Defender Firewall Is ON (All Profiles)",
        category="firewall",
        requires_admin=True,
        description="Activates inbound firewall protection across Domain, Private, and Public networks.",
        powershell_command="Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True",
    ),
    HardeningControl(
        control_id="OS-SMBV1",
        title="Disable Legacy SMBv1 Protocol",
        category="os-hardening",
        requires_admin=True,
        description="Eliminates EternalBlue/WannaCry-class SMBv1 network attack surface.",
        powershell_command="Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
    ),
    HardeningControl(
        control_id="OS-PSPOLICY",
        title="Restrict PowerShell Execution Policy to RemoteSigned",
        category="os-hardening",
        requires_admin=False,
        description="Prevents downloaded unsigned PowerShell scripts from running accidentally.",
        powershell_command="Set-ExecutionPolicy RemoteSigned -Scope CurrentUser -Force",
    ),
)


class WindowsHardeningManager:
    """Queries Windows Defender status and applies hardening controls."""

    def __init__(self, target_platform: str | None = None) -> None:
        self.os_name = target_platform or platform.system()

    def list_controls(self) -> list[dict[str, Any]]:
        return [c.to_dict() for c in HARDENING_CONTROLS]

    def get_defender_status(self) -> dict[str, Any]:
        """Inspect live Windows Defender status via PowerShell Get-MpComputerStatus/Get-MpPreference."""
        if self.os_name != "Windows":
            return {
                "supported": False,
                "platform": self.os_name,
                "message": "Windows Defender live inspection is available when running on Windows.",
                "controls": self.list_controls(),
            }

        ps_script = (
            "$s = Get-MpComputerStatus; $p = Get-MpPreference; "
            "[PSCustomObject]@{"
            "RealTimeProtectionEnabled = $s.RealTimeProtectionEnabled; "
            "AntivirusEnabled = $s.AntivirusEnabled; "
            "NISEnabled = $s.NISEnabled; "
            "IsTamperProtected = $s.IsTamperProtected; "
            "AntivirusSignatureLastUpdated = [string]$s.AntivirusSignatureLastUpdated; "
            "PUAProtection = $p.PUAProtection; "
            "EnableNetworkProtection = $p.EnableNetworkProtection; "
            "EnableControlledFolderAccess = $p.EnableControlledFolderAccess; "
            "MAPSReporting = $p.MAPSReporting"
            "} | ConvertTo-Json -Compress"
        )
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_script],
                capture_output=True,
                text=True,
                timeout=12,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return {
                    "supported": True,
                    "platform": self.os_name,
                    "status": json.loads(proc.stdout.strip()),
                    "controls": self.list_controls(),
                }
            return {
                "supported": True,
                "platform": self.os_name,
                "error": proc.stderr.strip() or "Could not query Defender (may be passive while Norton is active).",
                "controls": self.list_controls(),
            }
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            return {
                "supported": True,
                "platform": self.os_name,
                "error": str(exc),
                "controls": self.list_controls(),
            }

    def apply_controls(self, control_ids: list[str] | None = None) -> list[dict[str, Any]]:
        """Execute selected hardening PowerShell commands on Windows (requires Admin for most)."""
        selected = [
            c
            for c in HARDENING_CONTROLS
            if control_ids is None or c.control_id in control_ids
        ]
        results: list[dict[str, Any]] = []
        if self.os_name != "Windows":
            for c in selected:
                results.append(
                    {
                        "control_id": c.control_id,
                        "applied": False,
                        "message": "Run this command in an Administrator PowerShell on Windows.",
                        "command": c.powershell_command,
                    }
                )
            return results

        for c in selected:
            try:
                proc = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", c.powershell_command],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                results.append(
                    {
                        "control_id": c.control_id,
                        "applied": proc.returncode == 0,
                        "message": proc.stdout.strip() or proc.stderr.strip() or "OK",
                        "command": c.powershell_command,
                    }
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                results.append(
                    {
                        "control_id": c.control_id,
                        "applied": False,
                        "message": str(exc),
                        "command": c.powershell_command,
                    }
                )
        return results


class HostsShield:
    """Manages a clean, reversible SentinelAV malicious-domain blocklist in a hosts file."""

    @staticmethod
    def default_hosts_path() -> Path:
        if platform.system() == "Windows":
            return Path(r"C:\Windows\System32\drivers\etc\hosts")
        return Path("/etc/hosts")

    @staticmethod
    def render_block_section(domains: list[str]) -> str:
        lines = [BEGIN_MARKER]
        for dom in domains:
            clean = dom.strip().lower()
            if clean:
                lines.append(f"0.0.0.0 {clean}")
        lines.append(END_MARKER)
        return "\n".join(lines) + "\n"

    @classmethod
    def strip_existing_section(cls, content: str) -> str:
        lines = content.splitlines(keepends=True)
        out: list[str] = []
        inside = False
        for line in lines:
            stripped = line.strip()
            if stripped == BEGIN_MARKER:
                inside = True
                continue
            if stripped == END_MARKER:
                inside = False
                continue
            if not inside:
                out.append(line)
        return "".join(out)

    @classmethod
    def apply_blocklist(
        cls,
        domains: list[str],
        hosts_path: Path | None = None,
    ) -> dict[str, Any]:
        """Write malicious domains into a reversible section of the hosts file (with backup)."""
        target = hosts_path or cls.default_hosts_path()
        existing = target.read_text(encoding="utf-8") if target.exists() else ""

        backup = target.with_suffix(".sentinel_backup")
        if target.exists() and not backup.exists():
            shutil.copy2(target, backup)

        cleaned = cls.strip_existing_section(existing)
        if cleaned and not cleaned.endswith("\n"):
            cleaned += "\n"
        updated = cleaned + cls.render_block_section(domains)
        target.write_text(updated, encoding="utf-8")
        return {
            "hosts_path": str(target),
            "domains_blocked": len(domains),
            "backup_path": str(backup),
        }

    @classmethod
    def remove_blocklist(cls, hosts_path: Path | None = None) -> dict[str, Any]:
        """Remove the SentinelAV-managed section from the hosts file."""
        target = hosts_path or cls.default_hosts_path()
        if not target.exists():
            return {"hosts_path": str(target), "removed": False}
        existing = target.read_text(encoding="utf-8")
        cleaned = cls.strip_existing_section(existing)
        target.write_text(cleaned, encoding="utf-8")
        return {"hosts_path": str(target), "removed": existing != cleaned}
