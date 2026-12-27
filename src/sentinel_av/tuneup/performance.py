"""System Performance Health Monitor, Startup Manager, and Windows Maintenance Helpers.

Replaces Norton Utilities / Startup Manager / Performance Optimizer with transparent,
non-destructive diagnostics and safe Windows maintenance actions.
"""

from __future__ import annotations

import os
import platform
import subprocess
import time
from pathlib import Path
from typing import Any

import psutil

from sentinel_av.models import utc_now_iso
from sentinel_av.tuneup.disk_cleaner import format_bytes

COMMON_HEAVY_STARTUP_APPS = (
    "steam",
    "discord",
    "spotify",
    "teams",
    "ms-teams",
    "slack",
    "zoom",
    "adobe",
    "creative cloud",
    "onedrive",
    "dropbox",
    "epicgames",
    "origin",
    "skype",
    "utorrent",
    "bittorrent",
)


class PerformanceOptimizer:
    """Monitors CPU/RAM/Disk health, startup bloat, and safe maintenance tasks."""

    def __init__(self, target_platform: str | None = None) -> None:
        self.os_name = target_platform or platform.system()

    def get_system_health(self, top_n: int = 8) -> dict[str, Any]:
        """Collect live CPU, RAM, Disk, uptime, top resource hogs, and a 0-100 health score."""
        cpu_percent = psutil.cpu_percent(interval=0.2)
        cpu_cores = psutil.cpu_count(logical=True) or 1
        mem = psutil.virtual_memory()
        uptime_seconds = max(0, int(time.time() - psutil.boot_time()))

        disks: list[dict[str, Any]] = []
        max_disk_pct = 0.0
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
                max_disk_pct = max(max_disk_pct, usage.percent)
                disks.append(
                    {
                        "device": part.device,
                        "mountpoint": part.mountpoint,
                        "fstype": part.fstype,
                        "total_bytes": usage.total,
                        "free_bytes": usage.free,
                        "used_bytes": usage.used,
                        "percent": usage.percent,
                        "total_human": format_bytes(usage.total),
                        "free_human": format_bytes(usage.free),
                    }
                )
            except (PermissionError, OSError):
                continue

        # Gather top processes by memory
        procs: list[dict[str, Any]] = []
        for p in psutil.process_iter(["pid", "name", "memory_info", "cpu_percent"]):
            try:
                info = p.info
                rss = info["memory_info"].rss if info.get("memory_info") else 0
                procs.append(
                    {
                        "pid": info["pid"],
                        "name": info.get("name") or "unknown",
                        "memory_bytes": rss,
                        "memory_human": format_bytes(rss),
                        "cpu_percent": round(float(info.get("cpu_percent") or 0.0), 1),
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue

        top_memory = sorted(procs, key=lambda x: x["memory_bytes"], reverse=True)[:top_n]

        # Compute 0-100 Performance Health Score (100 = optimal)
        score = 100
        recommendations: list[str] = []

        if mem.percent >= 90:
            score -= 30
            recommendations.append("RAM usage is critical (>= 90%). Close heavy browser tabs/apps or reduce startup programs.")
        elif mem.percent >= 75:
            score -= 15
            recommendations.append("RAM usage is elevated (>= 75%). Check the Top Memory Processes list.")

        if cpu_percent >= 85:
            score -= 25
            recommendations.append("CPU utilization is very high (>= 85%). Check background processes.")
        elif cpu_percent >= 65:
            score -= 10
            recommendations.append("CPU load is moderately high (>= 65%).")

        if max_disk_pct >= 90:
            score -= 25
            recommendations.append("A disk partition is >= 90% full. Run SentinelAV Disk Cleanup and Large File Finder.")
        elif max_disk_pct >= 80:
            score -= 10
            recommendations.append("Disk usage is above 80%. Consider cleaning temporary files and duplicates.")

        if uptime_seconds > 14 * 86400:
            score -= 5
            recommendations.append("System has been running for over 14 days. A reboot clears memory leaks and applies pending updates.")

        if not recommendations:
            recommendations.append("System resources look healthy. No immediate performance bottlenecks detected.")

        battery_info = None
        try:
            batt = psutil.sensors_battery()
            if batt is not None:
                battery_info = {
                    "percent": round(batt.percent, 1),
                    "power_plugged": batt.power_plugged,
                }
        except (AttributeError, OSError):
            pass

        return {
            "generated_at": utc_now_iso(),
            "platform": f"{self.os_name} {platform.release()}",
            "health_score": max(0, min(100, score)),
            "cpu": {"percent": cpu_percent, "logical_cores": cpu_cores},
            "memory": {
                "total_bytes": mem.total,
                "available_bytes": mem.available,
                "used_bytes": mem.used,
                "percent": mem.percent,
                "total_human": format_bytes(mem.total),
                "available_human": format_bytes(mem.available),
            },
            "uptime_hours": round(uptime_seconds / 3600.0, 1),
            "battery": battery_info,
            "disks": disks,
            "top_memory_processes": top_memory,
            "recommendations": recommendations,
        }

    def list_startup_apps(self) -> dict[str, Any]:
        """List Windows startup programs and flag optional heavy apps that slow down boot."""
        entries: list[dict[str, Any]] = []

        if self.os_name == "Windows":
            try:
                import winreg  # type: ignore

                keys = [
                    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run"),
                    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run"),
                ]
                for hive, subkey, label in keys:
                    try:
                        with winreg.OpenKey(hive, subkey) as key:
                            idx = 0
                            while True:
                                try:
                                    name, val, _ = winreg.EnumValue(key, idx)
                                    idx += 1
                                    combined = f"{name} {val}".lower()
                                    impact = (
                                        "high"
                                        if any(app in combined for app in COMMON_HEAVY_STARTUP_APPS)
                                        else "normal"
                                    )
                                    entries.append(
                                        {
                                            "name": name,
                                            "command": str(val),
                                            "location": label,
                                            "boot_impact": impact,
                                            "advice": (
                                                "Optional app—disabling in Task Manager -> Startup Apps speeds up boot."
                                                if impact == "high"
                                                else "Standard startup entry."
                                            ),
                                        }
                                    )
                                except OSError:
                                    break
                    except OSError:
                        continue
            except ImportError:
                pass

            startup_dir = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
            if startup_dir.exists() and startup_dir.is_dir():
                for item in startup_dir.iterdir():
                    if item.is_file() and item.name.lower() != "desktop.ini":
                        entries.append(
                            {
                                "name": item.stem,
                                "command": str(item),
                                "location": "Startup Folder",
                                "boot_impact": "normal",
                                "advice": "Shortcut in user Startup folder.",
                            }
                        )

        return {
            "platform": self.os_name,
            "count": len(entries),
            "high_impact_count": sum(1 for e in entries if e["boot_impact"] == "high"),
            "entries": entries,
            "maintenance_commands": self.get_maintenance_commands(),
        }

    @staticmethod
    def get_maintenance_commands() -> list[dict[str, str]]:
        """Return safe built-in Windows maintenance commands (no risky registry cleaners)."""
        return [
            {
                "id": "FLUSH-DNS",
                "title": "Flush DNS Resolver Cache",
                "description": "Clears stale DNS entries to fix slow or broken website lookups.",
                "command": "ipconfig /flushdns",
            },
            {
                "id": "SSD-TRIM",
                "title": "Optimize / TRIM System Drive (C:)",
                "description": "Runs Windows' built-in SSD TRIM or HDD defragmentation safely.",
                "command": "Optimize-Volume -DriveLetter C -ReTrim -Verbose",
            },
            {
                "id": "DISM-CLEANUP",
                "title": "Clean Superseded Windows Update Components",
                "description": "Safely reclaims gigabytes from old Windows Update component backups (Admin).",
                "command": "Dism.exe /Online /Cleanup-Image /StartComponentCleanup",
            },
            {
                "id": "SFC-VERIFY",
                "title": "Verify & Repair Corrupted Windows System Files",
                "description": "Checks Windows system file integrity using Microsoft's built-in tool (Admin).",
                "command": "sfc /scannow",
            },
        ]

    def flush_dns(self) -> dict[str, Any]:
        """Flush DNS cache on Windows."""
        if self.os_name != "Windows":
            return {"ok": False, "message": "DNS flush helper is configured for Windows (`ipconfig /flushdns`)."}
        try:
            proc = subprocess.run(
                ["ipconfig", "/flushdns"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return {"ok": proc.returncode == 0, "message": proc.stdout.strip() or proc.stderr.strip()}
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"ok": False, "message": str(exc)}
