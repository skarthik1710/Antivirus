"""Windows Task Scheduler automation for SentinelAV.

Configures automatic background tasks on Windows so SentinelAV stays fresh
without manual commands:
- Daily Threat Intelligence sync (`sentinel-av intel update`)
- Daily Quick Scan of Downloads (`sentinel-av scan %USERPROFILE%\\Downloads --quarantine`)
- Weekly Vulnerability & winget Patch Audit (`sentinel-av vuln-check --apps`)
"""

from __future__ import annotations

import platform
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ScheduledJobSpec:
    """Definition of an automated SentinelAV scheduled task."""

    task_name: str
    schedule: str  # "DAILY" | "WEEKLY"
    start_time: str  # "HH:MM"
    description: str
    cli_args: str

    def to_schtasks_create_args(self, python_exe: str | None = None) -> list[str]:
        exe = python_exe or sys.executable
        cmd = f'"{exe}" -m sentinel_av.cli {self.cli_args}'
        return [
            "schtasks",
            "/Create",
            "/TN",
            self.task_name,
            "/TR",
            cmd,
            "/SC",
            self.schedule,
            "/ST",
            self.start_time,
            "/F",
        ]

    def to_dict(self, python_exe: str | None = None) -> dict[str, Any]:
        return {
            **asdict(self),
            "schtasks_command": " ".join(self.to_schtasks_create_args(python_exe)),
        }


DEFAULT_SCHEDULED_JOBS: tuple[ScheduledJobSpec, ...] = (
    ScheduledJobSpec(
        task_name="SentinelAV-DailyIntelSync",
        schedule="DAILY",
        start_time="09:00",
        description="Syncs fresh abuse.ch malware hashes, C2 IPs, and phishing domains daily.",
        cli_args="intel update",
    ),
    ScheduledJobSpec(
        task_name="SentinelAV-DailyDownloadsScan",
        schedule="DAILY",
        start_time="12:30",
        description="Scans the Downloads folder daily and quarantines infected files.",
        cli_args=f'scan "{Path.home() / "Downloads"}" --quarantine',
    ),
    ScheduledJobSpec(
        task_name="SentinelAV-WeeklyVulnAudit",
        schedule="WEEKLY",
        start_time="10:00",
        description="Runs a weekly system vulnerability & winget outdated apps audit.",
        cli_args="vuln-check --apps --json-out",
    ),
)


class TaskSchedulerManager:
    """Creates, queries, and removes Windows Task Scheduler jobs for SentinelAV."""

    def __init__(self, target_platform: str | None = None) -> None:
        self.os_name = target_platform or platform.system()

    def list_jobs(self) -> dict[str, Any]:
        """Return configured SentinelAV job definitions and their live registration status on Windows."""
        jobs: list[dict[str, Any]] = []
        for spec in DEFAULT_SCHEDULED_JOBS:
            installed = False
            if self.os_name == "Windows":
                try:
                    proc = subprocess.run(
                        ["schtasks", "/Query", "/TN", spec.task_name],
                        capture_output=True,
                        text=True,
                        timeout=8,
                        check=False,
                    )
                    installed = proc.returncode == 0
                except (OSError, subprocess.TimeoutExpired):
                    installed = False
            jobs.append({**spec.to_dict(), "installed": installed})

        return {
            "platform": self.os_name,
            "supported": self.os_name == "Windows",
            "jobs": jobs,
        }

    def install_all(self) -> list[dict[str, Any]]:
        """Register all SentinelAV background tasks in Windows Task Scheduler."""
        results: list[dict[str, Any]] = []
        for spec in DEFAULT_SCHEDULED_JOBS:
            args = spec.to_schtasks_create_args()
            if self.os_name != "Windows":
                results.append(
                    {
                        "task_name": spec.task_name,
                        "installed": False,
                        "message": "Run on Windows to register in Task Scheduler.",
                        "command": " ".join(args),
                    }
                )
                continue
            try:
                proc = subprocess.run(args, capture_output=True, text=True, timeout=10, check=False)
                results.append(
                    {
                        "task_name": spec.task_name,
                        "installed": proc.returncode == 0,
                        "message": proc.stdout.strip() or proc.stderr.strip() or "OK",
                        "command": " ".join(args),
                    }
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                results.append(
                    {
                        "task_name": spec.task_name,
                        "installed": False,
                        "message": str(exc),
                        "command": " ".join(args),
                    }
                )
        return results

    def remove_all(self) -> list[dict[str, Any]]:
        """Remove all SentinelAV background tasks from Windows Task Scheduler."""
        results: list[dict[str, Any]] = []
        for spec in DEFAULT_SCHEDULED_JOBS:
            if self.os_name != "Windows":
                results.append({"task_name": spec.task_name, "removed": False, "message": "Windows only."})
                continue
            try:
                proc = subprocess.run(
                    ["schtasks", "/Delete", "/TN", spec.task_name, "/F"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                results.append(
                    {
                        "task_name": spec.task_name,
                        "removed": proc.returncode == 0,
                        "message": proc.stdout.strip() or proc.stderr.strip() or "OK",
                    }
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                results.append({"task_name": spec.task_name, "removed": False, "message": str(exc)})
        return results
