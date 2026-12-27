"""Live Process and Network Connection EDR Inspector.

Detects:
- Suspicious parent-child process spawns (e.g., Office apps spawning PowerShell/cmd)
- Malicious or defense-evasion command-line flags
- Processes running directly from Temp directories
- Outbound network connections to known botnet/C2 IPs from Threat Intelligence feeds
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

import psutil

from sentinel_av.config import SentinelConfig
from sentinel_av.models import utc_now_iso
from sentinel_av.threat_intel.feeds import ThreatIntelManager

OFFICE_OR_DOC_PARENTS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "acrord32.exe",
    "acrobat.exe",
    "mspub.exe",
}

SUSPICIOUS_LOLBIN_CHILDREN = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "regsvr32.exe",
    "rundll32.exe",
}

SUSPICIOUS_CMDLINE_PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("-encodedcommand", "high", "Encoded PowerShell command line"),
    ("executionpolicy bypass", "medium", "PowerShell execution policy bypass"),
    ("downloadstring", "high", "In-memory script download pattern"),
    ("vssadmin delete shadows", "critical", "Shadow copy deletion (ransomware indicator)"),
    ("disablerealtimemonitoring", "critical", "Attempt to disable Windows Defender"),
    ("advfirewall set allprofiles state off", "critical", "Attempt to disable Windows Firewall"),
    ("certutil -urlcache", "high", "Certutil LOLBin remote download"),
)

TEMP_PATH_MARKERS = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "/tmp/")


@dataclass
class EDRFinding:
    """A suspicious process or outbound network connection detected by EDR."""

    category: str  # "process-chain" | "process-cmdline" | "process-temp" | "network-c2"
    severity: str  # "critical" | "high" | "medium" | "low"
    pid: int | None
    process_name: str
    title: str
    description: str
    remediation: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EDRReport:
    """Snapshot report from ProcessNetworkInspector."""

    generated_at: str
    processes_inspected: int
    connections_inspected: int
    malicious_ips_loaded: int
    findings: list[EDRFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "processes_inspected": self.processes_inspected,
            "connections_inspected": self.connections_inspected,
            "malicious_ips_loaded": self.malicious_ips_loaded,
            "findings": [f.to_dict() for f in self.findings],
        }


class ProcessNetworkInspector:
    """Inspects running processes and active network connections for threats."""

    def __init__(
        self,
        config: SentinelConfig | None = None,
        threat_intel: ThreatIntelManager | None = None,
    ) -> None:
        self.config = config or SentinelConfig()
        self.threat_intel = threat_intel or ThreatIntelManager(self.config)

    def inspect(self) -> EDRReport:
        """Run a full live process + outbound network connection inspection."""
        findings: list[EDRFinding] = []
        malicious_ips = self.threat_intel.load_malicious_ips()

        proc_findings, proc_count, pid_names = self._inspect_processes()
        findings.extend(proc_findings)

        net_findings, conn_count = self._inspect_connections(malicious_ips, pid_names)
        findings.extend(net_findings)

        return EDRReport(
            generated_at=utc_now_iso(),
            processes_inspected=proc_count,
            connections_inspected=conn_count,
            malicious_ips_loaded=len(malicious_ips),
            findings=findings,
        )

    def _inspect_processes(self) -> tuple[list[EDRFinding], int, dict[int, str]]:
        findings: list[EDRFinding] = []
        pid_names: dict[int, str] = {}
        proc_records: list[dict[str, Any]] = []

        for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline"]):
            try:
                info = proc.info
                pid = int(info["pid"])
                name = str(info.get("name") or "")
                pid_names[pid] = name
                proc_records.append(info)
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue

        for info in proc_records:
            pid = int(info["pid"])
            ppid = info.get("ppid")
            name = str(info.get("name") or "")
            name_l = name.lower()
            exe = str(info.get("exe") or "")
            cmdline_list = info.get("cmdline") or []
            cmdline = " ".join(str(x) for x in cmdline_list)
            cmdline_l = cmdline.lower()

            # 1. Suspicious Office/Document -> LOLBin parent-child spawn
            parent_name = pid_names.get(ppid, "") if ppid is not None else ""
            if parent_name.lower() in OFFICE_OR_DOC_PARENTS and name_l in SUSPICIOUS_LOLBIN_CHILDREN:
                findings.append(
                    EDRFinding(
                        category="process-chain",
                        severity="critical",
                        pid=pid,
                        process_name=name,
                        title=f"Suspicious Spawn: {parent_name} -> {name}",
                        description=(
                            f"Document application '{parent_name}' (PID {ppid}) spawned "
                            f"scripting/shell utility '{name}' (PID {pid})."
                        ),
                        remediation="Inspect the command line immediately and terminate the process if unexpected.",
                        details={"ppid": ppid, "parent_name": parent_name, "cmdline": cmdline[:300]},
                    )
                )

            # 2. Suspicious command-line indicators
            for marker, severity, label in SUSPICIOUS_CMDLINE_PATTERNS:
                if marker in cmdline_l:
                    findings.append(
                        EDRFinding(
                            category="process-cmdline",
                            severity=severity,
                            pid=pid,
                            process_name=name,
                            title=f"{label} ({name})",
                            description=f"Process PID {pid} matched suspicious command-line marker '{marker}'.",
                            remediation="Verify whether this command was intentionally triggered by you or an admin tool.",
                            details={"marker": marker, "cmdline": cmdline[:300]},
                        )
                    )
                    break

            # 3. Executable running directly out of Temp directory
            exe_l = exe.lower()
            if exe_l and any(m in exe_l for m in TEMP_PATH_MARKERS):
                findings.append(
                    EDRFinding(
                        category="process-temp",
                        severity="medium",
                        pid=pid,
                        process_name=name,
                        title=f"Executable Running from Temp Folder ({name})",
                        description=f"Process PID {pid} is executing from temporary directory: {exe}",
                        remediation="Legitimate installers sometimes use Temp, but persistent apps should not. Scan the binary with SentinelAV.",
                        details={"exe": exe},
                    )
                )

        return findings, len(proc_records), pid_names

    def _inspect_connections(
        self,
        malicious_ips: set[str],
        pid_names: dict[int, str],
    ) -> tuple[list[EDRFinding], int]:
        findings: list[EDRFinding] = []
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError, OSError):
            return findings, 0

        inspected = 0
        for conn in connections:
            if not conn.raddr:
                continue
            inspected += 1
            remote_ip = conn.raddr.ip
            remote_port = conn.raddr.port
            if remote_ip in malicious_ips:
                proc_name = pid_names.get(conn.pid, "unknown") if conn.pid else "unknown"
                findings.append(
                    EDRFinding(
                        category="network-c2",
                        severity="critical",
                        pid=conn.pid,
                        process_name=proc_name,
                        title=f"Outbound Connection to Known Malicious C2 IP ({remote_ip})",
                        description=(
                            f"Process '{proc_name}' (PID {conn.pid}) is connected to {remote_ip}:{remote_port}, "
                            "which appears on the Feodo Tracker botnet C2 blocklist."
                        ),
                        remediation="Disconnect from the network, terminate the PID, and scan its executable immediately.",
                        details={
                            "remote_ip": remote_ip,
                            "remote_port": remote_port,
                            "status": conn.status,
                        },
                    )
                )

        return findings, inspected
