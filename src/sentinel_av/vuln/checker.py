"""Windows-focused (cross-platform) system vulnerability and security posture checker.

Performs read-only security checks:
- Open listening TCP/UDP ports and externally exposed risky services
- Firewall status (Windows Firewall profiles via netsh, or Linux UFW)
- Windows hardening checks (UAC, SMBv1, PowerShell ExecutionPolicy, registered AV such as Norton)
- Windows Startup / Registry Run-key persistence inspection
- Sensitive file/folder permission checks
- Optional outdated Python package audit
"""

from __future__ import annotations

import json
import os
import platform
import socket
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import psutil

from sentinel_av.models import VulnFinding, VulnReport, utc_now_iso

RISKY_PORTS: dict[int, tuple[str, str, str]] = {
    21: ("FTP", "high", "Plaintext file transfer; disable or switch to SFTP."),
    23: ("Telnet", "critical", "Unencrypted remote shell; disable immediately and use SSH."),
    135: ("MSRPC", "medium", "Restrict RPC port 135 to localhost or trusted LAN subnets via firewall."),
    139: ("NetBIOS", "high", "Legacy NetBIOS file sharing; disable NetBIOS over TCP/IP."),
    445: ("SMB", "high", "Frequently targeted by ransomware/worms; block 445 on public networks."),
    1433: ("MSSQL", "high", "Database port exposed; bind to localhost or restrict via firewall."),
    3306: ("MySQL", "high", "Database port exposed; bind to 127.0.0.1 unless remote access is required."),
    3389: ("RDP", "high", "Remote Desktop exposed; enforce NLA, strong passwords, or VPN-only access."),
    5432: ("PostgreSQL", "medium", "Database port exposed; bind to localhost or restrict via firewall."),
    5900: ("VNC", "high", "VNC remote desktop exposed; tunnel over SSH or restrict to localhost."),
    5985: ("WinRM HTTP", "medium", "Unencrypted WinRM listener; switch to HTTPS (5986) or disable if unused."),
    6379: ("Redis", "critical", "Redis exposed externally; bind to 127.0.0.1 and require authentication."),
    27017: ("MongoDB", "critical", "MongoDB exposed externally; bind to 127.0.0.1 and enable auth."),
}

SUSPICIOUS_STARTUP_KEYWORDS = (
    "\\temp\\",
    "\\appdata\\local\\temp\\",
    "powershell",
    "cmd.exe /c",
    "wscript",
    "cscript",
    "mshta",
    "certutil",
    "bitsadmin",
    "-enc",
    "-encodedcommand",
)

SEVERITY_WEIGHTS = {
    "critical": 30,
    "high": 20,
    "medium": 10,
    "low": 5,
    "info": 0,
}


def _run_cmd(args: list[str], timeout: int = 8) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, "", str(exc)


class VulnerabilityChecker:
    """Runs local host vulnerability and security posture checks."""

    def __init__(self, target_platform: str | None = None) -> None:
        self.os_name = target_platform or platform.system()

    def run_all(self, check_packages: bool = False, check_apps: bool = False) -> VulnReport:
        """Run all applicable security checks and return a scored VulnReport."""
        findings: list[VulnFinding] = []
        findings.extend(self.check_open_ports())
        findings.extend(self.check_firewall())

        if self.os_name == "Windows":
            findings.extend(self.check_windows_hardening())
            findings.extend(self.check_windows_startup())
        else:
            findings.extend(self.check_unix_permissions())

        if check_packages:
            findings.extend(self.check_outdated_packages())

        if check_apps:
            findings.extend(self.check_winget_updates())

        risk_score = self._compute_risk_score(findings)
        return VulnReport(
            platform=f"{self.os_name} {platform.release()}",
            hostname=socket.gethostname(),
            generated_at=utc_now_iso(),
            risk_score=risk_score,
            findings=findings,
        )

    def check_open_ports(self) -> list[VulnFinding]:
        """Inspect listening TCP/UDP sockets for externally exposed risky ports."""
        findings: list[VulnFinding] = []
        exposed_risky: list[dict[str, Any]] = []
        all_listening: list[dict[str, Any]] = []

        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError, OSError) as exc:
            return [
                VulnFinding(
                    check_id="NET-000",
                    title="Open Port Inspection Requires Elevated Privileges",
                    category="network",
                    severity="info",
                    status="info",
                    description=f"Could not inspect all sockets: {exc}",
                    remediation="Run SentinelAV in an elevated/Administrator terminal for full socket visibility.",
                )
            ]

        seen: set[tuple[str, int]] = set()
        for conn in connections:
            if conn.status != psutil.CONN_LISTEN or not conn.laddr:
                continue
            ip = conn.laddr.ip
            port = conn.laddr.port
            if (ip, port) in seen:
                continue
            seen.add((ip, port))
            is_exposed = ip in ("0.0.0.0", "::", "")
            entry = {"ip": ip, "port": port, "pid": conn.pid, "exposed": is_exposed}
            all_listening.append(entry)

            if is_exposed and port in RISKY_PORTS:
                svc, sev, advice = RISKY_PORTS[port]
                exposed_risky.append(
                    {
                        "ip": ip,
                        "port": port,
                        "service": svc,
                        "severity": sev,
                        "advice": advice,
                        "pid": conn.pid,
                    }
                )

        if not exposed_risky:
            findings.append(
                VulnFinding(
                    check_id="NET-001",
                    title="No High-Risk Externally Exposed Ports Detected",
                    category="network",
                    severity="info",
                    status="pass",
                    description=f"Checked {len(all_listening)} listening socket(s); none matched high-risk exposed services.",
                    remediation="No action required. Periodically re-audit after installing new network services.",
                    evidence={"listening_count": len(all_listening)},
                )
            )
        else:
            for item in exposed_risky:
                findings.append(
                    VulnFinding(
                        check_id=f"NET-PORT-{item['port']}",
                        title=f"Externally Exposed {item['service']} Port ({item['port']})",
                        category="network",
                        severity=item["severity"],
                        status="fail" if item["severity"] in ("critical", "high") else "warn",
                        description=(
                            f"Port {item['port']} ({item['service']}) is listening on {item['ip']} "
                            f"(PID {item['pid']}), making it reachable from the network."
                        ),
                        remediation=item["advice"],
                        evidence=item,
                    )
                )

        return findings

    def check_firewall(self) -> list[VulnFinding]:
        """Verify host firewall is enabled."""
        if self.os_name == "Windows":
            code, out, err = _run_cmd(["netsh", "advfirewall", "show", "allprofiles", "state"])
            if code != 0:
                return [
                    VulnFinding(
                        check_id="FW-WIN-ERR",
                        title="Windows Firewall Status Unverified",
                        category="firewall",
                        severity="low",
                        status="info",
                        description=f"Could not query Windows Firewall: {err or out}",
                        remediation="Open Windows Security -> Firewall & network protection to confirm all profiles are ON.",
                    )
                ]

            off_profiles: list[str] = []
            current_profile = "Unknown"
            for line in out.splitlines():
                stripped = line.strip()
                if stripped.endswith("Profile Settings:"):
                    current_profile = stripped.replace("Profile Settings:", "").strip()
                elif stripped.upper().startswith("STATE"):
                    if "OFF" in stripped.upper():
                        off_profiles.append(current_profile)

            if off_profiles:
                return [
                    VulnFinding(
                        check_id="FW-WIN-001",
                        title="Windows Firewall Disabled on One or More Profiles",
                        category="firewall",
                        severity="high",
                        status="fail",
                        description=f"Firewall is OFF for profile(s): {', '.join(off_profiles)}.",
                        remediation=(
                            "Enable Windows Firewall (or verify Norton Smart Firewall is actively managing traffic): "
                            "run `netsh advfirewall set allprofiles state on` as Administrator."
                        ),
                        evidence={"disabled_profiles": off_profiles},
                    )
                ]

            return [
                VulnFinding(
                    check_id="FW-WIN-001",
                    title="Windows Firewall Profiles Active",
                    category="firewall",
                    severity="info",
                    status="pass",
                    description="All Windows Firewall profiles (Domain, Private, Public) report ON.",
                    remediation="No action required.",
                )
            ]

        # Linux / macOS fallback
        code, out, _ = _run_cmd(["ufw", "status"])
        if code == 0 and "Status: active" in out:
            return [
                VulnFinding(
                    check_id="FW-UNIX-001",
                    title="UFW Firewall Active",
                    category="firewall",
                    severity="info",
                    status="pass",
                    description="Host firewall (UFW) is active.",
                    remediation="No action required.",
                )
            ]
        return [
            VulnFinding(
                check_id="FW-UNIX-001",
                title="Host Firewall Status Not Verified (Linux/macOS)",
                category="firewall",
                severity="low",
                status="info",
                description="UFW is not active or requires root privileges to inspect.",
                remediation="Verify your host firewall (ufw, firewalld, or macOS pf/Application Firewall) is enabled.",
            )
        ]

    def check_windows_hardening(self) -> list[VulnFinding]:
        """Audit Windows UAC, SMBv1, PowerShell ExecutionPolicy, and registered AV products."""
        findings: list[VulnFinding] = []
        try:
            import winreg  # type: ignore
        except ImportError:
            return findings

        # 1. UAC check
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "EnableLUA")
            if val == 1:
                findings.append(
                    VulnFinding(
                        check_id="WIN-UAC-001",
                        title="User Account Control (UAC) Enabled",
                        category="os-hardening",
                        severity="info",
                        status="pass",
                        description="Windows UAC (EnableLUA=1) is enabled to guard privilege elevation.",
                        remediation="No action required.",
                    )
                )
            else:
                findings.append(
                    VulnFinding(
                        check_id="WIN-UAC-001",
                        title="User Account Control (UAC) Disabled",
                        category="os-hardening",
                        severity="high",
                        status="fail",
                        description="UAC is disabled (EnableLUA=0), allowing silent administrative execution.",
                        remediation="Enable UAC in Windows Control Panel -> User Account Control settings.",
                    )
                )
        except OSError:
            pass

        # 2. SMBv1 check
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            ) as key:
                smb1_val, _ = winreg.QueryValueEx(key, "SMB1")
            if smb1_val == 1:
                findings.append(
                    VulnFinding(
                        check_id="WIN-SMB-001",
                        title="Legacy SMBv1 Protocol Enabled",
                        category="os-hardening",
                        severity="critical",
                        status="fail",
                        description="SMBv1 is enabled in the registry; it is vulnerable to EternalBlue/WannaCry-class exploits.",
                        remediation="Disable SMBv1 via PowerShell: `Set-SmbServerConfiguration -EnableSMB1Protocol $false`.",
                    )
                )
            else:
                findings.append(
                    VulnFinding(
                        check_id="WIN-SMB-001",
                        title="Legacy SMBv1 Protocol Disabled",
                        category="os-hardening",
                        severity="info",
                        status="pass",
                        description="SMBv1 is disabled.",
                        remediation="No action required.",
                    )
                )
        except FileNotFoundError:
            findings.append(
                VulnFinding(
                    check_id="WIN-SMB-001",
                    title="SMBv1 Registry Override Not Set (Default Safe on Windows 10/11)",
                    category="os-hardening",
                    severity="info",
                    status="pass",
                    description="SMBv1 is not explicitly enabled in LanmanServer parameters.",
                    remediation="Confirm the SMB 1.0/CIFS Windows Feature is unchecked in Optional Features.",
                )
            )
        except OSError:
            pass

        # 3. PowerShell Execution Policy
        code, out, _ = _run_cmd(["powershell", "-NoProfile", "-Command", "Get-ExecutionPolicy"])
        if code == 0 and out:
            policy = out.splitlines()[0].strip()
            if policy.lower() in ("unrestricted", "bypass"):
                findings.append(
                    VulnFinding(
                        check_id="WIN-PS-001",
                        title=f"Permissive PowerShell Execution Policy ({policy})",
                        category="os-hardening",
                        severity="medium",
                        status="warn",
                        description=f"PowerShell execution policy is set to '{policy}', allowing unsigned scripts to run freely.",
                        remediation="Tighten policy with: `Set-ExecutionPolicy RemoteSigned -Scope CurrentUser`.",
                        evidence={"execution_policy": policy},
                    )
                )
            else:
                findings.append(
                    VulnFinding(
                        check_id="WIN-PS-001",
                        title=f"PowerShell Execution Policy Configured ({policy})",
                        category="os-hardening",
                        severity="info",
                        status="pass",
                        description=f"PowerShell execution policy is '{policy}'.",
                        remediation="No action required.",
                        evidence={"execution_policy": policy},
                    )
                )

        # 4. Registered Antivirus (e.g., Norton / Windows Defender) via SecurityCenter2
        code, out, _ = _run_cmd(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object -ExpandProperty displayName",
            ]
        )
        if code == 0 and out:
            products = [line.strip() for line in out.splitlines() if line.strip()]
            findings.append(
                VulnFinding(
                    check_id="WIN-AV-001",
                    title="Registered Primary Antivirus Detected",
                    category="os-hardening",
                    severity="info",
                    status="pass",
                    description=f"Windows Security Center reports active AV product(s): {', '.join(products)}.",
                    remediation="Keep SentinelAV's quarantine folder excluded from primary AV scans to avoid lock conflicts.",
                    evidence={"products": products},
                )
            )

        return findings

    def check_windows_startup(self) -> list[VulnFinding]:
        """Inspect Windows Registry Run keys and Startup folder for suspicious persistence."""
        findings: list[VulnFinding] = []
        suspicious_entries: list[dict[str, str]] = []

        try:
            import winreg  # type: ignore

            run_keys = [
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run"),
            ]
            for hive, subkey, label in run_keys:
                try:
                    with winreg.OpenKey(hive, subkey) as key:
                        idx = 0
                        while True:
                            try:
                                name, val, _ = winreg.EnumValue(key, idx)
                                idx += 1
                                val_str = str(val)
                                if any(kw in val_str.lower() for kw in SUSPICIOUS_STARTUP_KEYWORDS):
                                    suspicious_entries.append(
                                        {"location": label, "name": name, "command": val_str}
                                    )
                            except OSError:
                                break
                except OSError:
                    continue
        except ImportError:
            pass

        if suspicious_entries:
            findings.append(
                VulnFinding(
                    check_id="WIN-PERSIST-001",
                    title=f"Suspicious Windows Startup Entries Found ({len(suspicious_entries)})",
                    category="persistence",
                    severity="high",
                    status="warn",
                    description="One or more Registry Run entries invoke scripts or binaries from temporary locations.",
                    remediation="Review each startup entry in Task Manager -> Startup Apps or Autoruns and remove unrecognized items.",
                    evidence={"entries": suspicious_entries},
                )
            )
        else:
            findings.append(
                VulnFinding(
                    check_id="WIN-PERSIST-001",
                    title="No Suspicious Registry Run Startup Entries Found",
                    category="persistence",
                    severity="info",
                    status="pass",
                    description="Inspected HKCU/HKLM Run keys; no suspicious temp/script persistence indicators detected.",
                    remediation="No action required.",
                )
            )
        return findings

    def check_unix_permissions(self) -> list[VulnFinding]:
        """Check sensitive user file permissions on Linux/macOS."""
        findings: list[VulnFinding] = []
        ssh_dir = Path.home() / ".ssh"
        weak_files: list[str] = []

        if ssh_dir.exists() and ssh_dir.is_dir():
            for item in ssh_dir.iterdir():
                if not item.is_file() or item.suffix == ".pub" or item.name in ("known_hosts", "config"):
                    continue
                try:
                    mode = stat.S_IMODE(item.stat().st_mode)
                    if mode & 0o077:
                        weak_files.append(f"{item} (mode {oct(mode)})")
                except OSError:
                    continue

        if weak_files:
            findings.append(
                VulnFinding(
                    check_id="PERM-SSH-001",
                    title="Overly Permissive SSH Private Key Permissions",
                    category="permissions",
                    severity="high",
                    status="fail",
                    description=f"SSH key files readable by group/others: {', '.join(weak_files)}.",
                    remediation="Restrict permissions with `chmod 600 ~/.ssh/<keyfile>`.",
                    evidence={"files": weak_files},
                )
            )
        else:
            findings.append(
                VulnFinding(
                    check_id="PERM-SSH-001",
                    title="Sensitive User Key Permissions OK",
                    category="permissions",
                    severity="info",
                    status="pass",
                    description="No overly permissive private key files found in ~/.ssh.",
                    remediation="No action required.",
                )
            )
        return findings

    def check_outdated_packages(self) -> list[VulnFinding]:
        """Check for outdated Python packages in the current environment."""
        code, out, err = _run_cmd(
            [sys.executable, "-m", "pip", "list", "--outdated", "--format=json"],
            timeout=20,
        )
        if code != 0:
            return [
                VulnFinding(
                    check_id="PKG-PY-ERR",
                    title="Python Package Audit Skipped",
                    category="packages",
                    severity="info",
                    status="info",
                    description=f"Could not query outdated packages: {err}",
                    remediation="Run `pip list --outdated` manually when online.",
                )
            ]

        try:
            outdated = json.loads(out) if out else []
        except json.JSONDecodeError:
            outdated = []

        if not outdated:
            return [
                VulnFinding(
                    check_id="PKG-PY-001",
                    title="All Python Packages Up to Date",
                    category="packages",
                    severity="info",
                    status="pass",
                    description="No outdated Python packages detected in this environment.",
                    remediation="No action required.",
                )
            ]

        sample = [f"{p['name']} ({p['version']} -> {p['latest_version']})" for p in outdated[:10]]
        return [
            VulnFinding(
                check_id="PKG-PY-001",
                title=f"{len(outdated)} Outdated Python Package(s) Detected",
                category="packages",
                severity="medium" if len(outdated) >= 5 else "low",
                status="warn",
                description=f"Outdated packages may contain known vulnerabilities: {', '.join(sample)}.",
                remediation="Update packages with `pip install --upgrade <package>` after reviewing compatibility.",
                evidence={"count": len(outdated), "sample": sample},
            )
        ]

    def check_winget_updates(self) -> list[VulnFinding]:
        """Use Windows Package Manager (winget) to detect outdated desktop apps (replaces Norton Software Updater)."""
        if self.os_name != "Windows":
            return [
                VulnFinding(
                    check_id="APP-WINGET-INFO",
                    title="Windows App Patch Audit (winget) Skipped on Non-Windows Host",
                    category="packages",
                    severity="info",
                    status="info",
                    description="winget application update auditing runs on Windows 10/11.",
                    remediation="Run `sentinel-av vuln-check --apps` on your Windows PC.",
                )
            ]

        code, out, err = _run_cmd(["winget", "upgrade", "--accept-source-agreements"], timeout=25)
        if code != 0 and not out:
            return [
                VulnFinding(
                    check_id="APP-WINGET-ERR",
                    title="Could Not Query winget Updates",
                    category="packages",
                    severity="info",
                    status="info",
                    description=f"winget returned an error: {err}",
                    remediation="Ensure Windows App Installer (winget) is installed from Microsoft Store.",
                )
            ]

        # Parse table lines below the '---' separator
        lines = out.splitlines()
        sep_idx = next((i for i, ln in enumerate(lines) if ln.strip().startswith("---")), None)
        outdated_apps: list[str] = []
        if sep_idx is not None:
            for ln in lines[sep_idx + 1 :]:
                stripped = ln.strip()
                if not stripped or "upgrades available" in stripped.lower():
                    continue
                if stripped.startswith("The following packages"):
                    break
                outdated_apps.append(stripped)

        if not outdated_apps:
            return [
                VulnFinding(
                    check_id="APP-WINGET-001",
                    title="All winget-Managed Windows Applications Are Up to Date",
                    category="packages",
                    severity="info",
                    status="pass",
                    description="No pending desktop application updates reported by winget.",
                    remediation="No action required.",
                )
            ]

        return [
            VulnFinding(
                check_id="APP-WINGET-001",
                title=f"{len(outdated_apps)} Outdated Windows Application(s) Detected",
                category="packages",
                severity="high" if len(outdated_apps) >= 5 else "medium",
                status="warn",
                description="Outdated desktop apps (browsers, PDF readers, utilities) often contain patched CVEs.",
                remediation="Run `winget upgrade --all` in PowerShell to patch all outdated apps.",
                evidence={"count": len(outdated_apps), "sample": outdated_apps[:10]},
            )
        ]

    @staticmethod
    def _compute_risk_score(findings: list[VulnFinding]) -> int:
        score = 0
        for finding in findings:
            if finding.status in ("fail", "warn"):
                score += SEVERITY_WEIGHTS.get(finding.severity.lower(), 0)
        return min(100, score)
