"""Command-line interface for SentinelAV."""

from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path

import click
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sentinel_av import __version__
from sentinel_av.breach.checker import check_password_breach, scan_exposed_secrets
from sentinel_av.canary.shield import RansomwareCanaryShield
from sentinel_av.config import SentinelConfig
from sentinel_av.edr.inspector import ProcessNetworkInspector
from sentinel_av.hardening.windows import HostsShield, WindowsHardeningManager
from sentinel_av.monitor.watcher import FolderMonitor
from sentinel_av.network.lan_scanner import NetworkSecurityScanner
from sentinel_av.quarantine.vault import QuarantineVault
from sentinel_av.scanner.engine import FileScanner, generate_eicar_bytes
from sentinel_av.scheduler.tasks import TaskSchedulerManager
from sentinel_av.threat_intel.feeds import ThreatIntelManager
from sentinel_av.tuneup.disk_cleaner import DiskCleaner
from sentinel_av.tuneup.performance import PerformanceOptimizer
from sentinel_av.tuneup.privacy import PrivacyAuditor
from sentinel_av.vuln.checker import VulnerabilityChecker
from sentinel_av.web.app import create_app

console = Console()


def _severity_color(severity: str) -> str:
    return {
        "critical": "bold red",
        "high": "red",
        "medium": "yellow",
        "low": "cyan",
        "info": "green",
    }.get(severity.lower(), "white")


@click.group()
@click.version_option(version=__version__, prog_name="sentinel-av")
def cli() -> None:
    """SentinelAV: Personal Antivirus, EDR, Ransomware Canary & Windows Vulnerability Auditor."""


@cli.command("scan")
@click.argument("target", type=click.Path(exists=True))
@click.option("--no-recursive", is_flag=True, help="Do not recurse into subdirectories.")
@click.option(
    "--quarantine",
    "auto_quarantine",
    is_flag=True,
    help="Automatically move infected files to the quarantine vault.",
)
@click.option("--json-out", is_flag=True, help="Print raw JSON output.")
def scan_cmd(target: str, no_recursive: bool, auto_quarantine: bool, json_out: bool) -> None:
    """Scan a file or directory for malware signatures, YARA rules, and heuristics."""
    config = SentinelConfig()
    scanner = FileScanner(config)
    vault = QuarantineVault(config)

    summary = scanner.scan_path(target, recursive=not no_recursive)

    if auto_quarantine:
        for res in summary.results:
            if res.status == "infected" and Path(res.file_path).exists():
                reason = ", ".join(f.rule_name for f in res.findings) or "Detected threat"
                severity = res.findings[0].severity if res.findings else "high"
                entry = vault.quarantine_file(res.file_path, reason=reason, severity=severity)
                res.quarantined = True
                res.quarantine_id = entry.quarantine_id

    if json_out:
        click.echo(json.dumps(summary.to_dict(), indent=2))
        return

    console.print(
        Panel(
            f"[bold]Target:[/bold] {summary.target}\n"
            f"[bold]Files Scanned:[/bold] {summary.files_scanned}  |  "
            f"[bold]Skipped:[/bold] {summary.files_skipped}  |  "
            f"[bold red]Threats:[/bold red] {summary.threats_found}  |  "
            f"[bold yellow]Suspicious:[/bold yellow] {summary.suspicious_found}",
            title="SentinelAV Scan Summary",
            border_style="red" if summary.threats_found else "green",
        )
    )

    flagged = [r for r in summary.results if r.status in ("infected", "suspicious", "error")]
    if flagged:
        table = Table(title="Flagged Files")
        table.add_column("Status", style="bold")
        table.add_column("File")
        table.add_column("Detections")
        table.add_column("Quarantined")
        for res in flagged:
            det_text = (
                "; ".join(f"[{f.engine}] {f.rule_name} ({f.severity})" for f in res.findings)
                if res.findings
                else (res.error or "-")
            )
            status_style = "bold red" if res.status == "infected" else "yellow"
            table.add_row(
                f"[{status_style}]{res.status.upper()}[/{status_style}]",
                res.file_path,
                det_text,
                res.quarantine_id or "No",
            )
        console.print(table)
    else:
        console.print("[bold green]No threats or suspicious files detected.[/bold green]")


@cli.command("vuln-check")
@click.option("--packages", is_flag=True, help="Also check for outdated Python packages.")
@click.option("--apps", is_flag=True, help="Also check outdated Windows desktop apps via winget.")
@click.option("--json-out", is_flag=True, help="Print raw JSON output.")
def vuln_check_cmd(packages: bool, apps: bool, json_out: bool) -> None:
    """Run a system vulnerability and security posture audit."""
    checker = VulnerabilityChecker()
    report = checker.run_all(check_packages=packages, check_apps=apps)

    if json_out:
        click.echo(json.dumps(report.to_dict(), indent=2))
        return

    risk_color = "green" if report.risk_score < 25 else "yellow" if report.risk_score < 60 else "red"
    console.print(
        Panel(
            f"[bold]Host:[/bold] {report.hostname} ({report.platform})\n"
            f"[bold]Risk Score:[/bold] [{risk_color}]{report.risk_score}/100[/{risk_color}]",
            title="SentinelAV System Vulnerability Audit",
            border_style=risk_color,
        )
    )

    table = Table(show_lines=True)
    table.add_column("ID", style="dim")
    table.add_column("Status", style="bold")
    table.add_column("Severity")
    table.add_column("Check")
    table.add_column("Remediation")

    for finding in report.findings:
        sev_col = _severity_color(finding.severity)
        status_col = "green" if finding.status == "pass" else "red" if finding.status == "fail" else "yellow"
        table.add_row(
            finding.check_id,
            f"[{status_col}]{finding.status.upper()}[/{status_col}]",
            f"[{sev_col}]{finding.severity.upper()}[/{sev_col}]",
            f"{finding.title}\n[dim]{finding.description}[/dim]",
            finding.remediation,
        )
    console.print(table)


@cli.command("edr")
@click.option("--json-out", is_flag=True, help="Print raw JSON output.")
def edr_cmd(json_out: bool) -> None:
    """Inspect live running processes and outbound network connections for threats."""
    inspector = ProcessNetworkInspector()
    report = inspector.inspect()

    if json_out:
        click.echo(json.dumps(report.to_dict(), indent=2))
        return

    console.print(
        Panel(
            f"[bold]Processes Inspected:[/bold] {report.processes_inspected}  |  "
            f"[bold]Outbound Connections:[/bold] {report.connections_inspected}  |  "
            f"[bold]C2 Blocklist IPs:[/bold] {report.malicious_ips_loaded}  |  "
            f"[bold red]Findings:[/bold red] {len(report.findings)}",
            title="SentinelAV Process & Network EDR",
            border_style="red" if report.findings else "green",
        )
    )

    if not report.findings:
        console.print("[bold green]No suspicious processes or C2 network connections detected.[/bold green]")
        return

    table = Table(show_lines=True)
    table.add_column("Severity", style="bold")
    table.add_column("Category")
    table.add_column("PID / Process")
    table.add_column("Finding")
    table.add_column("Remediation")
    for f in report.findings:
        col = _severity_color(f.severity)
        table.add_row(
            f"[{col}]{f.severity.upper()}[/{col}]",
            f.category,
            f"{f.pid or '-'} / {f.process_name}",
            f"{f.title}\n[dim]{f.description}[/dim]",
            f.remediation,
        )
    console.print(table)


@cli.group("intel")
def intel_group() -> None:
    """Manage live Threat Intelligence feeds (abuse.ch & VirusTotal)."""


@intel_group.command("update")
def intel_update_cmd() -> None:
    """Sync fresh malware hashes, botnet C2 IPs, and phishing/malware domains from abuse.ch."""
    mgr = ThreatIntelManager()
    console.print("[cyan]Syncing live threat intelligence feeds from abuse.ch...[/cyan]")
    res = mgr.sync_all_feeds()
    console.print(
        Panel(
            f"[bold]MalwareBazaar SHA-256 Hashes:[/bold] {res['hashes_loaded']}\n"
            f"[bold]Feodo Tracker C2 IPs:[/bold] {res['malicious_ips_loaded']}\n"
            f"[bold]URLhaus Malicious Domains:[/bold] {res['malicious_domains_loaded']}\n"
            f"[bold]Errors:[/bold] {', '.join(res['errors']) if res['errors'] else 'None'}",
            title="Threat Intelligence Sync Complete",
            border_style="green" if not res["errors"] else "yellow",
        )
    )


@intel_group.command("check-hash")
@click.argument("sha256_hex")
def intel_check_hash_cmd(sha256_hex: str) -> None:
    """Check a SHA-256 hash against local feeds and optional VirusTotal (VT_API_KEY)."""
    scanner = FileScanner()
    local = scanner.hash_db.lookup(sha256_hex)
    if local:
        console.print(f"[bold red]LOCAL MATCH:[/bold red] {local.rule_name} ({local.severity}) - {local.description}")
    else:
        console.print("[green]No match in local/feed hash database.[/green]")

    mgr = ThreatIntelManager()
    vt = mgr.lookup_virustotal(sha256_hex)
    console.print(f"[cyan]VirusTotal:[/cyan] {json.dumps(vt, indent=2)}")


@cli.group("canary")
def canary_group() -> None:
    """Deploy and watch Ransomware Canary tripwire files."""


@canary_group.command("watch")
@click.argument("paths", nargs=-1, required=True, type=click.Path(exists=True, file_okay=False))
@click.option(
    "--auto-contain",
    is_flag=True,
    help="Suspend non-system processes holding open handles if a canary is altered.",
)
def canary_watch_cmd(paths: tuple[str, ...], auto_contain: bool) -> None:
    """Deploy decoy canary files and watch them in real time for ransomware activity."""
    shield = RansomwareCanaryShield()

    def _on_alert(alert) -> None:
        console.print(
            f"[bold red][RANSOMWARE ALERT][/bold red] {alert.message} "
            f"(Contained PIDs: {alert.contained_pids or 'none'})"
        )

    shield.add_listener(_on_alert)
    watched = shield.start(list(paths), auto_contain=auto_contain)
    console.print(
        Panel(
            f"Protected Folders: {', '.join(watched)}\n"
            f"Deployed Canaries: {len(shield.deployed_canaries)}\n"
            f"Auto-Contain: {'ENABLED' if auto_contain else 'DISABLED'}\n"
            "Press Ctrl+C to stop.",
            title="SentinelAV Ransomware Canary Shield",
            border_style="cyan",
        )
    )
    try:
        while shield.is_running:
            time.sleep(0.5)
    except KeyboardInterrupt:
        shield.stop()
        console.print("\n[yellow]Canary shield stopped.[/yellow]")


@cli.group("harden")
def harden_group() -> None:
    """Inspect and apply Windows Defender & OS hardening controls + hosts domain blocker."""


@harden_group.command("status")
def harden_status_cmd() -> None:
    """Show Windows Defender live status and recommended hardening commands."""
    mgr = WindowsHardeningManager()
    data = mgr.get_defender_status()
    if data.get("status"):
        console.print(Panel(json.dumps(data["status"], indent=2), title="Windows Defender Live Status", border_style="cyan"))
    elif data.get("message") or data.get("error"):
        console.print(f"[yellow]{data.get('message') or data.get('error')}[/yellow]")

    table = Table(title="Recommended Windows Hardening Controls", show_lines=True)
    table.add_column("ID", style="cyan")
    table.add_column("Control")
    table.add_column("Admin?")
    table.add_column("PowerShell Command")
    for c in data["controls"]:
        table.add_row(
            c["control_id"],
            f"{c['title']}\n[dim]{c['description']}[/dim]",
            "Yes" if c["requires_admin"] else "No",
            c["powershell_command"],
        )
    console.print(table)


@harden_group.command("apply")
@click.option("--control", "controls", multiple=True, help="Specific control ID(s) to apply (default: all).")
def harden_apply_cmd(controls: tuple[str, ...]) -> None:
    """Apply Windows Defender & OS hardening controls (run PowerShell as Administrator)."""
    mgr = WindowsHardeningManager()
    results = mgr.apply_controls(list(controls) if controls else None)
    for r in results:
        tag = "[green]APPLIED[/green]" if r["applied"] else "[yellow]SKIPPED/FAILED[/yellow]"
        console.print(f"{tag} {r['control_id']}: {r['message']}")


@harden_group.command("block-domains")
@click.option("--remove", is_flag=True, help="Remove SentinelAV's blocklist section from the hosts file.")
def harden_block_domains_cmd(remove: bool) -> None:
    """Apply or remove the URLhaus malicious-domain blocklist in the system hosts file (Admin)."""
    if remove:
        res = HostsShield.remove_blocklist()
        console.print(f"[yellow]Hosts blocklist removal result:[/yellow] {res}")
        return
    intel = ThreatIntelManager()
    domains = intel.load_malicious_domains()
    if not domains:
        console.print("[yellow]No cached domains found. Run `sentinel-av intel update` first.[/yellow]")
        return
    res = HostsShield.apply_blocklist(domains)
    console.print(f"[green]Blocked {res['domains_blocked']} malicious domains in {res['hosts_path']}[/green]")


@cli.command("monitor")
@click.argument("paths", nargs=-1, required=True, type=click.Path(exists=True, file_okay=False))
@click.option(
    "--auto-quarantine",
    is_flag=True,
    help="Automatically quarantine infected files detected in real time.",
)
def monitor_cmd(paths: tuple[str, ...], auto_quarantine: bool) -> None:
    """Watch one or more folders in real time and scan new/modified files."""
    config = SentinelConfig()
    monitor = FolderMonitor(config)

    def _on_event(res) -> None:
        if res.status == "infected":
            rules = ", ".join(f.rule_name for f in res.findings)
            q_msg = f" -> QUARANTINED ({res.quarantine_id})" if res.quarantined else ""
            console.print(f"[bold red][THREAT][/bold red] {res.file_path} ({rules}){q_msg}")
        elif res.status == "suspicious":
            rules = ", ".join(f.rule_name for f in res.findings)
            console.print(f"[bold yellow][SUSPICIOUS][/bold yellow] {res.file_path} ({rules})")
        elif res.status == "clean":
            console.print(f"[dim][CLEAN][/dim] {res.file_path}")

    monitor.add_listener(_on_event)
    watched = monitor.start(list(paths), auto_quarantine=auto_quarantine)
    console.print(
        Panel(
            f"Watching: {', '.join(watched)}\n"
            f"Auto-Quarantine: {'ENABLED' if auto_quarantine else 'DISABLED'}\n"
            "Press Ctrl+C to stop.",
            title="SentinelAV Real-Time Monitor",
            border_style="cyan",
        )
    )
    try:
        while monitor.is_running:
            time.sleep(0.5)
    except KeyboardInterrupt:
        monitor.stop()
        console.print("\n[yellow]Monitor stopped.[/yellow]")


@cli.group("quarantine")
def quarantine_group() -> None:
    """Manage files isolated in the Quarantine Vault."""


@quarantine_group.command("list")
def quarantine_list_cmd() -> None:
    """List all quarantined files."""
    vault = QuarantineVault()
    entries = vault.list_entries()
    if not entries:
        console.print("[green]Quarantine vault is empty.[/green]")
        return

    table = Table(title="Quarantine Vault")
    table.add_column("ID", style="cyan")
    table.add_column("Original Name")
    table.add_column("Severity")
    table.add_column("Reason")
    table.add_column("Quarantined At")
    for e in entries:
        col = _severity_color(e.severity)
        table.add_row(
            e.quarantine_id,
            e.original_name,
            f"[{col}]{e.severity.upper()}[/{col}]",
            e.reason,
            e.quarantined_at,
        )
    console.print(table)


@quarantine_group.command("restore")
@click.argument("quarantine_id")
@click.option("--dest", type=click.Path(), default=None, help="Optional custom restore path.")
def quarantine_restore_cmd(quarantine_id: str, dest: str | None) -> None:
    """Restore a quarantined file back to disk."""
    vault = QuarantineVault()
    restored = vault.restore_file(quarantine_id, destination=dest)
    console.print(f"[green]Restored {quarantine_id} to {restored}[/green]")


@quarantine_group.command("delete")
@click.argument("quarantine_id")
def quarantine_delete_cmd(quarantine_id: str) -> None:
    """Permanently delete a quarantined file from the vault."""
    vault = QuarantineVault()
    if vault.delete_entry(quarantine_id):
        console.print(f"[yellow]Permanently deleted {quarantine_id} from quarantine.[/yellow]")
    else:
        console.print(f"[red]Entry not found: {quarantine_id}[/red]")


@cli.command("add-hash")
@click.argument("sha256_hex")
@click.option("--name", required=True, help="Threat signature name.")
@click.option("--severity", default="high", help="Severity: critical, high, medium, low.")
def add_hash_cmd(sha256_hex: str, name: str, severity: str) -> None:
    """Add a custom SHA-256 malware hash to your local signature database."""
    scanner = FileScanner()
    scanner.hash_db.add_custom_signature(sha256_hex, name=name, severity=severity)
    console.print(f"[green]Added custom signature '{name}' ({sha256_hex}).[/green]")


@cli.command("eicar-test")
def eicar_test_cmd() -> None:
    """Run a safe EICAR self-test in a temporary directory and clean up immediately."""
    scanner = FileScanner()
    with tempfile.TemporaryDirectory(prefix="sentinel_av_eicar_") as tmpdir:
        test_file = Path(tmpdir) / "eicar_test.txt"
        test_file.write_bytes(generate_eicar_bytes())
        result = scanner.scan_file(test_file)
    if result.status == "infected":
        console.print(
            f"[bold green]PASS:[/bold green] SentinelAV detected EICAR test file "
            f"({', '.join(f.rule_name for f in result.findings)})."
        )
    else:
        console.print("[bold red]FAIL:[/bold red] EICAR test file was not detected.")


@cli.group("tuneup")
def tuneup_group() -> None:
    """PC Performance Health, Disk Cleanup, Duplicate Finder, Startup Manager & Privacy Audit."""


@tuneup_group.command("health")
def tuneup_health_cmd() -> None:
    """Show CPU, RAM, Disk health score, top memory hogs, and optimization tips."""
    opt = PerformanceOptimizer()
    data = opt.get_system_health()
    score = data["health_score"]
    color = "green" if score >= 80 else "yellow" if score >= 55 else "red"
    console.print(
        Panel(
            f"[bold]Performance Health Score:[/bold] [{color}]{score}/100[/{color}]\n"
            f"[bold]CPU:[/bold] {data['cpu']['percent']}% ({data['cpu']['logical_cores']} cores)  |  "
            f"[bold]RAM:[/bold] {data['memory']['percent']}% ({data['memory']['available_human']} free of {data['memory']['total_human']})\n"
            f"[bold]Uptime:[/bold] {data['uptime_hours']} hours\n"
            f"[bold]Recommendations:[/bold]\n- " + "\n- ".join(data["recommendations"]),
            title="SentinelAV PC Performance Health",
            border_style=color,
        )
    )
    table = Table(title="Top Memory-Consuming Processes")
    table.add_column("PID", style="dim")
    table.add_column("Process")
    table.add_column("RAM Used")
    for p in data["top_memory_processes"]:
        table.add_row(str(p["pid"]), p["name"], p["memory_human"])
    console.print(table)


@tuneup_group.command("disk-clean")
@click.option("--apply", is_flag=True, help="Actually delete safe temp/cache files (default is dry-run).")
def tuneup_disk_clean_cmd(apply: bool) -> None:
    """Scan (or clean with --apply) temporary files and browser/package caches."""
    cleaner = DiskCleaner()
    report = cleaner.scan_or_clean(apply=apply)
    mode = "CLEANED" if apply else "DRY-RUN PREVIEW"
    console.print(
        Panel(
            f"[bold]Mode:[/bold] {mode}\n"
            f"[bold]Junk Files Found:[/bold] {report.total_files} ({report.total_human})\n"
            f"[bold]Space Freed:[/bold] {report.freed_human}",
            title="SentinelAV Disk Cleanup",
            border_style="green" if apply else "cyan",
        )
    )
    table = Table()
    table.add_column("Category")
    table.add_column("Files")
    table.add_column("Size")
    table.add_column("Path", style="dim")
    for c in report.categories:
        table.add_row(c.category, str(c.file_count), c.size_human, c.path)
    console.print(table)
    if not apply and report.total_files > 0:
        console.print("[yellow]Tip: Run `sentinel-av tuneup disk-clean --apply` to delete these temporary files.[/yellow]")


@tuneup_group.command("large-files")
@click.argument("directory", type=click.Path(exists=True, file_okay=False))
@click.option("--min-mb", default=100.0, show_default=True, help="Minimum file size in MB.")
def tuneup_large_files_cmd(directory: str, min_mb: float) -> None:
    """Find the largest files in a folder to reclaim disk space."""
    items = DiskCleaner.find_large_files(directory, min_size_mb=min_mb)
    if not items:
        console.print(f"[green]No files larger than {min_mb} MB found in {directory}.[/green]")
        return
    table = Table(title=f"Large Files (>= {min_mb} MB)")
    table.add_column("Size", style="bold yellow")
    table.add_column("Path")
    for it in items:
        table.add_row(it["size_human"], it["path"])
    console.print(table)


@tuneup_group.command("duplicates")
@click.argument("directory", type=click.Path(exists=True, file_okay=False))
def tuneup_duplicates_cmd(directory: str) -> None:
    """Find exact duplicate files (by size + SHA-256) in a folder."""
    res = DiskCleaner.find_duplicates(directory)
    console.print(
        Panel(
            f"[bold]Duplicate Groups:[/bold] {res['duplicate_groups']}  |  "
            f"[bold yellow]Reclaimable Space:[/bold yellow] {res['reclaimable_human']}",
            title="SentinelAV Duplicate File Finder",
            border_style="cyan",
        )
    )
    for g in res["groups"][:15]:
        console.print(f"[bold]{g['size_human']}[/bold] (wasted {g['wasted_human']}):")
        for fp in g["files"]:
            console.print(f"  - {fp}")


@tuneup_group.command("startup")
def tuneup_startup_cmd() -> None:
    """List Windows startup programs and safe maintenance commands."""
    opt = PerformanceOptimizer()
    data = opt.list_startup_apps()
    table = Table(title=f"Startup Programs ({data['count']} found, {data['high_impact_count']} high-impact)")
    table.add_column("Name")
    table.add_column("Impact")
    table.add_column("Location")
    table.add_column("Advice")
    for e in data["entries"]:
        col = "yellow" if e["boot_impact"] == "high" else "green"
        table.add_row(e["name"], f"[{col}]{e['boot_impact'].upper()}[/{col}]", e["location"], e["advice"])
    console.print(table)


@tuneup_group.command("privacy")
def tuneup_privacy_cmd() -> None:
    """Audit Windows Advertising ID, Telemetry, and Privacy settings."""
    auditor = PrivacyAuditor()
    data = auditor.audit()
    table = Table(title="SentinelAV Privacy & Telemetry Audit", show_lines=True)
    table.add_column("ID", style="dim")
    table.add_column("Status")
    table.add_column("Check")
    table.add_column("Remediation")
    for c in data["checks"]:
        col = "green" if c["status"] == "pass" else "yellow"
        table.add_row(
            c["id"],
            f"[{col}]{c['status'].upper()}[/{col}]",
            f"{c['title']}\n[dim]{c['description']}[/dim]",
            c["remediation"],
        )
    console.print(table)


@cli.group("network")
def network_group() -> None:
    """Wi-Fi encryption audit, home LAN device discovery, and trusted device allowlist."""


@network_group.command("scan")
def network_scan_cmd() -> None:
    """Audit Wi-Fi security and list devices discovered on your local network."""
    scanner = NetworkSecurityScanner()
    data = scanner.scan()
    wifi = data["wifi"]
    console.print(
        Panel(
            f"[bold]Wi-Fi:[/bold] {wifi.get('ssid') or wifi.get('message', 'N/A')} "
            f"({wifi.get('authentication', 'N/A')} / {wifi.get('cipher', 'N/A')})\n"
            f"[bold]LAN Devices:[/bold] {data['lan_devices_count']} "
            f"(Unknown: {data['unknown_devices_count']})\n"
            f"[bold]DNS Tip:[/bold] {data['dns_tip']}",
            title="SentinelAV Wi-Fi & LAN Security",
            border_style="red" if wifi.get("status") == "fail" else "cyan",
        )
    )
    if data["devices"]:
        table = Table(title="Discovered LAN Devices")
        table.add_column("IP")
        table.add_column("MAC Address")
        table.add_column("Status")
        table.add_column("Label")
        for d in data["devices"]:
            st = "[green]TRUSTED[/green]" if d["trusted"] else "[yellow]UNKNOWN[/yellow]"
            table.add_row(d["ip"], d["mac"], st, d["label"])
        console.print(table)


@network_group.command("trust")
@click.argument("mac_address")
@click.option("--label", default="Trusted Home Device", show_default=True)
def network_trust_cmd(mac_address: str, label: str) -> None:
    """Add a device MAC address to your trusted home network allowlist."""
    res = NetworkSecurityScanner().trust_device(mac_address, label=label)
    console.print(f"[green]Trusted {res['mac']} as '{res['label']}' (total trusted: {res['trusted_count']}).[/green]")


@cli.group("breach")
def breach_group() -> None:
    """Privacy-preserving Password Breach Check (HIBP k-Anonymity) & Exposed Secrets Scanner."""


@breach_group.command("check-password")
def breach_check_password_cmd() -> None:
    """Securely check a password's strength and HIBP breach count (password is never sent or stored)."""
    pw = click.prompt("Enter password to check (hidden)", hide_input=True)
    res = check_password_breach(pw)
    st = res["strength"]
    color = "red" if res.get("pwned") else "green"
    console.print(
        Panel(
            f"[bold]Local Strength:[/bold] {st['score']}/100 ({st['rating'].upper()}, {st['entropy_bits']} bits entropy)\n"
            f"[bold]Breach Status:[/bold] [{color}]{res['advice']}[/{color}]\n"
            f"[bold]Feedback:[/bold] {', '.join(st['feedback'])}",
            title="SentinelAV Password Hygiene & Breach Check",
            border_style=color,
        )
    )


@breach_group.command("scan-exposed")
@click.argument("directory", type=click.Path(exists=True, file_okay=False))
def breach_scan_exposed_cmd(directory: str) -> None:
    """Scan a folder (e.g., Desktop or Downloads) for accidentally exposed plaintext passwords/keys."""
    res = scan_exposed_secrets(directory)
    console.print(
        Panel(
            f"[bold]Directory:[/bold] {res['directory']}\n"
            f"[bold]Files Scanned:[/bold] {res['files_scanned']}  |  "
            f"[bold red]Exposed Files:[/bold red] {res['exposed_count']}",
            title="SentinelAV Exposed Secrets Audit",
            border_style="red" if res["exposed_count"] else "green",
        )
    )
    for f in res["findings"]:
        console.print(f"[yellow]- {f['file_path']}[/yellow]: {', '.join(f['reasons'])}")


@cli.group("schedule")
def schedule_group() -> None:
    """Manage automated Windows Task Scheduler background scans and feed updates."""


@schedule_group.command("status")
def schedule_status_cmd() -> None:
    """Show SentinelAV automated background tasks and their Windows registration status."""
    data = TaskSchedulerManager().list_jobs()
    table = Table(title="SentinelAV Automated Background Tasks", show_lines=True)
    table.add_column("Task Name", style="cyan")
    table.add_column("Schedule")
    table.add_column("Installed?")
    table.add_column("Description")
    for j in data["jobs"]:
        st = "[green]YES[/green]" if j["installed"] else "[yellow]NO[/yellow]"
        table.add_row(j["task_name"], f"{j['schedule']} @ {j['start_time']}", st, j["description"])
    console.print(table)


@schedule_group.command("install")
def schedule_install_cmd() -> None:
    """Register daily feed sync, daily Downloads scan, and weekly vulnerability audit in Windows Task Scheduler."""
    for r in TaskSchedulerManager().install_all():
        tag = "[green]INSTALLED[/green]" if r["installed"] else "[yellow]SKIPPED/FAILED[/yellow]"
        console.print(f"{tag} {r['task_name']}: {r['message']}")


@schedule_group.command("remove")
def schedule_remove_cmd() -> None:
    """Remove all SentinelAV tasks from Windows Task Scheduler."""
    for r in TaskSchedulerManager().remove_all():
        tag = "[yellow]REMOVED[/yellow]" if r["removed"] else "[dim]NOT FOUND/SKIPPED[/dim]"
        console.print(f"{tag} {r['task_name']}: {r['message']}")


@cli.command("dashboard")
@click.option("--host", default="127.0.0.1", show_default=True, help="Host interface to bind.")
@click.option("--port", default=8765, show_default=True, type=int, help="Port to serve dashboard.")
def dashboard_cmd(host: str, port: int) -> None:
    """Launch the local SentinelAV web dashboard in a browser."""
    console.print(f"[bold cyan]Starting SentinelAV Dashboard at http://{host}:{port}[/bold cyan]")
    app = create_app()
    uvicorn.run(app, host=host, port=port, log_level="info")


@cli.command("app")
def app_cmd() -> None:
    """Open SentinelAV as a native Desktop Application window."""
    from sentinel_av.desktop import launch_desktop_app

    launch_desktop_app()


if __name__ == "__main__":
    cli()
