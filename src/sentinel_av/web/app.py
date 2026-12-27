"""FastAPI backend for the SentinelAV local web dashboard (v0.2)."""

from __future__ import annotations

import platform
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from sentinel_av import __version__
from sentinel_av.breach.checker import check_password_breach, scan_exposed_secrets
from sentinel_av.canary.shield import RansomwareCanaryShield
from sentinel_av.config import SentinelConfig
from sentinel_av.edr.inspector import ProcessNetworkInspector
from sentinel_av.hardening.windows import WindowsHardeningManager
from sentinel_av.monitor.watcher import FolderMonitor
from sentinel_av.network.lan_scanner import NetworkSecurityScanner
from sentinel_av.quarantine.vault import QuarantineVault
from sentinel_av.scanner.engine import FileScanner
from sentinel_av.scheduler.tasks import TaskSchedulerManager
from sentinel_av.threat_intel.feeds import ThreatIntelManager
from sentinel_av.tuneup.disk_cleaner import DiskCleaner
from sentinel_av.tuneup.performance import PerformanceOptimizer
from sentinel_av.tuneup.privacy import PrivacyAuditor
from sentinel_av.vuln.checker import VulnerabilityChecker

STATIC_DIR = Path(__file__).resolve().parent / "static"


class ScanRequest(BaseModel):
    path: str = Field(..., description="File or directory path to scan")
    recursive: bool = True
    auto_quarantine: bool = False


class QuarantineFileRequest(BaseModel):
    file_path: str
    reason: str = "Manual quarantine"
    severity: str = "high"


class RestoreRequest(BaseModel):
    destination: str | None = None


class VulnRequest(BaseModel):
    check_packages: bool = False
    check_apps: bool = False


class MonitorStartRequest(BaseModel):
    paths: list[str]
    recursive: bool = True
    auto_quarantine: bool = False


class CanaryStartRequest(BaseModel):
    paths: list[str]
    auto_contain: bool = False


class CustomSignatureRequest(BaseModel):
    sha256: str
    name: str
    severity: str = "high"
    description: str = "Custom user threat signature."


class HashLookupRequest(BaseModel):
    sha256: str


class HardenApplyRequest(BaseModel):
    control_ids: list[str] | None = None


class DiskCleanRequest(BaseModel):
    apply: bool = False


class DirQueryRequest(BaseModel):
    path: str
    min_size_mb: float = 100.0


class TrustDeviceRequest(BaseModel):
    mac: str
    label: str = "Trusted Home Device"


class PasswordCheckRequest(BaseModel):
    password: str


def create_app(config: SentinelConfig | None = None) -> FastAPI:
    """Create and configure the SentinelAV FastAPI application."""
    cfg = config or SentinelConfig()
    cfg.ensure_dirs()

    scanner = FileScanner(cfg)
    vault = QuarantineVault(cfg)
    monitor = FolderMonitor(cfg, scanner=scanner, vault=vault)
    intel = ThreatIntelManager(cfg)
    edr = ProcessNetworkInspector(cfg, threat_intel=intel)
    canary = RansomwareCanaryShield()
    hardening = WindowsHardeningManager()
    vuln_checker = VulnerabilityChecker()
    disk_cleaner = DiskCleaner()
    perf_opt = PerformanceOptimizer()
    privacy_auditor = PrivacyAuditor()
    net_scanner = NetworkSecurityScanner(cfg)
    scheduler_mgr = TaskSchedulerManager()

    app = FastAPI(title="SentinelAV Local Dashboard", version=__version__)

    @app.get("/", response_class=HTMLResponse)
    def serve_dashboard() -> HTMLResponse:
        index_file = STATIC_DIR / "index.html"
        return HTMLResponse(content=index_file.read_text(encoding="utf-8"))

    @app.get("/api/status")
    def get_status() -> dict[str, Any]:
        return {
            "version": __version__,
            "platform": f"{platform.system()} {platform.release()}",
            "signatures_loaded": scanner.hash_db.count,
            "yara_rules_loaded": scanner.rule_engine.rule_count,
            "yara_backend": scanner.rule_engine.backend,
            "quarantine_count": len(vault.list_entries()),
            "monitor_running": monitor.is_running,
            "watched_paths": monitor.watched_paths,
            "monitor_auto_quarantine": monitor.auto_quarantine,
            "canary_running": canary.is_running,
            "canary_dirs": canary.watched_dirs,
            "canary_alerts": len(canary.recent_alerts()),
            "intel": intel.get_feed_status(),
            "default_downloads": str(Path.home() / "Downloads"),
            "default_documents": str(Path.home() / "Documents"),
        }

    @app.post("/api/scan")
    def run_scan(req: ScanRequest) -> dict[str, Any]:
        target = Path(req.path).expanduser()
        if not target.exists():
            raise HTTPException(status_code=404, detail=f"Path not found: {req.path}")

        summary = scanner.scan_path(target, recursive=req.recursive)
        if req.auto_quarantine:
            for res in summary.results:
                if res.status == "infected" and Path(res.file_path).exists():
                    reason = ", ".join(f.rule_name for f in res.findings) or "Detected threat"
                    severity = res.findings[0].severity if res.findings else "high"
                    entry = vault.quarantine_file(res.file_path, reason=reason, severity=severity)
                    res.quarantined = True
                    res.quarantine_id = entry.quarantine_id
        return summary.to_dict()

    @app.post("/api/vuln-check")
    def run_vuln_check(req: VulnRequest) -> dict[str, Any]:
        report = vuln_checker.run_all(
            check_packages=req.check_packages,
            check_apps=req.check_apps,
        )
        return report.to_dict()

    @app.post("/api/edr/inspect")
    def run_edr_inspect() -> dict[str, Any]:
        return edr.inspect().to_dict()

    @app.post("/api/intel/sync")
    def sync_threat_intel() -> dict[str, Any]:
        result = intel.sync_all_feeds()
        scanner.hash_db.reload()
        result["total_signatures_loaded"] = scanner.hash_db.count
        return result

    @app.post("/api/intel/lookup")
    def lookup_hash(req: HashLookupRequest) -> dict[str, Any]:
        try:
            local = scanner.hash_db.lookup(req.sha256)
            vt = intel.lookup_virustotal(req.sha256)
            return {
                "sha256": req.sha256.strip().lower(),
                "local_match": local.to_dict() if local else None,
                "virustotal": vt,
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/canary/start")
    def start_canary(req: CanaryStartRequest) -> dict[str, Any]:
        try:
            watched = canary.start(req.paths, auto_contain=req.auto_contain)
            return {
                "running": True,
                "watched_dirs": watched,
                "deployed_canaries": len(canary.deployed_canaries),
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/canary/stop")
    def stop_canary() -> dict[str, Any]:
        canary.stop()
        return {"running": False, "watched_dirs": []}

    @app.get("/api/canary/alerts")
    def get_canary_alerts() -> dict[str, Any]:
        return {
            "running": canary.is_running,
            "watched_dirs": canary.watched_dirs,
            "deployed_canaries": len(canary.deployed_canaries),
            "alerts": [a.to_dict() for a in canary.recent_alerts()],
        }

    @app.get("/api/hardening")
    def get_hardening() -> dict[str, Any]:
        return hardening.get_defender_status()

    @app.post("/api/hardening/apply")
    def apply_hardening(req: HardenApplyRequest) -> dict[str, Any]:
        return {"results": hardening.apply_controls(req.control_ids)}

    @app.get("/api/quarantine")
    def list_quarantine() -> dict[str, Any]:
        entries = [e.to_dict() for e in vault.list_entries()]
        return {"entries": entries}

    @app.post("/api/quarantine")
    def quarantine_file(req: QuarantineFileRequest) -> dict[str, Any]:
        try:
            entry = vault.quarantine_file(req.file_path, reason=req.reason, severity=req.severity)
            return entry.to_dict()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/quarantine/{quarantine_id}/restore")
    def restore_quarantine(quarantine_id: str, req: RestoreRequest | None = None) -> dict[str, Any]:
        try:
            dest = req.destination if req else None
            restored = vault.restore_file(quarantine_id, destination=dest)
            return {"restored_path": str(restored), "quarantine_id": quarantine_id}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (FileNotFoundError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/quarantine/{quarantine_id}")
    def delete_quarantine(quarantine_id: str) -> dict[str, Any]:
        if not vault.delete_entry(quarantine_id):
            raise HTTPException(status_code=404, detail="Quarantine entry not found.")
        return {"deleted": True, "quarantine_id": quarantine_id}

    @app.post("/api/monitor/start")
    def start_monitor(req: MonitorStartRequest) -> dict[str, Any]:
        try:
            watched = monitor.start(
                req.paths, recursive=req.recursive, auto_quarantine=req.auto_quarantine
            )
            return {
                "running": True,
                "watched_paths": watched,
                "auto_quarantine": req.auto_quarantine,
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/monitor/stop")
    def stop_monitor() -> dict[str, Any]:
        monitor.stop()
        return {"running": False, "watched_paths": []}

    @app.get("/api/monitor/events")
    def get_monitor_events() -> dict[str, Any]:
        return {
            "running": monitor.is_running,
            "watched_paths": monitor.watched_paths,
            "events": [e.to_dict() for e in monitor.recent_events()],
        }

    @app.post("/api/signatures")
    def add_signature(req: CustomSignatureRequest) -> dict[str, Any]:
        try:
            scanner.hash_db.add_custom_signature(
                req.sha256,
                name=req.name,
                severity=req.severity,
                description=req.description,
            )
            return {"added": True, "signatures_loaded": scanner.hash_db.count}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/tuneup/health")
    def tuneup_health() -> dict[str, Any]:
        return perf_opt.get_system_health()

    @app.post("/api/tuneup/disk")
    def tuneup_disk(req: DiskCleanRequest) -> dict[str, Any]:
        return disk_cleaner.scan_or_clean(apply=req.apply).to_dict()

    @app.post("/api/tuneup/duplicates")
    def tuneup_duplicates(req: DirQueryRequest) -> dict[str, Any]:
        try:
            return DiskCleaner.find_duplicates(req.path)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/tuneup/large-files")
    def tuneup_large_files(req: DirQueryRequest) -> dict[str, Any]:
        try:
            items = DiskCleaner.find_large_files(req.path, min_size_mb=req.min_size_mb)
            return {"path": req.path, "files": items}
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/tuneup/startup")
    def tuneup_startup() -> dict[str, Any]:
        return perf_opt.list_startup_apps()

    @app.get("/api/tuneup/privacy")
    def tuneup_privacy() -> dict[str, Any]:
        return privacy_auditor.audit()

    @app.get("/api/network/scan")
    def network_scan() -> dict[str, Any]:
        return net_scanner.scan()

    @app.post("/api/network/trust")
    def network_trust(req: TrustDeviceRequest) -> dict[str, Any]:
        return net_scanner.trust_device(req.mac, label=req.label)

    @app.post("/api/breach/password")
    def breach_password(req: PasswordCheckRequest) -> dict[str, Any]:
        return check_password_breach(req.password)

    @app.post("/api/breach/exposed")
    def breach_exposed(req: DirQueryRequest) -> dict[str, Any]:
        try:
            return scan_exposed_secrets(req.path)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/schedule")
    def schedule_list() -> dict[str, Any]:
        return scheduler_mgr.list_jobs()

    @app.post("/api/schedule/install")
    def schedule_install() -> dict[str, Any]:
        return {"results": scheduler_mgr.install_all()}

    @app.post("/api/schedule/remove")
    def schedule_remove() -> dict[str, Any]:
        return {"results": scheduler_mgr.remove_all()}

    @app.post("/api/smart-scan")
    def run_smart_scan() -> dict[str, Any]:
        """One-click Smart Scan: Vulnerability Audit + EDR + PC Health + Junk Preview."""
        vuln = vuln_checker.run_all(check_packages=False, check_apps=False).to_dict()
        edr_rep = edr.inspect().to_dict()
        health = perf_opt.get_system_health()
        junk = disk_cleaner.scan_or_clean(apply=False).to_dict()
        return {
            "vuln": vuln,
            "edr": edr_rep,
            "health": health,
            "junk": junk,
        }

    @app.post("/api/dialog/folder")
    def pick_folder() -> dict[str, Any]:
        """Open a native OS folder picker dialog for the desktop app."""
        try:
            import tkinter as tk
            from tkinter import filedialog

            root = tk.Tk()
            root.withdraw()
            try:
                root.attributes("-topmost", True)
            except Exception:
                pass
            selected = filedialog.askdirectory(title="Select Folder — SentinelAV")
            root.destroy()
            return {"path": selected or "", "supported": True}
        except Exception as exc:
            return {"path": "", "supported": False, "error": str(exc)}

    return app
