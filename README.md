# SentinelAV (v0.5 — Desktop App + CLI)

A complete, personal **Windows Desktop App** (plus CLI) for **Antivirus, Real-Time Folder Monitor, Ransomware Canary Shield, Process/Network EDR, Live Threat Intelligence, Windows Defender Hardening, PC Performance / Disk Cleanup, Wi-Fi/LAN Security, Password Breach Checking, and Task Scheduler Automation**.

> **Replacing Norton for \$0/year on Windows 10/11**
> When you uninstall Norton, **Windows Defender Antivirus** and **Windows Defender Firewall** automatically activate for free with Microsoft's signed kernel-level protection. Pairing **hardened Windows Defender** with **SentinelAV** gives you full-stack security + performance tune-up + breach/network auditing without subscription fees or upsells.

## Install as a Windows Desktop App (No CLI Needed!)

Run this **once** in PowerShell—it installs SentinelAV and adds a **SentinelAV** icon to your **Desktop** and **Start Menu** (opens in its own native window with zero command prompt):

```powershell
git clone https://github.com/skarthik1710/Antivirus.git
cd Antivirus
.\scripts\install_windows_app.ps1
```

Or compile a standalone **`SentinelAV.exe`**:
```powershell
.\scripts\build_exe.ps1
```

*(You can also launch the Desktop App anytime from a terminal with `sentinel-av app` or `sentinel-av-app`.)*

## Features

1. **Malware File Scanner (`sentinel-av scan`)**
   - **SHA-256 signature matching** (default + live abuse.ch MalwareBazaar feed + custom user hashes).
   - **YARA-compatible rule engine** (`rules/default_rules.yar`) with a built-in pure-Python fallback (no C++ Build Tools required on Windows).
   - **Static heuristics**: detects double-extension masquerading (`invoice.pdf.exe`), disguised Windows PE (`MZ`) headers, and high-entropy packed executables.
2. **Live Threat Intelligence (`sentinel-av intel`)**
   - Syncs free daily feeds from **abuse.ch** (MalwareBazaar SHA-256 hashes, Feodo Tracker botnet C2 IPs, and URLhaus malicious domains).
   - Optional **VirusTotal v3** 70-engine hash lookup when `VT_API_KEY` is set.
3. **Ransomware Canary Shield (`sentinel-av canary watch`)**
   - Deploys hidden decoy canary files in protected folders (`Documents`, `Desktop`, etc.).
   - Fires an immediate `CRITICAL` alert (and optionally suspends the offending non-system process with `--auto-contain`) if a canary is encrypted, modified, or deleted.
4. **Process & Network Connection EDR (`sentinel-av edr`)**
   - Detects suspicious parent-child process spawns (e.g., Office apps spawning PowerShell/cmd/mshta), obfuscated/defense-evasion command lines, Temp-folder binaries, and outbound connections to known botnet C2 IPs.
5. **Windows Defender Hardening & Domain Blocker (`sentinel-av harden`)**
   - Checks live Windows Defender status and applies one-click hardening (Cloud Protection, PUA Blocking, Network Protection, Controlled Folder Access anti-ransomware, Firewall, SMBv1 off, PowerShell policy).
   - Reversible system hosts-file malicious-domain blocker (`sentinel-av harden block-domains`).
6. **System Vulnerability & Patch Auditor (`sentinel-av vuln-check --apps`)**
   - Audits open listening ports, Windows Firewall profiles, UAC, SMBv1, PowerShell Execution Policy, Registry `Run` persistence, outdated Python packages (`--packages`), and outdated Windows desktop apps via `winget` (`--apps`).
7. **PC Performance, Disk Cleanup & Privacy Tune-Up (`sentinel-av tuneup`)**
   - **Performance Health (`tuneup health`)**: live CPU, RAM, Disk usage, top memory hogs, and 0–100 Health Score.
   - **Safe Disk Cleanup (`tuneup disk-clean [--apply]`)**: dry-run preview & cleanup of Windows Temp, browser caches, crash dumps, and dev caches (never touches passwords/bookmarks/documents).
   - **Duplicate & Large File Finders (`tuneup duplicates`, `tuneup large-files`)**: reclaim GBs of wasted space safely.
   - **Startup Manager & Privacy Audit (`tuneup startup`, `tuneup privacy`)**: flags heavy boot apps and audits Windows Advertising ID & Telemetry settings.
8. **Wi-Fi & Home LAN Security Scanner (`sentinel-av network scan`)**
   - Audits Windows Wi-Fi encryption (WPA3/WPA2 vs Open/WEP), discovers LAN devices via ARP with a trusted-device allowlist (`network trust <mac>`), and recommends malware-blocking DNS (Quad9/Cloudflare).
9. **Password Breach (HIBP k-Anonymity) & Exposed Secrets Checker (`sentinel-av breach`)**
   - Privacy-preserving password breach & strength check (only the first 5 chars of SHA-1 leave your PC) + folder scanner for accidentally exposed plaintext password files or private keys (`breach scan-exposed`).
10. **Automated Windows Background Schedules (`sentinel-av schedule install`)**
    - Registers daily threat-intel sync, daily Downloads scan, and weekly vulnerability/`winget` audit in Windows Task Scheduler.
11. **Real-Time Folder Monitor, Quarantine Vault & Local Web Dashboard (`sentinel-av dashboard`)**
    - Dark-mode FastAPI Security Operations Dashboard at `http://127.0.0.1:8765`.

## Quick Start (Windows PowerShell)

```powershell
# 1. Clone and enter the repository
git clone https://github.com/skarthik1710/Antivirus.git
cd Antivirus

# 2. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install SentinelAV
pip install -e ".[dev]"

# 4. Sync live threat intelligence feeds (MalwareBazaar, Feodo C2 IPs, URLhaus domains)
sentinel-av intel update

# 5. Verify detection with a safe in-memory EICAR self-test
sentinel-av eicar-test

# 6. Run a full vulnerability + winget outdated apps audit
sentinel-av vuln-check --apps

# 7. Run Process & Network EDR inspection
sentinel-av edr

# 8. Inspect Windows Defender hardening controls (run PowerShell as Admin to apply)
sentinel-av harden status

# 9. Launch the local Web Dashboard
sentinel-av dashboard
```

## CLI Reference

| Command | Description |
| --- | --- |
| `sentinel-av scan <path> [--quarantine]` | Scan files/folders (SHA-256 + YARA + heuristics) |
| `sentinel-av vuln-check [--apps] [--packages]` | Audit ports, firewall, Windows hardening, startup & `winget` apps |
| `sentinel-av edr` | Inspect live processes & outbound C2 connections |
| `sentinel-av intel update` | Download fresh abuse.ch malware hashes, C2 IPs & domains |
| `sentinel-av intel check-hash <sha256>` | Check hash against local feeds & optional VirusTotal (`VT_API_KEY`) |
| `sentinel-av canary watch <dir...> [--auto-contain]` | Deploy & watch ransomware decoy tripwires |
| `sentinel-av harden status` / `harden apply` | View or apply Windows Defender & OS hardening controls |
| `sentinel-av harden block-domains [--remove]` | Apply or remove URLhaus malicious-domain hosts blocklist |
| `sentinel-av monitor <dir...> [--auto-quarantine]` | Watch directories in real time |
| `sentinel-av quarantine list\|restore\|delete` | Manage isolated `.qvault` files |
| `sentinel-av dashboard [--port 8765]` | Start the local web dashboard |

## Running Tests

```bash
pytest -v
```
