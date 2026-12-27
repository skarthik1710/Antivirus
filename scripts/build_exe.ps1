<#
.SYNOPSIS
    Builds a standalone Windows SentinelAV.exe using PyInstaller (no console window).
#>
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    python -m venv .venv
}

& ".\.venv\Scripts\pip.exe" install -e ".[desktop]" pyinstaller

& ".\.venv\Scripts\pyinstaller.exe" `
    --noconfirm `
    --windowed `
    --onefile `
    --name "SentinelAV" `
    --add-data "rules;rules" `
    --add-data "src\sentinel_av\web\static;sentinel_av\web\static" `
    src\sentinel_av\desktop.py

Write-Host "`nBuilt standalone Windows app: $RepoRoot\dist\SentinelAV.exe" -ForegroundColor Green
