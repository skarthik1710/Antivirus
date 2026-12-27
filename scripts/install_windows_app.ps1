<#
.SYNOPSIS
    Installs SentinelAV as a native Windows Desktop App (Desktop + Start Menu shortcuts, no CLI window).
#>
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

Write-Host "Setting up SentinelAV Desktop App in $RepoRoot..." -ForegroundColor Cyan

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    python -m venv .venv
}

& ".\.venv\Scripts\pip.exe" install --upgrade pip
& ".\.venv\Scripts\pip.exe" install -e ".[desktop]"

$PythonW = Join-Path $RepoRoot ".venv\Scripts\pythonw.exe"
$WshShell = New-Object -ComObject WScript.Shell

$ShortcutLocations = @(
    (Join-Path ([Environment]::GetFolderPath("Desktop")) "SentinelAV.lnk"),
    (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\SentinelAV.lnk")
)

foreach ($LinkPath in $ShortcutLocations) {
    $Shortcut = $WshShell.CreateShortcut($LinkPath)
    $Shortcut.TargetPath = $PythonW
    $Shortcut.Arguments = "-m sentinel_av.desktop"
    $Shortcut.WorkingDirectory = $RepoRoot
    $Shortcut.Description = "SentinelAV - Personal Antivirus, EDR and PC Optimizer"
    $Shortcut.IconLocation = "$env:SystemRoot\System32\shell32.dll,47"
    $Shortcut.Save()
    Write-Host "Created shortcut: $LinkPath" -ForegroundColor Green
}

Write-Host "`nDone! Double-click 'SentinelAV' on your Desktop or search 'SentinelAV' in the Start Menu." -ForegroundColor Cyan
