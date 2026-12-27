/*
 * Default YARA-compatible detection rules for SentinelAV.
 * Works with both yara-python (when installed) and SentinelAV's built-in pure-Python fallback engine.
 */

rule Suspicious_PowerShell_Download_Exec {
    meta:
        severity = "high"
        category = "script-dropper"
        description = "Detects obfuscated or download-and-execute PowerShell commands"
    strings:
        $enc = "-EncodedCommand" nocase
        $bypass = "ExecutionPolicy Bypass" nocase
        $iex = "Invoke-Expression" nocase
        $dl1 = "DownloadString" nocase
        $dl2 = "DownloadFile" nocase
        $hidden = "-WindowStyle Hidden" nocase
    condition:
        2 of them
}

rule Suspicious_Windows_Persistence_Script {
    meta:
        severity = "medium"
        category = "persistence"
        description = "Detects scripts attempting to register Windows Run keys or scheduled tasks"
    strings:
        $run1 = "CurrentVersion\\Run" nocase
        $run2 = "CurrentVersion\\RunOnce" nocase
        $schtasks = "schtasks /create" nocase
        $regadd = "reg add" nocase
    condition:
        2 of them
}

rule Suspicious_Credential_Harvester_Pattern {
    meta:
        severity = "high"
        category = "credential-theft"
        description = "Detects indicators commonly used in credential dumping or browser data theft"
    strings:
        $lsass = "lsass.exe" nocase
        $minidump = "MiniDumpWriteDump" nocase
        $sam = "HKLM\\SAM" nocase
        $sekurlsa = "sekurlsa" nocase
    condition:
        any of them
}

rule Suspicious_Reverse_Shell_Script {
    meta:
        severity = "critical"
        category = "backdoor"
        description = "Detects common reverse shell patterns in scripts"
    strings:
        $s1 = "New-Object System.Net.Sockets.TCPClient" nocase
        $s2 = "/dev/tcp/"
        $s3 = "nc -e /bin/sh"
        $s4 = "cmd.exe /c" nocase
        $s5 = "socket.connect" nocase
    condition:
        2 of them
}

rule Suspicious_Disable_Security_Tools {
    meta:
        severity = "critical"
        category = "defense-evasion"
        description = "Detects attempts to disable Windows Defender, firewall, or antivirus services"
    strings:
        $d1 = "Set-MpPreference -DisableRealtimeMonitoring" nocase
        $d2 = "Add-MpPreference -ExclusionPath" nocase
        $d3 = "netsh advfirewall set allprofiles state off" nocase
        $d4 = "vssadmin delete shadows" nocase
    condition:
        any of them
}
