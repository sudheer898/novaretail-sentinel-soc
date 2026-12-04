<#
    NovaRetail SOC Lab - detection validation runner (Windows endpoint)

    SAFETY / SCOPE
    - Run ONLY on vm-nova-win01, a disposable lab VM you own.
    - This script drives Atomic Red Team, a published, open-source detection-
      testing framework. It runs each technique's built-in test and then its
      built-in cleanup, so the box is returned to its prior state.
    - Its purpose is to confirm the R05-R10 analytics rules fire. It is not for
      use against any machine you do not own.

    Each test writes a line to attacks/attack-log.csv (your ground truth).
#>
param(
    [string]$LogPath = "$PSScriptRoot\..\attacks\attack-log.csv"
)
$ErrorActionPreference = "Continue"

# Install the framework if needed (see https://github.com/redcanaryco/invoke-atomicredteam)
if (-not (Get-Module -ListAvailable invoke-atomicredteam)) {
    Install-Module -Name invoke-atomicredteam -Scope CurrentUser -Force
}
Import-Module invoke-atomicredteam -Force

if (-not (Test-Path $LogPath)) {
    "timestamp_utc,rule,technique,description" | Out-File $LogPath -Encoding utf8
}
function Log($rule, $tech, $desc) {
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    "$ts,$rule,$tech,$desc" | Out-File $LogPath -Append -Encoding utf8
    Write-Host "[$ts] $rule $tech - $desc"
}

# rule -> ATT&CK technique handled by Atomic Red Team
$tests = @(
    @{ Rule = "R05"; Tech = "T1136.001"; Desc = "Create a local account" },
    @{ Rule = "R06"; Tech = "T1098";     Desc = "Add account to local Administrators" },
    @{ Rule = "R07"; Tech = "T1059.001"; Desc = "Encoded PowerShell execution" },
    @{ Rule = "R08"; Tech = "T1053.005"; Desc = "Scheduled task persistence" },
    @{ Rule = "R09"; Tech = "T1562.001"; Desc = "Disable Defender real-time protection" },
    @{ Rule = "R10"; Tech = "T1070.001"; Desc = "Clear the Security event log" }
)

foreach ($t in $tests) {
    Write-Host "`n=== $($t.Rule): $($t.Tech) ==="
    Invoke-AtomicTest $t.Tech -GetPrereqs
    Invoke-AtomicTest $t.Tech
    Log $t.Rule $t.Tech $t.Desc
    Start-Sleep -Seconds 5
    Invoke-AtomicTest $t.Tech -Cleanup   # return the box to its prior state
    Write-Host "Waiting 15 minutes before the next technique keeps incidents separate..."
    Start-Sleep -Seconds 900
}

Write-Host "`nAll endpoint techniques run. Check Sentinel incidents and compare with $LogPath."
