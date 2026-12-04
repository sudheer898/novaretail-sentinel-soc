<#
    NovaRetail SOC Lab - Windows VM logging setup
    Run once, elevated, on vm-nova-win01 after deployment.

    Turns on the audit policies and command-line logging the detections rely on,
    and installs Sysmon with a community config. Everything here is standard
    blue-team telemetry configuration on a machine you own.
#>
$ErrorActionPreference = "Stop"

Write-Host "==> Enabling audit subcategories used by R05/R06/R08/R10..."
# Account management (4720 create user, 4732 add to group)
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable | Out-Null
# Process creation (4688)
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable | Out-Null
# Scheduled task operations (4698) live under "Other Object Access Events"
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable | Out-Null
# Logon / logoff (4624/4625)
auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null

Write-Host "==> Including the command line in 4688 (needed by R07)..."
$key = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
New-Item -Path $key -Force | Out-Null
Set-ItemProperty -Path $key -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1 -Type DWord

Write-Host "==> Installing Sysmon with a community config..."
$tmp = Join-Path $env:TEMP "sysmon"
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
Invoke-WebRequest "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$tmp\Sysmon.zip"
Expand-Archive "$tmp\Sysmon.zip" -DestinationPath $tmp -Force
# SwiftOnSecurity config is a widely used, well-documented baseline.
Invoke-WebRequest "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "$tmp\sysmonconfig.xml"
& "$tmp\Sysmon64.exe" -accepteula -i "$tmp\sysmonconfig.xml"

Write-Host "==> Verifying..."
auditpol /get /category:* | Select-String "Process Creation","User Account Management","Other Object Access"
Get-Service Sysmon64 | Format-Table -AutoSize

Write-Host "Done. Allow ~15 minutes for events to reach the SecurityEvent and Event tables in Sentinel."
