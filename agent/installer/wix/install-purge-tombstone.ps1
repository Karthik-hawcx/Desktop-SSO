# Hawcx Desktop Agent — force-purge tombstone installer (Phase A.6 PR-7d).
#
# Invoked by Hawcx.wxs's `WritePurgeTombstone` deferred CustomAction
# during MSI uninstall when `HAWCX_PURGE_USER_STATE=1` is set on the
# msiexec command line. The tombstone is the per-user purge mechanism
# the spec §7.3 design calls for:
#
#   1. Copy `hawcx-agent-purge-helper.exe` from INSTALLFOLDER to
#      `%ProgramData%\Hawcx\purge\` — a per-machine survival path the
#      MSI uninstall does NOT manage (the MSI's component manifest
#      doesn't track files there). The exe survives uninstall and can
#      be invoked by Active Setup on every interactive logon.
#
#   2. Register an Active Setup entry at
#      `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\
#      {HAWCX-PURGE-GUID}` with `StubPath` pointing at the survival
#      path. NEW ComponentID GUID separate from the firstrun one (so
#      they don't collide on re-install). The Active Setup tree is
#      not in the MSI's manifest either, so this entry survives
#      uninstall.
#
#   3. The MSI uninstall continues normally — removes Program Files,
#      HKLM\SOFTWARE\Hawcx\Agent, the firstrun Active Setup entry,
#      the Scheduled Task, the firewall rule. The %ProgramData% copy +
#      purge Active Setup entry remain, ready to fire on each user's
#      next logon.
#
# Args:
#   $args[0] — INSTALLFOLDER, the resolved Program Files path the MSI
#              passes via the deferred CustomAction's command line.
#              MSI always trailing-slash-terminates; we strip both `\`
#              and `"` defensively (per the same CommandLineToArgvW
#              edge case install-task.ps1 handles in PR-7c review fix).
#
# Exit codes:
#   0 — tombstone installed successfully
#   non-zero — copy / registry-write failure; MSI's
#              InstallExecuteSequence rolls back the uninstall
#              (admin gets a clear error rather than a half-done
#              uninstall with no purge plumbing)

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$InstallFolder
)

$ErrorActionPreference = "Stop"

$InstallFolder = $InstallFolder.TrimEnd('\', '"')

$SourceExe = Join-Path $InstallFolder "hawcx-agent-purge-helper.exe"
if (-not (Test-Path $SourceExe)) {
    Write-Error "Purge helper not found at $SourceExe"
    exit 1
}

# Survival path under %ProgramData% — writable only by admin
# principals (matches the MSI's per-machine privilege class).
$SurvivalDir = Join-Path $env:ProgramData "Hawcx\purge"
$SurvivalExe = Join-Path $SurvivalDir "hawcx-agent-purge-helper.exe"

New-Item -Path $SurvivalDir -ItemType Directory -Force | Out-Null
Copy-Item -Path $SourceExe -Destination $SurvivalExe -Force

# Active Setup entry. New ComponentID GUID separate from the firstrun
# one ({4F8B5A2D-...}). On each user's next logon, Active Setup
# compares HKCU\...\Installed Components\{HAWCX-PURGE-GUID}\Version
# against the HKLM Version below; mismatch → fire StubPath.
$AsKey = "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{8E3D9F1A-2C7B-4F8E-A5D2-6B4C1E8F2A50}"

# `New-Item -Path "HKLM:\..." -Force` creates the full path including
# any missing intermediate keys. Idempotent — re-running on a tombstone
# that's already present overwrites cleanly.
New-Item -Path $AsKey -Force | Out-Null
Set-ItemProperty -Path $AsKey -Name "(default)" -Value "Hawcx Desktop Agent (per-user purge)" -Type String
Set-ItemProperty -Path $AsKey -Name "ComponentID" -Value "HawcxAgentPurge" -Type String
Set-ItemProperty -Path $AsKey -Name "Locale" -Value "*" -Type String
Set-ItemProperty -Path $AsKey -Name "StubPath" -Value $SurvivalExe -Type String

# Comma-separated MAJOR,MINOR,BUILD,REV per spec §5.1 — dots silently
# disable Active Setup's version comparison (the #1 footgun the
# spec calls out).
Set-ItemProperty -Path $AsKey -Name "Version" -Value "1,0,0,0" -Type String

Write-Host "Force-purge tombstone installed:"
Write-Host "  Helper exe : $SurvivalExe"
Write-Host "  Active Setup: $AsKey"
