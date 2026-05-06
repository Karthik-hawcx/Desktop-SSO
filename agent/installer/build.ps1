# Hawcx Desktop Agent MSI build orchestrator (Phase A.6 PR-7a + PR-7b + PR-7c + PR-7d).
#
# What this does, end-to-end:
#   1. Builds the agent in release mode via `cargo build --release` against
#      `agent/src-tauri/`. We use `cargo build` rather than `cargo tauri
#      build --no-bundle` because the `cargo tauri` CLI isn't required
#      for our workflow — Tauri 2's bundler isn't doing anything we need
#      (we ship our own WiX). Produces hawcx-desktop-agent.exe under
#      `agent/src-tauri/target/release/`.
#   2. Builds the firstrun helper crate (`agent/installer/firstrun/`) in
#      release mode. Tiny standalone exe (~140KB) — see PR-7b. Produces
#      hawcx-agent-firstrun.exe under
#      `agent/installer/firstrun/target/release/`.
#   3. Compiles the WiX source (Hawcx.wxs) against both binaries via
#      `wix build`. WiX preprocessor variables `-d AgentExePath`,
#      `-d FirstrunExePath`, and `-d ProductVersion` parameterize the
#      .wxs so it stays version-agnostic.
#   4. Drops the resulting .msi in `agent/src-tauri/target/installer/`.
#
# Prerequisites:
#   * WiX v6 on PATH (`wix --version` succeeds). Install via:
#       dotnet tool install --global wix --version 6.0.0
#     which requires .NET 8 SDK. WiX 7 added an OSMF EULA gate so we
#     pin to v6 explicitly.
#   * WiX v6 firewall + util extensions (PR-7c uses fw:FirewallException
#     + the schtasks CustomAction pattern):
#       wix extension add --global WixToolset.Firewall.wixext/6.0.0
#       wix extension add --global WixToolset.Util.wixext/6.0.0
#   * MSVC build tools (the agent's `windows` crate links against link.exe
#     from MSVC, not the GNU toolchain). Run from a VS Developer PowerShell
#     prompt or after sourcing scripts/dev-env.ps1.
#
# Usage:
#   pwsh agent/installer/build.ps1                    # default version
#   pwsh agent/installer/build.ps1 -Version 1.2.3     # explicit version
#
# Out-of-scope for now (will land in subsequent PRs):
#   * Authenticode signing (PR-8). Output here is unsigned.
#
# Running this script does not interfere with `cargo tauri dev` or the
# day-to-day dev loop — it builds into target/release/, parallel to debug/.

[CmdletBinding()]
param(
    [string]$Version = "0.1.0"
)

$ErrorActionPreference = "Stop"

# Resolve repo paths off this script's location so the script works whether
# invoked from the repo root, from agent/, or from anywhere else.
$ScriptDir    = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallerDir = $ScriptDir
$AgentRoot    = Resolve-Path (Join-Path $ScriptDir "..\src-tauri")
$FirstrunRoot = Resolve-Path (Join-Path $ScriptDir "firstrun")
$WxsPath                       = Join-Path $InstallerDir "wix\Hawcx.wxs"
$TaskXmlPath                   = Join-Path $InstallerDir "wix\Hawcx-DesktopAgent.xml"
$InstallTaskScriptPath         = Join-Path $InstallerDir "wix\install-task.ps1"
$InstallPurgeTombstoneScriptPath = Join-Path $InstallerDir "wix\install-purge-tombstone.ps1"
$PurgeHelperRoot               = Resolve-Path (Join-Path $ScriptDir "purge-helper")
$PurgeHelperExe                = Join-Path $PurgeHelperRoot "target\release\hawcx-agent-purge-helper.exe"
$OutputDir    = Join-Path $AgentRoot "target\installer"
$MsiPath      = Join-Path $OutputDir "hawcx-agent-$Version-x64.msi"
$AgentExe     = Join-Path $AgentRoot    "target\release\hawcx-desktop-agent.exe"
$FirstrunExe  = Join-Path $FirstrunRoot "target\release\hawcx-agent-firstrun.exe"

Write-Host "==> Hawcx Desktop Agent MSI build" -ForegroundColor Cyan
Write-Host "    Version       : $Version"
Write-Host "    Agent root    : $AgentRoot"
Write-Host "    Firstrun root : $FirstrunRoot"
Write-Host "    WXS source    : $WxsPath"
Write-Host "    Output MSI    : $MsiPath"
Write-Host ""

# Toolchain sanity check. WiX is the most-likely-missing piece on a fresh
# dev box; surface a clear error rather than a cryptic "wix : The term ..."
# from PowerShell. Fall back to the canonical %USERPROFILE%\.dotnet\tools
# path if PATH hasn't been refreshed since `dotnet tool install --global wix`
# (which the .NET installer warns about — "reopen Command Prompt").
$wixCmd = Get-Command wix -ErrorAction SilentlyContinue
if (-not $wixCmd) {
    $wixFallback = Join-Path $env:USERPROFILE ".dotnet\tools\wix.exe"
    if (Test-Path $wixFallback) {
        $WixExe = $wixFallback
    }
    else {
        throw "wix CLI not found on PATH or at $wixFallback. Install with: dotnet tool install --global wix (requires .NET 8 SDK)."
    }
}
else {
    $WixExe = $wixCmd.Source
}
Write-Host "==> Using WiX: $WixExe" -ForegroundColor Green
& $WixExe --version
Write-Host ""

# Step 1: cargo build --release for the main agent.
Write-Host "==> Step 1/4: cargo build --release (main agent)" -ForegroundColor Cyan
Push-Location $AgentRoot
try {
    & cargo build --release
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release (agent) failed (exit $LASTEXITCODE)"
    }
}
finally {
    Pop-Location
}

if (-not (Test-Path $AgentExe)) {
    throw "Expected agent binary not found at $AgentExe after cargo build."
}
Write-Host "    Built: $AgentExe ($([math]::Round((Get-Item $AgentExe).Length / 1MB, 1)) MB)"
Write-Host ""

# Step 2: cargo build --release for the firstrun helper.
# Separate Cargo project (NOT a workspace member) — keeps the helper's
# dependency closure visibly tiny + lets the helper's release profile
# (LTO/strip/abort-on-panic) diverge from the main agent's without
# affecting the agent build's iteration time.
Write-Host "==> Step 2/4: cargo build --release (firstrun helper)" -ForegroundColor Cyan
Push-Location $FirstrunRoot
try {
    & cargo build --release
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release (firstrun) failed (exit $LASTEXITCODE)"
    }
}
finally {
    Pop-Location
}

if (-not (Test-Path $FirstrunExe)) {
    throw "Expected firstrun helper not found at $FirstrunExe after cargo build."
}
Write-Host "    Built: $FirstrunExe ($([math]::Round((Get-Item $FirstrunExe).Length / 1KB, 0)) KB)"
Write-Host ""

# Step 3: cargo build --release for the purge helper (PR-7d).
# Same standalone-crate posture as firstrun. The exe gets installed
# alongside the agent in INSTALLFOLDER; on a forced uninstall the
# WritePurgeTombstone CA copies it to %ProgramData% for survival.
Write-Host "==> Step 3/4: cargo build --release (purge helper)" -ForegroundColor Cyan
Push-Location $PurgeHelperRoot
try {
    & cargo build --release
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release (purge helper) failed (exit $LASTEXITCODE)"
    }
}
finally {
    Pop-Location
}

if (-not (Test-Path $PurgeHelperExe)) {
    throw "Expected purge helper not found at $PurgeHelperExe after cargo build."
}
Write-Host "    Built: $PurgeHelperExe ($([math]::Round((Get-Item $PurgeHelperExe).Length / 1KB, 0)) KB)"
Write-Host ""

# Step 4: wix build.
Write-Host "==> Step 4/4: wix build (Hawcx.wxs -> $MsiPath)" -ForegroundColor Cyan
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

& $WixExe build `
    -arch x64 `
    -ext WixToolset.Firewall.wixext `
    -ext WixToolset.Util.wixext `
    -d "AgentExePath=$AgentExe" `
    -d "FirstrunExePath=$FirstrunExe" `
    -d "PurgeHelperExePath=$PurgeHelperExe" `
    -d "TaskXmlPath=$TaskXmlPath" `
    -d "InstallTaskScriptPath=$InstallTaskScriptPath" `
    -d "InstallPurgeTombstoneScriptPath=$InstallPurgeTombstoneScriptPath" `
    -d "ProductVersion=$Version" `
    -out $MsiPath `
    $WxsPath

if ($LASTEXITCODE -ne 0) {
    throw "wix build failed (exit $LASTEXITCODE)"
}

if (-not (Test-Path $MsiPath)) {
    throw "MSI not produced at $MsiPath despite wix build reporting success."
}

$msiSize = [math]::Round((Get-Item $MsiPath).Length / 1MB, 1)
Write-Host ""
Write-Host "==> Done. MSI at: $MsiPath ($msiSize MB)" -ForegroundColor Green
Write-Host ""
Write-Host "Next steps:"
Write-Host "  Install: msiexec /i `"$MsiPath`" /quiet HAWCX_BASE_URL=... HAWCX_CONFIG_ID=... /l*v %TEMP%\hawcx-install.log"
Write-Host "  Uninstall: msiexec /x `"$MsiPath`" /quiet"
