# Hawcx Desktop Agent MSI build orchestrator (Phase A.6 PR-7a — Bare MSI).
#
# What this does, end-to-end:
#   1. Builds the agent in release mode via `cargo build --release`. We use
#      `cargo build` rather than `cargo tauri build --no-bundle` because the
#      `cargo tauri` CLI isn't required for our workflow — Tauri 2's bundler
#      isn't doing anything we need (we ship our own WiX). Plain cargo
#      produces hawcx-desktop-agent.exe under target/release/.
#   2. Compiles the WiX source (Hawcx.wxs) against that exe via `wix build`.
#      WiX preprocessor variables -d AgentExePath and -d ProductVersion are
#      passed in so the .wxs stays version-agnostic.
#   3. Drops the resulting .msi in target/installer/.
#
# Prerequisites:
#   * WiX v6+ on PATH (`wix --version` succeeds). Install via:
#       dotnet tool install --global wix
#     which requires .NET 8 SDK or newer.
#   * MSVC build tools (the agent's `windows` crate links against link.exe
#     from MSVC, not the GNU toolchain). Run from a VS Developer PowerShell
#     prompt or after sourcing scripts/dev-env.ps1.
#
# Usage:
#   pwsh agent/installer/build.ps1                    # default version
#   pwsh agent/installer/build.ps1 -Version 1.2.3     # explicit version
#
# Out-of-scope for PR-7a (will land in subsequent PRs):
#   * Authenticode signing (PR-8). Output here is unsigned.
#   * Active Setup + firstrun helper (PR-7b).
#   * Scheduled Task + firewall rule + force-purge custom action (PR-7c).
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
$ScriptDir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallerDir = $ScriptDir
$AgentRoot   = Resolve-Path (Join-Path $ScriptDir "..\src-tauri")
$RepoRoot    = Resolve-Path (Join-Path $ScriptDir "..\..")
$WxsPath     = Join-Path $InstallerDir "wix\Hawcx.wxs"
$OutputDir   = Join-Path $AgentRoot "target\installer"
$MsiPath     = Join-Path $OutputDir "hawcx-agent-$Version-x64.msi"
$AgentExe    = Join-Path $AgentRoot "target\release\hawcx-desktop-agent.exe"

Write-Host "==> Hawcx Desktop Agent MSI build" -ForegroundColor Cyan
Write-Host "    Version       : $Version"
Write-Host "    Agent root    : $AgentRoot"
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

# Step 1: cargo build --release.
Write-Host "==> Step 1/2: cargo build --release" -ForegroundColor Cyan
Push-Location $AgentRoot
try {
    & cargo build --release
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release failed (exit $LASTEXITCODE)"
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

# Step 2: wix build.
Write-Host "==> Step 2/2: wix build (Hawcx.wxs -> $MsiPath)" -ForegroundColor Cyan
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

& $WixExe build `
    -arch x64 `
    -d "AgentExePath=$AgentExe" `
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
