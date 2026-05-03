# Vendored @hawcx/core drift detector.
#
# The demo's `demo-app/vendor/hawcx-core/` is a fork of @hawcx/core@2.4.1
# carrying patches: `device-handler.js` early-return for the A.3.1 path,
# `crypto/crypto-storage.js` replaces IndexedDB with the agent over loopback,
# `client.js` short-circuits `loadDeviceCredentials` when the agent answers,
# and `package.json` is inlined into `client.js` (the upstream uses a
# `import "../package.json"` ESM JSON import that the demo's bundle-less
# server can't resolve).
#
# When upstream ships a new release, the patches may rot silently — a renamed
# function or a moved file would either fail to apply or, worse, apply against
# the wrong line. This script downloads the upstream tarball that the demo
# pins (`@hawcx/core@<version>` from `demo-app/package.json`) and prints which
# files diverge from upstream. It is intentionally informational — no diff
# threshold gates CI today; it's a manual dev sanity check before bumping.
#
# Usage from repo root:
#   pwsh -File scripts/check-vendored-sdk.ps1            # uses pinned version
#   pwsh -File scripts/check-vendored-sdk.ps1 -Version 2.5.0   # explicit
#
# Exit code 0 = no unexpected drift; 1 = drift outside the documented patch
# set; 2 = upstream tarball fetch failed.

[CmdletBinding()]
param(
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"

# Resolve repo root: scripts/ sits at the repo root.
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$VendorDir = Join-Path $RepoRoot "demo-app/vendor/hawcx-core"
$DemoPackageJson = Join-Path $RepoRoot "demo-app/package.json"

if (-not (Test-Path $VendorDir)) {
    Write-Error "Vendored SDK not found at $VendorDir"
    exit 1
}

if ([string]::IsNullOrEmpty($Version)) {
    $pkg = Get-Content $DemoPackageJson -Raw | ConvertFrom-Json
    $rawDep = $pkg.dependencies."@hawcx/core"
    if ([string]::IsNullOrEmpty($rawDep)) {
        Write-Error "Could not find @hawcx/core in demo-app/package.json"
        exit 1
    }
    # Strip semver prefixes (^, ~, etc.)
    $Version = $rawDep -replace '^[\^~>=<]+', ''
}

Write-Host "Comparing vendored SDK against upstream @hawcx/core@$Version" -ForegroundColor Cyan

# Fetch upstream tarball
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) "hawcx-core-upstream-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null
$TarballPath = Join-Path $TmpDir "package.tgz"

try {
    $url = "https://registry.npmjs.org/@hawcx/core/-/core-$Version.tgz"
    Write-Host "Fetching $url..."
    Invoke-WebRequest -Uri $url -OutFile $TarballPath -UseBasicParsing
} catch {
    Write-Error "Could not fetch upstream tarball: $_"
    exit 2
}

# Extract via tar (Windows 11 ships with bsdtar)
$ExtractDir = Join-Path $TmpDir "extracted"
New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
& tar -xzf $TarballPath -C $ExtractDir
if ($LASTEXITCODE -ne 0) {
    Write-Error "tar extract failed (exit $LASTEXITCODE)"
    exit 2
}

# npm tarballs use a top-level "package/" directory.
$UpstreamDir = Join-Path $ExtractDir "package"
if (-not (Test-Path $UpstreamDir)) {
    Write-Error "Tarball did not contain expected package/ directory"
    exit 2
}

# The vendored copy mirrors the upstream's "dist" subset that the SDK actually
# ships. Walk vendored files and diff each against its upstream counterpart.
$KnownPatches = @(
    "client.js",                              # A.3.1 short-circuit in loadDeviceCredentials
    "internal/device-handler.js",             # A.3.1 early return
    "crypto/crypto-storage.js",               # entirely replaced (RemoteCryptoStorage)
    "package.json"                            # inlined sdkPackage constant
)

$drift = @()
$expected = @()
Get-ChildItem -Path $VendorDir -Recurse -File | ForEach-Object {
    $rel = ([IO.Path]::GetRelativePath($VendorDir, $_.FullName)) -replace "\\", "/"
    $upstreamFile = Join-Path $UpstreamDir $rel
    if (-not (Test-Path $upstreamFile)) {
        $drift += "  [extra]   $rel  (no upstream counterpart)"
        return
    }
    $vendoredHash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    $upstreamHash = (Get-FileHash $upstreamFile -Algorithm SHA256).Hash
    if ($vendoredHash -ne $upstreamHash) {
        if ($KnownPatches -contains $rel) {
            $expected += "  [patch]   $rel"
        } else {
            $drift += "  [drift]   $rel  (modified, NOT in known-patch list)"
        }
    }
}

Write-Host ""
if ($expected.Count -gt 0) {
    Write-Host "Documented patches (expected):" -ForegroundColor Green
    $expected | ForEach-Object { Write-Host $_ -ForegroundColor Green }
}
if ($drift.Count -gt 0) {
    Write-Host ""
    Write-Host "Unexpected drift:" -ForegroundColor Red
    $drift | ForEach-Object { Write-Host $_ -ForegroundColor Red }
    Write-Host ""
    Write-Host "Either re-vendor from upstream and re-apply patches, or update"
    Write-Host "the KnownPatches list in this script if the new file is intentional."
    Remove-Item -Recurse -Force $TmpDir
    exit 1
}

Write-Host ""
Write-Host "OK — vendored SDK matches upstream @ $Version (modulo documented patches)" -ForegroundColor Green
Remove-Item -Recurse -Force $TmpDir
exit 0
