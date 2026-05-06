# Hawcx Desktop Agent — Scheduled Task install helper (Phase A.6 PR-7c).
#
# Invoked by Hawcx.wxs's `InstallScheduledTask` deferred CustomAction
# during MSI install. Reads the shipped task XML, substitutes
# `__INSTALL_FOLDER__` with the resolved install path, writes the
# substituted XML to a temp file (UTF-16, which schtasks /XML
# requires), and imports the task via schtasks.exe.
#
# This wrapper exists because:
#   * `schtasks /Create /XML <file>` does NOT do property substitution
#     — it imports the XML literally. We can't bake the install path
#     into the XML at WiX build time because INSTALLFOLDER is
#     determined at install time, not build time.
#   * WiX 6's `util:` extension dropped the v3 `util:Task` element so
#     there's no native WiX construct that handles substitution +
#     EventTrigger + RestartOnFailure for us.
#   * Inline PowerShell in the WiX `ExeCommand` attribute would work
#     but the quote-escaping for nested strings + arrays is unreviewable.
#
# Args:
#   $args[0] — INSTALLFOLDER, the resolved Program Files path the MSI
#              passes via the deferred CustomAction's command line.
#              Always trailing-slash-terminated by MSI convention; we
#              strip it before substituting so the resulting path is
#              clean (`C:\Program Files\Hawcx\Desktop Agent\hawcx-...`
#              not `\\hawcx-...`).
#
# Exit codes:
#   0 — task registered successfully (passed through from schtasks)
#   non-zero — XML read / substitute / write / schtasks failure;
#              MSI's InstallExecuteSequence rolls back the install.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$InstallFolder
)

$ErrorActionPreference = "Stop"

# MSI INSTALLFOLDER always ends with `\`. When that arrives quoted via
# the deferred CustomAction's ExeCommand, CommandLineToArgvW interprets
# the `\"` sequence as a literal `"` (one backslash before a quote means
# escaped quote, not closing-quote terminator), so the script can see
# the path with a trailing `"` instead of a clean directory string.
# Strip BOTH chars defensively so we tolerate either parser outcome.
$InstallFolder = $InstallFolder.TrimEnd('\', '"')
$XmlPath = Join-Path $InstallFolder "Hawcx-DesktopAgent.xml"

if (-not (Test-Path $XmlPath)) {
    Write-Error "Task XML not found at $XmlPath"
    exit 1
}

# Read the template, substitute the placeholder, rewrite the encoding
# declaration to match the temp file's actual byte stream, then write
# the temp file. Out-File -Encoding Unicode produces UTF-16 LE with a
# BOM, which is what schtasks /XML expects (UTF-8 produces cryptic
# "task XML contains invalid value in one of the properties" errors).
#
# The source file declares `encoding="UTF-8"` to match its on-disk
# bytes (so XML validators don't reject the git-tracked file), but the
# temp file we hand to schtasks must declare `encoding="UTF-16"` to
# match the converted bytes. We rewrite the declaration here so the
# schtasks-side parser doesn't see a mismatch between the BOM and the
# declaration.
$xml = Get-Content -Raw -Path $XmlPath
$xml = $xml -replace '__INSTALL_FOLDER__', $InstallFolder
$xml = $xml -replace '<\?xml version="1\.0" encoding="UTF-8"\?>', '<?xml version="1.0" encoding="UTF-16"?>'

$tmp = Join-Path $env:TEMP "hawcx-task-$([guid]::NewGuid()).xml"
$xml | Out-File -FilePath $tmp -Encoding Unicode -Force

try {
    & schtasks.exe /Create /TN "Hawcx\Hawcx Desktop Agent" /XML $tmp /F
    if ($LASTEXITCODE -ne 0) {
        Write-Error "schtasks /Create returned $LASTEXITCODE"
        exit $LASTEXITCODE
    }
}
finally {
    # Best-effort cleanup; tmp file is GUID-named so a leftover from a
    # crashed run is recoverable manually but won't collide with future
    # runs.
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
}
