# One-shot bootstrap for the Hawcx Desktop Agent demo on Windows.
#
# Builds the debug agent (if not already built), starts it in the
# background, waits for the loopback HTTPS server to come up, installs
# `demo-app` dependencies, starts the demo's Express server, and prints
# the open-this-URL instruction.
#
# Why debug build: the release binary is unsigned, and the agent's
# integrity self-check refuses Hello-gated paths (`restricted: true`)
# for any `Unsigned + release` combination. The debug profile sets
# `cfg(debug_assertions)` which flips the policy and lets dev builds
# work end-to-end without a real EV cert (which arrives via PR-8).
# This script is a dev-time convenience. For production-style
# install/run via MSI see `agent/installer/build.ps1` instead.
#
# Why this script over the existing `cargo tauri dev` workflow:
# `tauri dev` doesn't wire the env vars for the demo-app + the
# AVG/corp-proxy TLS interception workaround (`NODE_TLS_REJECT_UNAUTHORIZED=0`
# + a 60s undici dispatcher in `demo-app/server.js`). Doing both by
# hand each time is error-prone; this script collapses it to a
# single invocation.
#
# Usage:
#   pwsh scripts/run-demo.ps1 -ConfigId <hawcx-config-id>
#   pwsh scripts/run-demo.ps1 -ConfigId <id> -BaseUrl https://your-idp/v1
#   pwsh scripts/run-demo.ps1 -Stop                          # kill the running agent + demo
#   pwsh scripts/run-demo.ps1 -Build -ConfigId <id>          # force rebuild before starting
#
# Env-var equivalents (any param can be supplied via env):
#   $env:HAWCX_CONFIG_ID
#   $env:HAWCX_BASE_URL          (defaults to https://hx-dev-eks-api.hawcx.com/v1)
#   $env:DEMO_PORT               (defaults to 3000)
#
# Prerequisites (one-time):
#   - VS 2022 Build Tools with the C++ workload (the `windows` crate
#     wants MSVC's link.exe; this script sources scripts/dev-env.ps1
#     automatically).
#   - Node.js 20.18.1+ on PATH (undici 7 in demo-app/package.json
#     declares engines: node >= 20.18.1).
#   - A configured Windows Hello credential (PIN, fingerprint, or
#     face) for the current Windows user. Without one the auth flow
#     fails at presence-check time with `NotConfiguredForUser`.

[CmdletBinding()]
param(
    [string]$ConfigId = $env:HAWCX_CONFIG_ID,

    [string]$BaseUrl = $(
        if ($env:HAWCX_BASE_URL) { $env:HAWCX_BASE_URL }
        else { "https://hx-dev-eks-api.hawcx.com/v1" }
    ),

    [int]$Port = $(
        if ($env:DEMO_PORT) { [int]$env:DEMO_PORT } else { 3000 }
    ),

    # Force a fresh `cargo build` even if the debug binary already
    # exists at agent/src-tauri/target/debug/. Use after pulling
    # main or switching branches.
    [switch]$Build,

    # Stop the agent + demo that this script started in a prior run.
    # PID file at $env:LOCALAPPDATA\Hawcx\demo-pids.json.
    [switch]$Stop
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path (Join-Path $ScriptDir "..")
$PidDir = Join-Path $env:LOCALAPPDATA "Hawcx"
$PidFile = Join-Path $PidDir "demo-pids.json"

function Stop-DemoProcesses {
    if (-not (Test-Path $PidFile)) {
        Write-Host "No PID file at $PidFile -- nothing to stop." -ForegroundColor Yellow
        return
    }
    $pids = Get-Content $PidFile | ConvertFrom-Json
    $killed = 0
    foreach ($name in @("AgentPid", "DemoPid")) {
        $procId = $pids.$name
        if ($procId) {
            try {
                Stop-Process -Id $procId -Force -ErrorAction Stop
                $killed++
            } catch {
                # Process already dead -- fine.
            }
        }
    }
    Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
    Write-Host "Stopped $killed process(es)." -ForegroundColor Green
}

if ($Stop) {
    Stop-DemoProcesses
    exit 0
}

if (-not $ConfigId) {
    Write-Host ""
    Write-Host "ERROR: HAWCX_CONFIG_ID is required." -ForegroundColor Red
    Write-Host ""
    Write-Host "Pass it as a parameter:"
    Write-Host "    pwsh scripts/run-demo.ps1 -ConfigId <your-config-id>"
    Write-Host "or set the env var first:"
    Write-Host "    `$env:HAWCX_CONFIG_ID = 'your-config-id'"
    Write-Host "    pwsh scripts/run-demo.ps1"
    Write-Host ""
    Write-Host "Get the config id from your Hawcx admin console at:"
    Write-Host "    $($BaseUrl -replace '/v1.*$', '')"
    Write-Host ""
    exit 1
}

$ConfigIdPrefix = $ConfigId.Substring(0, [Math]::Min(8, $ConfigId.Length))

Write-Host "==> Hawcx demo bootstrap" -ForegroundColor Cyan
Write-Host "    Config ID  : $ConfigIdPrefix..."
Write-Host "    Base URL   : $BaseUrl"
Write-Host "    Demo port  : $Port"
Write-Host "    PID file   : $PidFile"
Write-Host ""

# If a prior run left processes alive, kill them first. Otherwise
# the agent's 127.0.0.1:4443 bind would collide and PR-4's
# ephemeral-port fallback would kick in, which is harder to follow
# during local dev.
if (Test-Path $PidFile) {
    Write-Host "==> Prior run detected; stopping it first..." -ForegroundColor Yellow
    Stop-DemoProcesses
    Start-Sleep -Seconds 1
}

$AgentDir = Join-Path $RepoRoot "agent\src-tauri"
$DemoDir = Join-Path $RepoRoot "demo-app"
$AgentExe = Join-Path $AgentDir "target\debug\hawcx-desktop-agent.exe"

# Build agent (debug) only if missing or -Build is set. `cargo build`
# is fast on warm targets but still a few seconds -- skipping when
# the binary exists keeps the startup snappy.
#
# MSVC env (LIB / INCLUDE / link.exe path) is required for the
# `windows` crate but only when we actually compile. Skip the
# vcvars sourcing on cached-binary runs so users without VS 2022
# Build Tools can still run a pre-built agent.
if ($Build -or -not (Test-Path $AgentExe)) {
    $DevEnv = Join-Path $ScriptDir "dev-env.ps1"
    if (Test-Path $DevEnv) {
        Write-Host "==> Sourcing MSVC env (scripts/dev-env.ps1)..." -ForegroundColor Cyan
        try {
            . $DevEnv
        } catch {
            Write-Host "WARNING: dev-env.ps1 failed: $_" -ForegroundColor Yellow
            Write-Host "         continuing; cargo build may fail with link errors." -ForegroundColor Yellow
        }
    } else {
        Write-Host "WARNING: scripts/dev-env.ps1 not found -- cargo build may fail with link errors." -ForegroundColor Yellow
    }

    Write-Host "==> Building debug agent (cargo build, NOT --release)..." -ForegroundColor Cyan
    Push-Location $AgentDir
    try {
        & cargo build
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed (exit $LASTEXITCODE)"
        }
    } finally {
        Pop-Location
    }
} else {
    Write-Host "==> Reusing existing debug agent at $AgentExe (pass -Build to rebuild)" -ForegroundColor Cyan
}

# Install demo deps. `npm install` is a no-op when package-lock is
# already in sync, so this is cheap on warm runs. Fallback to
# --legacy-peer-deps covers the @hawcx/* peer-dep quirks documented
# in CLAUDE.md.
Write-Host "==> Installing demo-app deps..." -ForegroundColor Cyan
Push-Location $DemoDir
try {
    # Note: do NOT redirect stderr with `2>$null` or `2>&1` here. In
    # Windows PowerShell 5.1, redirecting a native exe's stderr wraps
    # each line as a NativeCommandError ErrorRecord and (with
    # $ErrorActionPreference="Stop") terminates the script before
    # $LASTEXITCODE is checked. npm writes WARN lines on stderr even
    # on successful installs; let them surface to the host stderr
    # untouched and gate retry purely on exit code.
    & npm install --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) {
        & npm install --no-audit --no-fund --legacy-peer-deps
        if ($LASTEXITCODE -ne 0) {
            throw "npm install failed (exit $LASTEXITCODE)"
        }
    }
} finally {
    Pop-Location
}

# Env vars for both child processes -- Start-Process inherits the
# current shell's environment, so setting `$env:VAR` here propagates.
$env:HAWCX_BASE_URL = $BaseUrl
$env:HAWCX_CONFIG_ID = $ConfigId
$env:HAWCX_AGENT_DASHBOARD_ENABLED = "1"
$env:DEMO_PORT = "$Port"
# AVG / Symantec / ZScaler etc. inject their own root CA into the
# Windows trust store. Node uses its OWN Mozilla CA bundle and
# rejects the proxy cert. The demo's oauth.exchangeCode hits the
# IDP server-side via fetch; without this var Node throws
# UNABLE_TO_VERIFY_LEAF_SIGNATURE on every token swap. Browser-side
# @hawcx/core calls use the browser's network stack which DOES
# trust the proxy, so this var only affects the Node-side fetch.
$env:NODE_TLS_REJECT_UNAUTHORIZED = "0"

# Start agent. -WindowStyle Hidden keeps it out of the foreground;
# stdout/stderr land in the agent's own log appender
# (%LOCALAPPDATA%\Hawcx\agent\logs\agent.log).
Write-Host "==> Starting agent..." -ForegroundColor Cyan
$agentProc = Start-Process -FilePath $AgentExe -PassThru -WindowStyle Hidden

# Wait for the loopback HTTPS server to bind. We use a TCP probe
# rather than a full HTTPS request because Windows PowerShell 5.1's
# Invoke-WebRequest doesn't accept self-signed certs without
# extra setup, and the script needs to work on both 5.1 and 7+.
Write-Host "    Waiting for 127.0.0.1:4443 ..." -NoNewline
$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Seconds 1
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect("127.0.0.1", 4443, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(500)) {
            $tcp.EndConnect($iar)
            $tcp.Close()
            $ready = $true
            break
        }
        $tcp.Close()
    } catch {
        # connect refused; keep trying
    }
    Write-Host "." -NoNewline
}
Write-Host ""

if (-not $ready) {
    try { Stop-Process -Id $agentProc.Id -Force } catch {}
    throw "Agent didn't bind 127.0.0.1:4443 within 60s. Check $env:LOCALAPPDATA\Hawcx\agent\logs\agent.log"
}
Write-Host "    Agent ready (PID $($agentProc.Id))" -ForegroundColor Green

# Start demo. Same Hidden window + inherited env. The Express
# server's own console.log lands in its stdout, which is invisible
# with -WindowStyle Hidden -- fine for happy-path; tail the demo
# manually if you need to debug.
Write-Host "==> Starting demo-app..." -ForegroundColor Cyan
$demoProc = Start-Process node -ArgumentList "server.js" `
    -WorkingDirectory $DemoDir -PassThru -WindowStyle Hidden

# Wait for the demo's TCP listener too (same probe pattern).
Write-Host "    Waiting for 127.0.0.1:$Port ..." -NoNewline
$ready = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect("127.0.0.1", $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(500)) {
            $tcp.EndConnect($iar)
            $tcp.Close()
            $ready = $true
            break
        }
        $tcp.Close()
    } catch {}
    Write-Host "." -NoNewline
}
Write-Host ""

if (-not $ready) {
    try { Stop-Process -Id $agentProc.Id -Force } catch {}
    try { Stop-Process -Id $demoProc.Id -Force } catch {}
    throw "Demo didn't bind 127.0.0.1:$Port within 30s."
}
Write-Host "    Demo ready (PID $($demoProc.Id))" -ForegroundColor Green

# Persist the PIDs so -Stop can clean up cleanly even if the user
# closes this shell.
New-Item -ItemType Directory -Force -Path $PidDir | Out-Null
$pidPayload = @{
    AgentPid     = $agentProc.Id
    DemoPid      = $demoProc.Id
    StartedAt    = (Get-Date).ToString("o")
    ConfigIdPrefix = $ConfigIdPrefix
    BaseUrl      = $BaseUrl
    Port         = $Port
}
$pidPayload | ConvertTo-Json | Out-File $PidFile -Encoding utf8

Write-Host ""
Write-Host "==> Running" -ForegroundColor Green
Write-Host ""
Write-Host "    Agent : PID $($agentProc.Id), https://127.0.0.1:4443/v1/health"
Write-Host "    Demo  : PID $($demoProc.Id), http://localhost:$Port"
Write-Host ""
Write-Host "Open: http://localhost:$Port" -ForegroundColor Cyan
Write-Host "Stop: pwsh scripts/run-demo.ps1 -Stop"
Write-Host ""
