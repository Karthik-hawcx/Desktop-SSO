# Hawcx Desktop Agent

                                                  
 ▄▄    ▄▄                                         
 ██    ██                                         
 ██    ██   ▄█████▄ ██      ██  ▄█████▄  ▀██  ██▀ 
 ████████   ▀ ▄▄▄██ ▀█  ██  █▀ ██▀    ▀    ████   
 ██    ██  ▄██▀▀▀██  ██▄██▄██  ██          ▄██▄   
 ██    ██  ██▄▄▄███  ▀██  ██▀  ▀██▄▄▄▄█   ▄█▀▀█▄  
 ▀▀    ▀▀   ▀▀▀▀ ▀▀   ▀▀  ▀▀     ▀▀▀▀▀   ▀▀▀  ▀▀▀ 
                                                  
                                                  

_Author: Selva Kumaraswamy, CTO_

A Windows-only desktop daemon that **gates Hawcx authentication on Windows Hello** and owns the device-bound credential in TPM-resident hardware. Replaces the browser-side `@hawcx/core` UAK + ZKA crypto with a Rust agent so a Chrome user gets a sub-3-second biometric login that survives Incognito, browser-profile resets, and IndexedDB wipes.

> **Status (2026-05-03):** Phase A.4 is the only enrollment path. UAK lives in the TPM as a P-256 NCrypt key (Microsoft Platform Crypto Provider). Hello-gates every sign-in. Falls back to a clean `502 TPM_REQUIRED` on TPM-less hardware.

---

## Table of contents

- [What it does](#what-it-does)
- [Repository layout](#repository-layout)
- [System architecture](#system-architecture)
- [Sign-in flow](#sign-in-flow)
- [Enrollment flow (first run)](#enrollment-flow-first-run)
- [Three independent stores — what "forget" means](#three-independent-stores--what-forget-means)
- [Security model at a glance](#security-model-at-a-glance)
- [Demo experience](#demo-experience)
- [Quick start](#quick-start)
- [HTTP surface](#http-surface)
- [Build & test](#build--test)
- [Phase status](#phase-status)
- [Where to look first](#where-to-look-first)
- [Further reading](#further-reading)

---

## What it does

| Concern | Without the agent | With the agent |
|---|---|---|
| **UAK storage** | WebCrypto keypair in IndexedDB, per browser profile | TPM-resident P-256 key (NCrypt, Platform Crypto Provider). Non-extractable. |
| **Biometric gate** | None (or browser WebAuthn at the IDP's discretion) | Windows Hello fires *before* every sign-in via `UserConsentVerifier` |
| **Incognito tab** | Treated as a new device → OTP required | Uses the same TPM-resident UAK → no OTP |
| **Cross-browser** | Each Chrome / Edge / Firefox profile bootstraps independently | One TPM key shared by every browser on the same Windows account |
| **Compromise of browser storage** | UAK extractable from disk | UAK never leaves the TPM; signing requires a Hello prompt |
| **Sign-in latency** | Network + WebCrypto + IndexedDB | Network + Hello + NCrypt sign (sub-3-second goal) |

By default the agent is invisible — tray icon only, no main window. Behind the `HAWCX_AGENT_DASHBOARD_ENABLED=1` flag the tray gains an "Open dashboard… (requires Hello)" entry that opens a Hello-gated diagnostics window (Status / Accounts / Logs / Diagnostics tabs); see [Demo experience](#demo-experience). Demo runs in any browser at `http://localhost:3000` and talks to the agent over loopback HTTPS.

---

## Repository layout

```
agent/                          Tauri 2 + Rust desktop daemon
  src-tauri/
    src/
      main.rs                   Entry, tray, AppState wiring, file-log appender,
                                tray "Open log file" + "Copy diagnostics"
      server.rs                 axum + axum-server + rustls (127.0.0.1:4443)
      tls.rs                    rcgen self-signed cert (10-year POC validity)
      biometric.rs              UserConsentVerifier wrapper + per-account
                                presence cache (60s) + note_presence_for
      crypto.rs                 Ed25519 keygen + signing + base64url
      storage.rs                KeyStore trait + DPAPI/TPM impls + DeviceRecord
      tpm.rs                    KeyCredentialManager (Hello-bound AES wrap key)
      tray_icon.rs              Tray-icon variants (default + TPM-unavailable badge)
      dashboard.rs              Hello-gated dashboard window IPC commands
                                (PR #15; behind HAWCX_AGENT_DASHBOARD_ENABLED=1)
      ncrypt/                   Win32 NCrypt FFI for TPM-resident P-256 UAK
        mod.rs                  NCryptBackend trait + RealBackend selection
        real.rs                 Microsoft Platform Crypto Provider impl
        mock.rs                 In-memory P-256 (tests only)
      idp_client.rs             IdpClient trait + HawcxIdpClient + Mock
      wire.rs                   IDP request/response shapes
      zka.rs                    ZKA primitives (X25519 DH, HKDF, AES-GCM,
                                Ed25519, dfp helpers — A.3.1 path)
      zka_a4.rs                 Phase A.4 — TPM-resident P-256 UAK enrollment
      handlers/
        health.rs               GET  /v1/health   (build_response shared with
                                                   dashboard IPC)
        presence.rs             POST /v1/presence_check
        list_accounts.rs        GET  /v1/list_accounts
        uak.rs                  POST /v1/uak_{create,lookup,derive,delete}
        setup.rs                POST /v1/setup_device_full,
                                POST /v1/device_challenge_full
        enroll.rs               POST /v1/enroll          (legacy groundwork)
        authenticate.rs         POST /v1/authenticate    (legacy groundwork)
  ui/
    index.html                  Tauri default app shell
    dashboard/                  Hello-gated dashboard SPA
      index.html                Tabs: Status / Accounts / Logs / Diagnostics
      dashboard.css             ARIA tablist, prefers-reduced-motion,
                                forced-colors honored
      dashboard.js              Idle auto-lock (5min JS / 10min Rust backstop),
                                "Try to break it" §7 panel
  installer/                    Phase A.6 PR-7 — WiX 6 MSI + firstrun helper
    wix/
      Hawcx.wxs                 MSI source: file install, HKLM keys,
                                LaunchConditions, Active Setup, Scheduled Task
                                + force-purge CustomActions, firewall exception
      Hawcx-DesktopAgent.xml    Scheduled-Task definition (Logon trigger +
                                EventTrigger on EventID 1000 + RestartOnFailure)
      install-task.ps1          Helper invoked by InstallScheduledTask CA;
                                substitutes INSTALLFOLDER and runs schtasks
      install-purge-tombstone.ps1   PR-7d: copies purge-helper.exe to
                                    %ProgramData%\Hawcx\purge\ + writes
                                    Active Setup entry that survives uninstall
    firstrun/                   `hawcx-agent-firstrun.exe` (PR-7b)
      Cargo.toml                Standalone crate (NOT a workspace member)
      src/main.rs               Per-user bootstrap: HKCU Run, FirstRunMs,
                                spawn agent w/ CREATE_BREAKAWAY_FROM_JOB,
                                audit log to %LOCALAPPDATA%\Hawcx\agent\firstrun.log
    purge-helper/               `hawcx-agent-purge-helper.exe` (PR-7d)
      Cargo.toml                Standalone crate (separate dep closure)
      src/main.rs               Per-user state wipe: HKCU\SOFTWARE\Hawcx\Agent,
                                HKCU\Run\HawcxAgent, %APPDATA%\Hawcx\agent,
                                %LOCALAPPDATA%\Hawcx\agent
    build.ps1                   Orchestrator: cargo build --release ×3 + wix build

sdk-wrapper/                    TypeScript module loaded by the demo browser
  src/
    index.ts                    HawcxDesktopPresence (gate + listAccounts)
    agent-client.ts             Localhost HTTPS client
    crypto-storage.ts           AgentCryptoStorage (Phase A.3 proxy)

demo-app/                       Vanilla JS + Express demo
  server.js                     Express + tolerant /oauth2/token exchange
  login.js                      @hawcx/core flow gated on the agent
  vendor/hawcx-core/            Patched @hawcx/core (RemoteCryptoStorage hooks)

docs/
  README.md                     Older POC-only doc (kept for history)
  ARCHITECTURE.md               Trait boundaries + spec section → code map
  DEMO.md                       Step-by-step demo runbook
  Hawcx_v1_Windows_Agent_Profile.md
  SECURITY-ARCHITECTURE.md
  POSITIONING-CLAIMS.md
  superpowers/{plans,specs}/    Phase A.3, A.3.1, A.4 design + plan docs

scripts/
  dev-env.ps1                   Loads MSVC env (LIB/INCLUDE) for cargo
  check-hawcx-core-drift.*      CI guard against upstream SDK drift

CHANGELOG.md                    Backfilled history of every push
CLAUDE.md                       Engineering notes — read before changing crypto
hawcx-desktop-agent-spec.md     Canonical spec — current state of the agent
hawcx-desktop-agent-poc-spec-historical.md
                                Frozen original POC spec (source of truth for §refs)
```

---

## System architecture

```mermaid
flowchart LR
    subgraph Browser["Chrome / Edge — http://localhost:3000"]
        Demo["demo-app login.js"]
        SDK["@hawcx/core 2.4.1<br/>(vendored fork)"]
        Wrapper["sdk-wrapper<br/>HawcxDesktopPresence"]
    end

    subgraph User["User-facing agent surfaces (Tauri)"]
        Tray["Tray menu<br/>Accounts · Lock now ·<br/>Open log · Copy diag"]
        Dash["Dashboard window<br/>(Hello-gated, opt-in)<br/>Status / Accounts /<br/>Logs / Diagnostics"]
    end

    subgraph Agent["Rust agent — 127.0.0.1:4443 (loopback HTTPS only)"]
        HTTP["axum router"]
        IPC["Tauri IPC<br/>dashboard_*"]
        Bio["biometric.rs<br/>UserConsentVerifier<br/>per-account 60s cache"]
        TPM["ncrypt/real.rs<br/>P-256 UAK<br/>Microsoft Platform CSP"]
        WrapKey["tpm.rs<br/>KeyCredentialManager<br/>Hello-bound AES wrap"]
        Storage["storage.rs<br/>TpmKeyStore + DPAPI"]
        ZKA["zka_a4.rs<br/>HKDF + AES-GCM +<br/>2-of-2 XOR"]
    end

    subgraph IDP["Hawcx IDP — https://&lt;tenant&gt;.hawcx.com"]
        State["/v1/* state machine"]
        OAuth["/oauth2/token"]
        JWKS["/keys"]
    end

    subgraph DemoSrv["Demo Express server — :3000"]
        Exchange["exchangeCodeTolerant<br/>(clock-skew safe)"]
    end

    Demo -->|"presence.gate(reason)"| Wrapper
    Wrapper -->|loopback HTTPS| HTTP
    Tray -->|menu actions| IPC
    Dash -->|"dashboard_* (window-pinned ACL)"| IPC
    IPC --> Bio
    IPC --> Storage
    HTTP --> Bio
    HTTP --> ZKA
    ZKA --> TPM
    Storage --> WrapKey
    WrapKey --> Bio
    HTTP --> Storage
    SDK -->|"X-Config-Id"| State
    Demo -->|"/api/exchange"| DemoSrv
    DemoSrv -->|"/oauth2/token"| OAuth
    DemoSrv -->|"/keys (JWKS)"| JWKS
```

**Key boundaries:**

- **Loopback only.** Agent binds `127.0.0.1:HAWCX_AGENT_PORT` (default 4443; falls back to an OS-assigned ephemeral port if 4443 is taken on the same machine — see Phase A.6 PR-4 and `port_json.rs`). The chosen port is recorded in `%APPDATA%\Hawcx\agent\port.json` (schema v2: carries `port`, `cert_sha256_hex`, and `bearer_token` — see "Security model at a glance" below) for in-process Tauri-IPC consumers and SDK readers. The loopback bind is the invariant, never `0.0.0.0`. CORS allow-list pinned to `http://localhost:3000` and `http://127.0.0.1:3000`. Spec §4.4.1 + §8.2.
- **Hello in the agent process.** The browser never talks to Windows Hello directly. The agent calls `UserConsentVerifier::RequestVerificationAsync` and returns a presence outcome.
- **UAK never leaves the TPM.** P-256 private key created with NCrypt + `MS_PLATFORM_CRYPTO_PROVIDER`, non-extractable, key-handle re-opened on demand and gated by Hello (`KeyCredentialManager` AES wrap key).

---

## Sign-in flow

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant B as Browser (login.js)
    participant W as sdk-wrapper
    participant A as Agent (127.0.0.1:4443)
    participant H as Windows Hello
    participant T as TPM (NCrypt)
    participant S as @hawcx/core (vendored)
    participant I as Hawcx IDP

    U->>B: Click "Sign in with Hawcx"
    B->>W: presence.gate({reason})
    W->>A: GET /v1/health (500 ms timeout)
    A-->>W: 200 {tpm_available:true, ...}
    W->>A: POST /v1/presence_check
    A->>H: UserConsentVerifier.RequestVerificationAsync
    H-->>U: Hello prompt (face / fingerprint / PIN)
    U-->>H: approve
    H-->>A: Verified
    A-->>W: {outcome:"verified"}
    W-->>B: gate ok

    B->>S: auth.start(email)
    S->>I: select_method, enter_code, device_challenge
    Note over S,A: Phase A.3 — SDK's CryptoStorage<br/>round-trips through the agent
    S->>A: POST /v1/uak_derive (signs over TPM key)
    A->>T: NCryptSignHash (P-256 ECDSA)
    T-->>A: signature
    A-->>S: derived bits
    S->>I: submit_signature
    I-->>S: {status:"completed", authCode}
    S-->>B: getCompletion → {authCode, codeVerifier}

    B->>+B: POST /api/exchange
    B->>I: /oauth2/token (PKCE)
    I-->>B: id_token (RS256)
    B-->>U: "Welcome, {claims.email}"
```

**Latency budget (target):** ~3 seconds end-to-end on a warm cache. `/v1/health` is a sub-millisecond loopback round-trip; Hello dominates (~500 ms typical) when the presence cache is cold.

---

## Enrollment flow (first run)

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant B as Browser
    participant A as Agent
    participant T as TPM (NCrypt)
    participant I as Hawcx IDP

    U->>B: Enter email, click "Sign in"
    B->>A: presence.gate (Hello)
    A-->>B: verified
    B->>I: select_method → enter_code (OTP email)
    U-->>B: Enter OTP code
    B->>I: verify OTP
    I-->>B: ok, request setup_device

    B->>A: POST /v1/setup_device_full {email, configId}
    A->>T: NCryptCreatePersistedKey (P-256, MS_PLATFORM_CRYPTO_PROVIDER)
    T-->>A: TPM key handle
    A->>T: NCryptExportKey (public bytes)
    T-->>A: P-256 public key
    A->>A: derive Ed25519 wrap_key, X25519 share, dfp,<br/>build keyset+hindex per Hawcx_v1 profile
    A-->>B: setup_device payload
    B->>I: /v1/setup_device
    I-->>B: trusted

    Note over U,T: From now on, every sign-in skips OTP<br/>because the IDP recognizes the TPM-bound public key.
```

**Three independent stores get populated:**

```mermaid
flowchart TD
    Enroll[setup_device_full]
    Enroll --> A1["Agent: DeviceRecord<br/>%APPDATA%/Hawcx/agent/&lt;sha256(email)&gt;.dev<br/>(TPM-wrapped via Hello key cred)"]
    Enroll --> B1["Browser IndexedDB:<br/>SDK UAK (legacy) — Phase A.3 makes this<br/>round-trip to the agent"]
    Enroll --> C1["IDP: trusted-device row<br/>(config_id, userid, dfp)"]

    classDef agent fill:#dbeafe,stroke:#1e40af
    classDef browser fill:#fef3c7,stroke:#a16207
    classDef idp fill:#dcfce7,stroke:#166534
    class A1 agent
    class B1 browser
    class C1 idp
```

---

## Three independent stores — what "forget" means

A single Hawcx account on a single browser+device combo has its enrollment state spread across three independent stores. **"Forget from tray" is a local-only picker removal** — it does not log the device out everywhere. (CLAUDE.md has the full discussion.)

| Store | Owner | Cleared by tray "Forget"? | Cleared by DevTools wipe? |
|---|:---:|:---:|:---:|
| Agent `DeviceRecord` (TPM-wrapped) | Agent | yes | no |
| SDK UAK (IndexedDB) | Browser | no | yes |
| Trusted-device row | IDP | no | no |

To actually force OTP again: revoke the device server-side via the Hawcx admin console.

---

## Security model at a glance

| Property | Mechanism |
|---|---|
| Loopback bind | `127.0.0.1` only; rejects `0.0.0.0`. Default port 4443; falls back to ephemeral if 4443 is taken (FUS multi-user case), with the chosen port recorded in `%APPDATA%\Hawcx\agent\port.json`. Spec §4.4.1. |
| `port.json` discovery manifest | Schema v2 carries `schema_version: 2`, `port`, `cert_sha256_hex` (TLS cert pin, sanity check only), `bearer_token`, `pid`, `issued_at_ms`. v1 readers ignore `bearer_token` gracefully (forward-compat). Per-Windows-user ACL via `%APPDATA%` inheritance — the token's secrecy boundary is the Windows user account, same as DPAPI / Hello / NCrypt. (GA prereq #10.) |
| Per-session bearer token | 32-byte CSPRNG (`OsRng`), base64url-encoded, generated once at agent startup, exported via `port.json` v2 for SDK / dashboard consumers to send as `Authorization: Bearer <token>`. **Pre-staged but not yet enforced on routes** — `server::check_bearer_token` exists with full unit coverage; route-mount middleware lands in a follow-up PR once SDK reads + sends the token. Token is process-lifetime (no persistence beyond `port.json`, no rotation mid-process). Threat model: defends against on-host non-Hawcx processes that can talk to loopback but cannot read `%APPDATA%\Hawcx\agent\port.json` (cross-user attackers — different Windows account, no read-ACL). (GA prereq #10.) |
| CORS allow-list | Pinned to `http://localhost:3000` and `http://127.0.0.1:3000`; `allow_headers` includes `authorization` to pre-stage the bearer-token rollout. Spec §4.4.2. |
| Self-signed cert | rcgen, 10-year POC validity, manual trust per `DEMO.md`. |
| UAK at rest | TPM-resident P-256 (NCrypt, MS Platform Crypto Provider). Non-extractable. |
| UAK use | Gated by Windows Hello via `KeyCredentialManager` AES wrap key. |
| Legacy Ed25519 keys | DPAPI-wrapped at `%APPDATA%/Hawcx/agent/keys/<sha256(email)>.key`. |
| Per-Windows-user isolation | DPAPI + Hello + NCrypt all scoped to the signed-in Windows account. Two humans on one PC need two Windows accounts (CLAUDE.md). |
| Presence cache | Operator-tunable via the dashboard's Settings tab (default 60s TTL, per-account scope; persisted to `settings.json`). |
| Self-integrity check | At startup, the agent verifies its own Authenticode signature via `WinVerifyTrust`. On `Tampered`, agent enters restricted mode and Hello-gated handlers refuse with `503 INTEGRITY_FAILED`. (Phase A.6 PR-2.) |
| Kill-switch advisory | Agent fetches `<base_url>/.well-known/hawcx/advisories.json` on startup; on Hawcx-signed deny-list match for the running version, agent enters restricted mode. (Phase A.6 PR-3.) Trusted-ops public keys live in `advisories.rs::TRUSTED_OPS_KEYS_RAW` (currently a placeholder; populated through the multi-person key ceremony documented in [`docs/ADVISORY-KEY-CEREMONY.md`](docs/ADVISORY-KEY-CEREMONY.md) — GA prereq #9b). Rotation supports multi-key overlap so an old + new key both verify during the cut-over window. |
| FUS / RDP-disconnect | `session_monitor` polls every 60s; on `WTSActive → WTSDisconnected`, eagerly clears wrap + presence caches so a returning user re-prompts Hello. Supervisor respawns the monitor with a 60s backoff on panic and emits Event Log critical so silent watchdog death is observable. (Phase A.6 PR-5.) |
| Fleet observability | `%APPDATA%\Hawcx\agent\heartbeat.json` updated every 60s with version + uptime + last-Hello age + TPM availability + account count + integrity status + restricted flag. Atomic temp+rename. ME EC / Intune / SCCM custom inventory queries can ingest the file directly; no network calls by default. (Phase A.6 PR-6.) |
| Admin policy via HKLM | `HKLM\SOFTWARE\Hawcx\Agent` carries operator-imposed policy (read by `admin_policy.rs`, fail-soft if unset): `MaxPresenceTtlSecs` (REG_DWORD) caps the dashboard's "Skip Hello" slider; `HeartbeatEndpoint` (REG_SZ) opts in to network heartbeat; `DisableAutostart` (REG_DWORD) kills HKCU Run-key autostart. Read on demand so GPO updates apply without restart. (Phase A.6 PR-6.) |
| Logging discipline | Never logs key bytes, decrypted material, signatures, or full challenges. Spec §4.10. |
| TPM-less hardware | Returns `502 TPM_REQUIRED` from `/v1/setup_device_full` (Phase A.4). |
| Event Log channel | Structured events emitted to `Application` channel under source `Hawcx Desktop Agent` for SIEM ingest (IDs 1000–3001 per spec §13.1). |
| CI hygiene | `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, demo contract tests, `@hawcx/core` drift detector. |

---

## Demo experience

The demo is shaped for a security evaluator, not a product walkthrough. Two artifacts make the threat model legible inside the page:

**Three-preconditions panel** *(shipped — see [demo-app/server.js](demo-app/server.js))*

Mirrors `SECURITY-ARCHITECTURE.md §1`'s central claim. Three live cards in the left brief column:

```
I    Windows user unlocked              READY   ← agent reachable on 127.0.0.1:4443
II   Windows Hello passed               VERIFIED ← last presence Ns ago (configurable TTL — default 60s)
III  TPM present, key non-extractable   BOUND   ← MS_PLATFORM_CRYPTO_PROVIDER · export_policy=0
```

Below the cards: a blockquote of the §1 claim verbatim ("Removing the laptop's disk doesn't help; running as a different Windows user doesn't help; phishing doesn't help."), then a §12 algorithm-constants strip — `profile · kdf · wrap · sig · kex · ksp · dfp · split` — pulled live from `/v1/health`. Refreshes on init, on the Re-check button, and after every successful sign-in.

**"Try to break it" panel** *(shipped — see the dashboard's Diagnostics tab)*

One row per `SECURITY-ARCHITECTURE.md §7` attacker scenario (`§7.1` cancel Hello / drop agent · `§7.2` open `.meta` sidecar / simulate UAK_LOST · `§7.3` Lock now · `§7.4` LAN-reach proof · `§7.5` different-Windows-user proof). Each row shows the expected outcome and a live ✓/✗ after the probe runs. Lives in the Hello-gated dashboard window (PR #15) and is wired through the `dashboard_probe_*` IPC commands rather than the original env-flag-gated HTTP route plan.

**Hello-gated dashboard window** *(shipped — PR #15 + redesign, opt-in via `HAWCX_AGENT_DASHBOARD_ENABLED=1`)*

Tray gains an "Open dashboard… (requires Hello)" entry. Click → Hello prompt → a Tauri webview opens with four tabs styled with the canonical [demo-app `DESIGN.md`](demo-app/DESIGN.md) tokens (dark-first surface scale, hawcx-blue accents, Radio Canada Big + Geist + Geist Mono + Michroma type stack, hairline-only depth, aurora glow):

- **Status** — plain-English summary leading with "Everything is working." Three preconditions ("Unlocked / Verified / Bound") with full-sentence explanations of what each one proves, plus the saved-sign-ins table (per-row Forget + Probe Meta). Live `/v1/health` poll.
- **Activity** — Recent + Full log (search + level filter + auto-scroll + reveal-in-Explorer) + the redacted Diagnostics bundle (Rebuild + Copy).
- **Settings** — operator-tunable presence cache scope (`per-account` / `universal` / `disabled`) + TTL (Off / 30s / 1m / 2m / 5m / 10m) + dashboard idle-lock minutes (1 / 5 / 10 / 15 / 30). Server-side values persist to `%APPDATA%\Hawcx\agent\settings.json`; idle minutes persist to `localStorage`.
- **Engineering** — debug surface: the §1 verbatim claim blockquote, the §12 algorithm-constants strip, and the "Try to break it" table mapping each `SECURITY-ARCHITECTURE.md §7` attacker scenario to a probe button with live ✓/✗ result.

**Two-layer IPC auth.** Tauri's `capabilities/dashboard.json` pins commands to the `"dashboard"` window label at the runtime layer; per-call `window.label() == "dashboard"` guards inside each command are the second layer. **Idle auto-lock** at the user-configured minute count (default 5) on the JS side, with a 10-minute Rust-side `Focused(false)` watchdog as a defense-in-depth backstop. Re-opening requires fresh Hello. This closes the §7.3 unattended-laptop posture — pre-PR-#15 anyone with physical access could right-click → see your enrolled accounts; now they need a biometric click first.

---

## Quick start

Pre-reqs: Windows 11 with Hello configured, TPM 2.0, Rust 1.95+, Node.js 20+, VS 2022 Build Tools (C++ workload + Win11 SDK).

### One-shot (recommended)

`scripts/run-demo.ps1` builds the debug agent if needed, starts it in the
background, waits for the loopback HTTPS server to bind, installs
`demo-app` deps, starts the demo's Express server, and prints the URL.
It also wires the AVG / corp-proxy TLS-interception workaround for the
Node-side `oauth.exchangeCode` fetch.

```powershell
# Single command — builds (first run), runs agent, runs demo, prints URL.
pwsh scripts/run-demo.ps1 -ConfigId <your-hawcx-config-id>

# Override the IDP (defaults to https://hx-dev-eks-api.hawcx.com/v1)
pwsh scripts/run-demo.ps1 -ConfigId <id> -BaseUrl https://<your-tenant>.hawcx.com/v1

# Force a fresh cargo build (after pulling main / switching branches)
pwsh scripts/run-demo.ps1 -ConfigId <id> -Build

# Stop the agent + demo this script started
pwsh scripts/run-demo.ps1 -Stop
```

Env-var equivalents — `$env:HAWCX_CONFIG_ID`, `$env:HAWCX_BASE_URL`,
`$env:DEMO_PORT` (defaults to 3000). PIDs are persisted to
`$env:LOCALAPPDATA\Hawcx\demo-pids.json` so `-Stop` works across shells.

The script uses the debug binary on purpose: unsigned release builds
trip the agent's integrity self-check and disable Hello-gated paths
(`restricted: true`). Debug builds (`cfg(debug_assertions)`) flip the
policy off so dev runs work end-to-end without an EV cert.

Open <http://localhost:3000>. See [docs/DEMO.md](docs/DEMO.md) for the cert-trust step (admin) so the Hello pre-gate fires.

### Manual (if you need to drive each piece yourself)

```powershell
# 1. Configure (from the Hawcx Admin Console → Project Settings)
$env:HAWCX_CONFIG_ID = "..."
$env:HAWCX_BASE_URL  = "https://<your-tenant>.hawcx.com/v1"

# 2. Load MSVC env (every fresh shell, once)
. .\scripts\dev-env.ps1

# 3. Run the agent (tray icon appears; no main window)
cd agent\src-tauri
cargo install tauri-cli --version "^2.0" --locked   # one-time
cd ..
cargo tauri dev

# 4. (separate shell) Build the wrapper + start the demo
cd sdk-wrapper
npm install ; npm run build
cd ..\demo-app
npm install ; npm start
```

---

## HTTP surface

All endpoints live on `https://127.0.0.1:4443`. CORS is pinned. `X-Config-Id` is forwarded for IDP calls.

| Method | Path | Purpose |
|---|---|---|
| `GET`  | `/v1/health` | Liveness + capability advertisement: `version`, `bind` (loopback host:port reflecting the active `HAWCX_AGENT_PORT`), `tpm_available`, `supported_methods`, plus a `preconditions` block — `last_hello_age_seconds`, static `profile` constants per §12, and `tpm.{available, provider, export_policy, ready_to_sign}`. Returns `200 OK` when the agent is healthy and `503 SERVICE_UNAVAILABLE` when `state.is_restricted()` (integrity check failed or kill-switch advisory matched). The full JSON body — including the `integrity` variant and `restricted` boolean — is returned in both cases so observability can read the specific reason. Drives the demo's three-preconditions panel and the dashboard's Status tab. |
| `POST` | `/v1/presence_check` | Fire Hello; return `verified` / `cancelled`. Used by `presence.gate()`. |
| `GET`  | `/v1/list_accounts` | Picker rows (one entry per enrolled `(config_id, email)`). |
| `POST` | `/v1/uak_create` | Create UAK for `(config_id, email)`. Idempotent: a second create for the same account returns `409 CONFLICT` rather than silently overwriting (which would desync the agent from the IDP that holds the public key from the first create). Callers that want to re-enroll must `/v1/uak_delete` first. |
| `POST` | `/v1/uak_lookup` | Has UAK? Returns the IDP-replay tuple `(keyset, hindex, sk2)` on the A.3.1 fast path — gated on Windows Hello (the per-account presence cache satisfies repeated calls within the TTL window). The agent's "Hello on every sign-in" claim applies to this endpoint too; a fresh sign-in fires a Hello prompt even though `.meta` is plaintext on disk. |
| `POST` | `/v1/uak_derive` | Sign over the TPM key (Hello-gated). |
| `POST` | `/v1/uak_delete` | Forget from picker (local-only; see CLAUDE.md). |
| `POST` | `/v1/setup_device_full` | Phase A.4 — full Rust enrollment with TPM-resident UAK. Returns 502 `TPM_REQUIRED` on TPM-less hosts. |
| `POST` | `/v1/device_challenge_full` | Phase A.4 — full Rust challenge response. |
| `POST` | `/v1/enroll`, `/v1/authenticate` | Legacy groundwork (kept for back-compat tests). |

---

## Build & test

```powershell
. .\scripts\dev-env.ps1     # MSVC env (Windows only)

cd agent\src-tauri
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

cd ..\..\sdk-wrapper
npm test                    # vitest

cd ..\demo-app
npm test                    # contract tests for /oauth2/token wire shape
```

CI (`.github/workflows/agent-ci.yml`) runs all three on push.

### Code coverage (Phase A.6 PR-1 of the TDD retrofit)

CI measures line coverage for every Rust crate + JS package on every
pull request and uploads `lcov.info` files as a `coverage-lcov`
artifact. No threshold gate yet — the job runs after `cargo test` and
`npm test` succeed and is purely informational while we ratchet up
coverage on `agent/installer/firstrun` (14 tests today, from PR-3 of
the TDD retrofit) and `agent/installer/purge-helper` (13 tests today,
from PR-4).

To run coverage locally:

```powershell
# Rust (per crate)
cargo install cargo-llvm-cov --locked
cd agent\src-tauri
cargo llvm-cov --all-targets --html        # writes target\llvm-cov\html\
cargo llvm-cov report --summary-only       # prints a one-line summary

# JS — demo-app
# `node --test lib/` (directory) discovers `*.test.{cjs,mjs,js}`
# automatically and works on bash + pwsh + cmd. `lib/*.test.js`
# only works in shells that expand the glob (bash, fish); pwsh
# passes the literal pattern to node which then fails with
# "Could not find 'lib/*.test.js'".
cd demo-app
npx c8 --reporter=lcov --reporter=text node --test lib/

# JS — sdk-wrapper
cd sdk-wrapper
npm install --no-save @vitest/coverage-v8
npx vitest run --coverage
```

### MSI installer (Phase A.6 PR-7a + PR-7b + PR-7c + PR-7d)

```powershell
# Prerequisites: .NET 8 SDK + WiX v6 + WiX firewall/util extensions +
# MSVC build tools (the `windows` crate requires MSVC's link.exe; run
# from a VS Developer PowerShell prompt or source scripts/dev-env.ps1
# first — same gotcha as the main agent build).
. .\scripts\dev-env.ps1
dotnet tool install --global wix --version 6.0.0
wix extension add --global WixToolset.Firewall.wixext/6.0.0
wix extension add --global WixToolset.Util.wixext/6.0.0

# Build the MSI (compiles main agent + firstrun helper, then runs wix build)
pwsh agent\installer\build.ps1 -Version 0.1.0
# → agent\src-tauri\target\installer\hawcx-agent-0.1.0-x64.msi
```

The MSI installs two binaries to `%ProgramFiles%\Hawcx\Desktop Agent\`:
`hawcx-desktop-agent.exe` (the main agent) and `hawcx-agent-firstrun.exe`
(the per-user bootstrap helper). It writes `HKLM\SOFTWARE\Hawcx\Agent\{BaseUrl,
ConfigId, DashboardEnabled, InstalledVersion}` from the corresponding MSI
properties, and registers an Active Setup component at
`HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{HAWCX-AGENT-GUID}`
with `Version=1,0,0,0` (note the comma separators per spec §5.1 — dots
silently disable Active Setup's version comparison). LaunchConditions
enforce Windows 10 1903+ (build 18362) and an admin install context.
`MajorUpgrade` is enabled with downgrades blocked. Scheduled Task / firewall
/ force-purge (PR-7c) and Authenticode signing (PR-8) are not yet wired —
output is unsigned.

**Per-user first-launch.** On the first interactive logon after install,
Active Setup invokes `hawcx-agent-firstrun.exe` once per Windows user. The
helper writes `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\HawcxAgent`
(unless the operator set `HKLM\SOFTWARE\Hawcx\Agent\DisableAutostart=1`),
stamps `HKCU\SOFTWARE\Hawcx\Agent\{FirstRunMs, FirstRunVersion}`, spawns
the main agent via `CreateProcessW` with `CREATE_BREAKAWAY_FROM_JOB`, and
appends one line to `%LOCALAPPDATA%\Hawcx\agent\firstrun.log` (last 50
entries retained). The helper is idempotent — re-invocations after
`FirstRunMs` is set are a no-op recorded as `skipped:already-bootstrapped`
in the audit log.

**Force-purge (PR-7d).** Default uninstall PRESERVES per-user state
(`%APPDATA%\Hawcx\agent\`, `HKCU\SOFTWARE\Hawcx\Agent\`, the HKCU
Run-key) per spec §7.3 — uninstalls are often a precursor to reinstall
with different config, and wiping user enrollments would force every
user to re-enroll via email-OTP at fleet scale. Operators who need a
true wipe pass `HAWCX_PURGE_USER_STATE=1` on the uninstall cmdline:

```powershell
msiexec /x {HAWCX-AGENT-PRODUCT-CODE} /quiet HAWCX_PURGE_USER_STATE=1
```

Mechanics: a `WritePurgeTombstone` deferred CustomAction copies
`hawcx-agent-purge-helper.exe` from `INSTALLFOLDER` to
`%ProgramData%\Hawcx\purge\` (a survival path the MSI uninstall
doesn't manage) and writes a new Active Setup entry pointing at
the copy. The MSI uninstall continues normally (removes Program
Files, HKLM keys, the firstrun Active Setup entry, the task, the
firewall rule); the purge tombstone survives. On each interactive
user's next logon, Active Setup runs the helper which wipes
HKCU\SOFTWARE\Hawcx\Agent + HKCU\Run\HawcxAgent + %APPDATA%\Hawcx\agent
+ %LOCALAPPDATA%\Hawcx\agent. The helper logs an outcome line to
`%LOCALAPPDATA%\Hawcx\agent\purge.log` BEFORE wiping the directory.
`KeyCredentialManager` credentials named `Hawcx:<sha>` are left
intact (no admin API to enumerate-and-delete them from a SYSTEM
context); a user who wants a truly-clean slate can remove them via
Settings → Sign-in options. Caveat: don't reinstall before all users
have logged in to consume the tombstone — concurrent firstrun + purge
on the same logon can race.

**Supervision: Scheduled Task + firewall (PR-7c).** The MSI also registers
the `Hawcx\Hawcx Desktop Agent` Scheduled Task (per spec §4.4) and a
Defender Firewall exception for the loopback HTTPS server.
The task has two triggers: (a) **Logon** — fires on every interactive
user logon as a belt to the HKCU `Run` key's suspenders, ensuring the
agent comes up even if HKCU is wiped or anti-malware strips Run keys;
(b) **EventTrigger** subscribed to Application-log entries from source
`Hawcx Desktop Agent` with EventID `1000` (the agent's panic-canary,
emitted by `session_monitor`'s supervisor) — re-runs the binary after
30s, recovering from crashes the in-process panic-supervisor couldn't
catch. Settings: `RestartOnFailure` 3 retries / 30 minute interval; runs
under principal `INTERACTIVE` (S-1-5-4) so the tray icon and Hello
prompts still work. Registration uses a small PowerShell wrapper
(`install-task.ps1`) shipped to `INSTALLFOLDER` because `schtasks
/Create /XML` doesn't substitute MSI properties — the wrapper reads
the bundled `Hawcx-DesktopAgent.xml`, replaces the `__INSTALL_FOLDER__`
placeholder, writes a UTF-16 temp file, and imports via schtasks.

```powershell
msiexec /i "agent\src-tauri\target\installer\hawcx-agent-0.1.0-x64.msi" /quiet `
    HAWCX_BASE_URL=https://idp.hawcx.com/v1 `
    HAWCX_CONFIG_ID=cfg-... `
    /l*v %TEMP%\hawcx-install.log
```

---

## Phase status

```mermaid
gantt
    title Phase progress
    dateFormat  YYYY-MM-DD
    axisFormat  %m-%d

    section POC scaffold
    Tauri tray + loopback HTTPS         :done, 2026-04-29, 2d
    Hello + DPAPI + IDP client          :done, 2026-04-30, 2d

    section Phase A.3 — agent as UAK store
    CryptoStorage proxy fork            :done, 2026-05-01, 1d
    Enable by default (PR #2)           :done, 2026-05-01, 1d
    Cleanup legacy A.2 hooks (PR #3)    :done, 2026-05-01, 1d

    section Phase A.3.1 — full byte-exact enrollment
    Setup + challenge handlers          :done, 2026-05-02, 1d
    Toggle + IDP wire algorithm fix     :done, 2026-05-02, 1d
    Enable by default (PR #6)           :done, 2026-05-02, 1d

    section Phase A.4 — TPM-resident UAK
    NCrypt FFI + MockBackend            :done, 2026-05-02, 1d
    zka_a4 + handlers                   :done, 2026-05-02, 1d
    NCrypt KDF_HKDF + 2-of-2 XOR        :done, 2026-05-02, 1d
    Enable by default (PR #9)           :done, 2026-05-03, 1d
    Drop legacy A.3.1 toggle (PR #10)   :done, 2026-05-03, 1d
    UAK_LOST recovery + telemetry       :done, 2026-05-03, 1d

    section Hardening
    CI workflow + drift detector        :done, 2026-05-03, 1d
    Demo contract tests                 :done, 2026-05-03, 1d
```

| Phase | State | Default | Notes |
|---|---|---|---|
| POC (1–9) | shipped | — | Tray, loopback HTTPS, Hello, DPAPI, IDP client, demo |
| A.3 — agent owns UAK | shipped | **on** | `RemoteCryptoStorage` round-trips browser SDK reads/writes through the agent |
| A.3.1 — full byte-exact device challenge | shipped | **on** (then retired by A.4) | Agent computes `keyset` + `hindex` to match SDK byte-for-byte |
| A.4 — TPM-resident UAK | shipped | **on** | Sole enrollment path. P-256 NCrypt key, Hello-gated. `tpm_available=false` returns 502 `TPM_REQUIRED`. |
| A.5 — multi-account picker | shipped | **on** | Tray submenu + `/v1/list_accounts` |
| A.6 (legacy label, retired) — Hello-bound TpmKeyStore | shipped | **on** | DPAPI fallback retained for hosts without `KeyCredentialManager` |
| Phase A.6 — Enterprise MDM deployment | in progress | — | Foundation PRs landed: schema-versioned records (#20), self-integrity + Event Log channel + restricted mode (#21), kill-switch advisory channel (#22), port-conflict fallback + `port.json` (#23), FUS / RDP-disconnect session monitor with respawn-on-panic supervisor (#24), heartbeat.json + admin policy regkeys (#26), bare WiX v6 MSI (#27), Active Setup + firstrun helper (#28), Scheduled Task + firewall (#29), force-purge custom action (#30), Task Scheduler XML regression test + PT30S→PT1M fix (PR-2 of the TDD retrofit). Next: EV signing + SLSA L3 (PR-8), verification matrix (PR-9), final documentation set (PR-10). Spec at [`docs/superpowers/specs/2026-05-05-phase-a6-mdm-deployment-design.md`](docs/superpowers/specs/2026-05-05-phase-a6-mdm-deployment-design.md). |
| A.7 — IDP-side device revoke | not started | — | Would let "Forget" mean "log out everywhere" |

See [CHANGELOG.md](CHANGELOG.md) for the per-commit history.

---

## Where to look first

| Symptom | File |
|---|---|
| Hello fires more than expected | [agent/src-tauri/src/biometric.rs](agent/src-tauri/src/biometric.rs) (presence cache) and [agent/src-tauri/src/tpm.rs](agent/src-tauri/src/tpm.rs) (per-credential AES wrap-key cache) |
| Picker shows wrong/stale accounts | [agent/src-tauri/src/storage.rs](agent/src-tauri/src/storage.rs) — `TpmKeyStore::list_accounts` reads `*.meta` sidecars |
| OTP fires every login despite enrollment | TPM didn't ship — health endpoint will report `tpm_available:false`. See [docs/Hawcx_v1_Windows_Agent_Profile.md](docs/Hawcx_v1_Windows_Agent_Profile.md). |
| Demo `Token not yet valid` 502 | Clock skew. See `exchangeCodeTolerant` in [demo-app/server.js](demo-app/server.js). |
| Tray menu missing an account | Menu rebuilds on every enroll / forget / successful sign-in. Restart the agent if it ever drifts. |
| Tray icon has a red dot in the corner | The agent couldn't open the Microsoft Platform Crypto Provider at startup, so `ncrypt::is_available()` is false. Tooltip says `TPM unavailable`. New enrollments will return 502 TPM_REQUIRED. See `tray_icon::tpm_unavailable_icon`. |
| Picker rows say "—" instead of "X ago" | Both `last_used_at_ms` and `enrolled_at_ms` are `<= 0`, or the system clock drifted backward so the cached past timestamp is "in the future." `format_relative_time` returns "—" rather than producing nonsense. Records enrolled before `last_used_at_ms` landed still render their `enrolled_at_ms` (storage.rs falls back), so the dash is unusual in practice. |
| Need to file a support ticket | Tray → **Copy diagnostics to clipboard** assembles a redacted bundle (version, TPM status, account count + email hashes, last 50 log lines). Paste into the ticket. **Open log file** opens the agent's current daily-rotated log file under `%LOCALAPPDATA%\Hawcx\agent\logs\` (named `agent.log.YYYY-MM-DD`; the most recent dated file is resolved automatically). On in-place upgrades from pre-rotation builds the static `agent.log` is surfaced as a one-time bridge until the next daily rotation lands. |
| Dashboard window won't appear | Set `HAWCX_AGENT_DASHBOARD_ENABLED=1` in the same shell that launches the agent (the toggle is dark-merge in PR-1; PR-2 flips the default). Tray will then show "Open dashboard… (requires Hello)"; clicking fires Windows Hello before the window opens. |
| Dashboard hides itself unexpectedly | Idle auto-lock: configurable JS timer (default 5 min, 1–30 selectable in Settings) resets on input + 10-min Rust blur-watchdog. Both clear the universal presence cache so the next open requires fresh Hello — by design (`SECURITY-ARCHITECTURE.md §7.3` posture). |
| NCrypt operation failed | New telemetry tags every NCrypt failure with the underlying NTSTATUS — grep agent logs for `ncrypt_error`. |

---

## Further reading

- **[hawcx-desktop-agent-spec.md](hawcx-desktop-agent-spec.md) — canonical spec (start here).** Single load-bearing reference: goal, sub-decisions across all phases, architecture, storage, security model, deployment, phase status, open questions.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — module map + trait boundaries + spec § → code map (engineering onboarding)
- [docs/SECURITY-ARCHITECTURE.md](docs/SECURITY-ARCHITECTURE.md) — threat model + control narrative (security reviewer onboarding)
- [docs/DEMO.md](docs/DEMO.md) — runbook (cert trust, env vars, expected output, MSI install path)
- [docs/POSITIONING-CLAIMS.md](docs/POSITIONING-CLAIMS.md) — what we can and cannot claim externally
- [docs/TECHNICAL-DESIGN.md](docs/TECHNICAL-DESIGN.md) — customer-shareable technical reference (companion to the PDF)
- [docs/Hawcx_v1_Windows_Agent_Profile.md](docs/Hawcx_v1_Windows_Agent_Profile.md) — Phase A.4 NCrypt + KDF + 2-of-2 XOR wire profile
- [hawcx-desktop-agent-poc-spec-historical.md](hawcx-desktop-agent-poc-spec-historical.md) — frozen original POC spec (section numbers stable for code-comment §refs)
- [docs/superpowers/specs/](docs/superpowers/specs/) — per-phase design specs (A.3, A.4, A.6, PQC ML-DSA, security-review action)
- [docs/superpowers/plans/](docs/superpowers/plans/) — per-phase implementation plans
- [CLAUDE.md](CLAUDE.md) — engineering notes; **read before changing crypto, TPM, or DPAPI code**
- [CHANGELOG.md](CHANGELOG.md) — every push, in reverse chronological order
