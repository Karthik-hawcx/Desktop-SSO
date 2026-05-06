# Phase A.6 — Enterprise deployment via ManageEngine MDM (signed MSI + autostart-per-session)

**Status:** draft v2 (post-review, factual errors corrected, gaps closed)
**Author:** Selva Kumaraswamy, CTO
**Drafted via:** brainstormed with Claude on 2026-05-05; revised after parallel review for technical / security / MDM-product-accuracy gaps.
**Supersedes:** the existing `cargo tauri build` MSI bundle which produces an unsigned MSI suitable only for dev-machine smoke. Production deployment has been an open hand-wave since the POC spec.

---

## 1. Goal

Make the Hawcx Desktop Agent installable, signable, distributable, and OS-policy-aware enough that a customer admin running ManageEngine Endpoint Central (or Intune, or pure GPO) can push it to a fleet of Entra-joined Windows 10/11 machines, have it autostart in every logged-in user's session, recover from crashes and reboots without manual intervention, and survive every common enterprise endpoint-management constraint without per-tenant special-casing.

**The bar:** on a freshly-imaged Entra-joined laptop with the customer's standard endpoint-protection stack and Conditional Access policies, an admin pushing the signed MSI from ManageEngine should result in a healthy `https://127.0.0.1:<port>/v1/health → 200` for every user that logs in, with zero manual steps after the push, and a per-device version + health signal visible in the customer's existing fleet dashboard.

The corollary: a customer pushing an upgrade MSI must keep existing user enrollments (DPAPI ciphertext + TPM-bound keys) intact across the upgrade; a customer pushing an uninstall must leave the device in a clean, auditable state; a Hawcx-side compromise of the signing key must have a predefined kill-switch path that doesn't depend on customer-admin coordination.

## 2. Non-goals

- **macOS / Linux packaging.** Tauri can produce `.dmg` / `.deb` / `.AppImage` but the agent's TPM/Hello/DPAPI stack is Windows-only. Out of scope until a Hello-equivalent (Touch ID + Secure Enclave on macOS, libfprint + KWallet on Linux) is designed.
- **ARM64 build.** Windows 11 on ARM is real and growing in enterprise (Surface Pro X, Snapdragon X Elite); MSI is x64-only for A.6. ARM64 is the obvious next packaging target and gets its own follow-up once Tauri's WebView2 ARM64 story is verified — not a single-MSI multi-arch package, two distinct artifacts.
- **Smart Card / Windows Hello for Business credential-provider integration.** "Hawcx at Windows logon" is separately scoped. This spec is purely about deploying the existing user-session agent.
- **Anti-tampering / anti-debugging hardening of the agent binary** beyond what's called out in §15 (DLL-sideload defense, self-integrity check). Reverse-engineering deterrence is not the bet — the bet is that the on-disk artifacts are inert without a TPM that minted the keys.
- **Auto-update mechanism.** Tauri's updater plugin exists; this spec stops at "the MSI is signed and pushable." Auto-update is the immediate follow-up that depends on the signing infrastructure shipped here.
- **Bypassing AppLocker default-deny / Smart App Control without customer cooperation.** We document the publisher rule customers must add. We don't try to work around their explicit deny posture.
- **App-allowlist enrollment with Microsoft for SmartScreen reputation** (a separate publisher-enrollment process). EV-signed binaries skip first-run SmartScreen warnings; the deeper Microsoft Defender ATP / Smart App Control reputation is accumulated, not bought.
- **Multi-tenant config selection at runtime.** The MSI carries one `HAWCX_CONFIG_ID` per deployment package. Customers with per-OU tenant differences push N MSIs (or use the GPO-based regkey override path documented in §9.5), they don't get a single MSI that picks tenant by user.
- **Localization (i18n) of the installer dialogs, tray menu, and dashboard strings.** A.6 ships en-US only. i18n is a follow-up depending on customer ask.
- **Distribution via WinGet / Chocolatey internal repos.** MSI-only for A.6. WinGet manifest publication is straightforward once the signed MSI exists; defer.
- **Dashboard accessibility (WCAG conformance) audit.** The dashboard exists as a diagnostic surface; full a11y remediation is a follow-up that doesn't block customer fleet rollout.
- **Customer-side IDP / on-prem Hawcx deployment.** Air-gapped customers either pre-enroll on a connected network or wait for Hawcx Enterprise tier. Spec'd separately.

## 3. Sub-decisions (locked during scoping, post-review)

| Q | Decision |
|---|---|
| **MSI scope** | **Per-machine** (HKLM, installs to `Program Files\Hawcx\Desktop Agent\`). Per-user MSI is rejected because (a) ME EC and Intune both deploy more cleanly per-machine for fleet rollouts and (b) per-user breaks the multi-Windows-user isolation story (each Windows user would need their own copy of the binary). |
| **Code-signing cert** | **EV (Extended Validation) Authenticode**, issued to the legal entity that owns the build pipeline. EV is required for SmartScreen reputation acceleration; OV signs accumulate reputation slowly. CA choice (Sectigo / DigiCert / GlobalSign) decided at procurement time. |
| **Code-signing key storage** | **Hardware crypto module compliant with the CA/B-Forum 2023-06-01 baseline** — FIPS 140-2 Level 2 or Common Criteria EAL 4+. *Both* USB hardware tokens (e.g., Thales/SafeNet, YubiKey FIPS) and HSMs (YubiHSM 2, AWS CloudHSM, Azure Key Vault Premium HSM) qualify; preference is for cloud HSM for unattended CI signing. (Earlier draft incorrectly said HSMs were the only option. CA/B's 2023 ballot CSC-17 broadened it.) |
| **MSI generator** | **WiX Toolset v6** (latest stable, 2025-08). Tauri 2's built-in MSI bundler ships **WiX v3, which is end-of-community-support since Feb 2025** — we explicitly opt out by replacing Tauri's auto-generated `.wxs` with our own. The build pipeline runs `cargo tauri build --no-bundle`, then runs WiX v6 against a hand-written `.wxs` under `agent/installer/wix/`. (Earlier draft incorrectly said "v4 already what Tauri uses" — both halves wrong.) |
| **Autostart mechanism** | **HKCU Run-key**, written by `hawcx-agent-firstrun.exe` (a per-user "first-launch" helper) when Active Setup fires it on the user's first interactive logon after install. NOT installed by the MSI directly. Rationale in §6. |
| **Per-user bootstrap** | **Active Setup.** Microsoft's documented mechanism for "run a one-time per-user setup at first interactive logon"; what Office, Adobe, etc. use. Rejected alternatives in §5. |
| **MDM target** | ME EC primary; Intune secondary (most Entra-joined customers will have it); pure-GPO third (documented in `docs/DEPLOYMENT.md` once written). |
| **First-run config** | MSI properties (`HAWCX_BASE_URL`, `HAWCX_CONFIG_ID`) → recorded in `HKLM\SOFTWARE\Hawcx\Agent`. Agent reads from there at startup if env vars unset. ME EC + Intune Win32 apps both support setting MSI properties at deploy time (Intune LoB MSI does NOT — see §9.4). |
| **Port-conflict fallback** | If `HAWCX_AGENT_PORT` (default 4443) is taken, agent binds ephemeral `127.0.0.1:0` and writes the chosen port + cert SHA-256 fingerprint + PID + timestamp to `%APPDATA%\Hawcx\agent\port.json`. **PR-4 deviates from the original HMAC-tag design below** — the HMAC scheme assumed the SDK could compute the tag, but the SDK runs in a browser with zero `KeyCredentialManager` access and so could never compute the HMAC. The `port.json` is now a *discovery manifest* (not an authentication boundary); real authentication happens at TLS handshake when the SDK validates the agent's pinned cert. Implementation in `agent/src-tauri/src/port_json.rs`. |
| **Firewall exception** | The agent only binds loopback, so OS firewall *should* never see the connection. The MSI installs an explicit `127.0.0.1:4443` (and ephemeral-range) inbound exception anyway — for the EDR vendors who insert themselves between the loopback adapter and the user-mode socket. The exception is a no-op on default Windows. |
| **MSI-property secrets policy** | **Invariant: MSI properties carry only public, non-secret data** — config ID, base URL, dashboard-enabled flag. A CI lint (`tools/check-msi-properties.ps1`) enforces this on every build by scanning the `.wxs` for any property name in a denylist. Future PRs that try to add a secret to the MSI fail CI loudly. |
| **Reproducible builds** | **SLSA Build Level 3 target.** Build runs in a hermetic GitHub Actions self-hosted runner (or Azure Pipelines self-hosted) with provenance attestation via `actions/attest-build-provenance`. Same input source + same toolchain pins → byte-identical MSI. Customers (and Hawcx itself) can re-derive the artifact hash. |
| **SBOM** | **CycloneDX 1.5 JSON** generated by `cargo-cyclonedx` for the Rust dependency tree, plus a manual entry for WebView2Loader.dll and the WiX-included files. Published alongside the MSI in releases. |
| **Self-integrity check** | At startup, the agent verifies its own Authenticode signature against the embedded EV-cert thumbprint(s). If signature validation fails (binary tampered, signed by different cert, no signature), the agent logs an Event-Log entry and refuses to enter Hello-gated paths (read-only `/v1/health` only). |
| **Kill-switch** | Compromised-release recovery path: a signed advisory file (`advisories.json`) is fetchable from `<base_url>/.well-known/hawcx/advisories.json`. Agent fetches once per startup; if the running version is on the deny-list, agent logs Event-Log critical, surfaces a Tray + Dashboard banner, and refuses Hello-gated paths until upgraded. Independent of EV-cert revocation, which is the slow-and-mass path. |
| **Process supervision** | Scheduled Task with two triggers: (a) "At log on of any user" (delegated from Active Setup), (b) "Once when terminated unexpectedly" (Restart-on-failure with 30s delay, max 3 retries per hour). Replaces the HKCU-Run-only autostart. The HKCU Run-key is preserved as a belt for users who deleted the Scheduled Task; the Scheduled Task is the suspenders. |
| **Crash-dump policy** | WER (Windows Error Reporting) opt-in via the agent's tray menu, off by default. When enabled, dumps go to `%LOCALAPPDATA%\Hawcx\agent\crashdumps\` with PII-scrubbed minidump (no full memory). User can view + manually upload via a tray "Send crash report" menu item. **Never** auto-upload. |
| **TLS cert lifecycle** | Self-signed cert in `%APPDATA%\Hawcx\agent\certs\agent.{pem,key}` is valid 365 days from generation. Agent regenerates 30 days before expiry; SDK fetches the agent's current cert fingerprint via the agent's own protocol (already done). On regeneration the agent atomically swaps the loaded cert without restart. Old cert files are wiped at regeneration. |
| **CLI surface** | Agent supports `--version`, `--health-check`, `--audit` subcommands for ME-EC/Intune inventory scripting. `--audit` emits a JSON report (config, accounts (hashed), TPM state, version, signature) for compliance scanning. |

## 4. Architecture

### 4.1 Distribution shape

```
hawcx-agent-1.0.0-x64.msi              ← signed, EV Authenticode, SLSA L3 attested
├── Program Files\Hawcx\Desktop Agent\
│   ├── hawcx-desktop-agent.exe        ← signed, EV; manifest pins KnownDLLs
│   ├── hawcx-agent-firstrun.exe       ← signed, EV; minimal LOC; signature self-check at startup
│   ├── WebView2Loader.dll             ← signed by Microsoft; loaded via SetDefaultDllDirectories
│   └── (Tauri runtime resources)
├── HKLM\SOFTWARE\Hawcx\Agent\
│   ├── BaseUrl (REG_SZ)               ← from MSI property HAWCX_BASE_URL
│   ├── ConfigId (REG_SZ)              ← from MSI property HAWCX_CONFIG_ID
│   ├── DashboardEnabled (REG_DWORD)   ← from MSI property HAWCX_AGENT_DASHBOARD_ENABLED (default 1)
│   ├── DisableAutostart (REG_DWORD)   ← optional override; firstrun helper respects it
│   ├── MaxPresenceTtlSecs (REG_DWORD) ← optional admin-imposed cap on dashboard's settings
│   ├── InstalledVersion (REG_SZ)      ← MSI version, e.g. "1.0.0"
│   ├── InstalledSha256 (REG_SZ)       ← SHA-256 of hawcx-desktop-agent.exe at install time
│   └── PublisherThumbprint (REG_SZ)   ← Authenticode thumbprint, for incident response
├── HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{HAWCX-AGENT-GUID}\
│   ├── (Default) = "Hawcx Desktop Agent (per-user setup)"
│   ├── ComponentID = "HawcxAgent"
│   ├── Locale = "*"
│   ├── StubPath = "%ProgramFiles%\Hawcx\Desktop Agent\hawcx-agent-firstrun.exe"
│   └── Version = "1,0,0,0"
├── (Scheduled Task "Hawcx\Hawcx Desktop Agent" — At-logon-of-any-user + Restart-on-failure)
└── (Firewall rule "Hawcx Desktop Agent (Loopback)" allowing 127.0.0.1)
```

### 4.2 Per-user first-launch

`hawcx-agent-firstrun.exe` (run by Active Setup; runs as the logging-in user with that user's token, including admin if user is admin):

1. **Self-integrity check.** Verifies its own Authenticode signature against the embedded thumbprint. Aborts with Event-Log entry if mismatched.
2. **HKCU Run-key idempotent write.** Checks `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\HawcxAgent` exists. If not, AND `HKLM\...\DisableAutostart` is unset/zero, writes it pointing at `%ProgramFiles%\Hawcx\Desktop Agent\hawcx-desktop-agent.exe`.
3. **Per-user state init.** Writes `HKCU\SOFTWARE\Hawcx\Agent\FirstRunMs = <unix_ms>` and `FirstRunVersion = "1.0.0"` so subsequent invocations on the same user know the bootstrap completed.
4. **Spawn the main agent.** Via `CreateProcessW` with `CREATE_BREAKAWAY_FROM_JOB` so the agent isn't killed when firstrun exits.
5. **Audit log.** Writes a single line to `%LOCALAPPDATA%\Hawcx\agent\firstrun.log` with timestamp, version, success/failure, error (if any). Bounded size (last 50 entries).

If step 2 or 4 fails, the helper logs an Event-Log warning and exits non-zero. Active Setup will not retry on next logon (it considers itself complete by version match); a redeploy with a bumped Active Setup version is the recovery path.

### 4.3 Agent lifecycle on a multi-user machine

- One agent process per logged-in Windows user session.
- DPAPI + KeyCredentialManager + UserConsentVerifier are all per-Windows-user scoped (per CLAUDE.md "Multi-user biometric isolation"); each agent only sees its own user's accounts.
- The first user gets port 4443; subsequent users fall back to ephemeral via §3.
- **Fast User Switching:** switching from User A → User B leaves A's agent running in their session (idle, holding wrap+presence cache in memory). A's agent self-detects the session state via `WTSQuerySessionInformation(WTS_INFO_CLASS::WTSConnectState)` every 60s. When the session goes to `WTSDisconnected`, the agent proactively clears wrap+presence caches (defends against the §15 "FUS residual privilege" gap).

### 4.4 Process model

- The main agent (`hawcx-desktop-agent.exe`) runs as a normal user-mode process, NOT a Windows service. Services run in session 0 and can't show a tray icon or open a webview.
- Supervision is provided by a **Scheduled Task** (`Hawcx\Hawcx Desktop Agent`) installed at the per-machine level by the MSI but with `Run As` set to `INTERACTIVE` so it executes in the user's session.
  - Trigger 1: `At log on of any user` (delegated, no Active Setup race).
  - Trigger 2: `On event` from `Application` log, source `Hawcx Desktop Agent`, ID `1000` (the agent's own crash-canary event). Action: re-run the binary after 30s delay.
  - Setting: `Restart on failure` (3 retries / 1 hour) covers the panic-without-canary case.
- The HKCU Run-key remains as a belt: if a user disables the Scheduled Task (which is per-user-disable-able), Run-key still fires on next logon.

## 5. Bootstrapping the per-user agent on the first logon

ManageEngine pushes the MSI to the device. The MSI runs as SYSTEM and installs the binary to `Program Files`. But nothing has yet caused the agent to start in any user session.

| Option | First-logon UX | Survives reboot | Service-account hygiene | Decision |
|---|---|---|---|---|
| **A. HKLM Run** | Yes | Yes | Bad — fires for `LOCAL_SERVICE`, `NETWORK_SERVICE`, `DefaultAccount`, `WDAGUtilityAccount`, etc. | Rejected |
| **B. Active Setup** | Yes, runs once per user | Yes | Good — only fires for interactively-logged-on users | **Selected** |
| **C. Scheduled Task with "At log on of any user"** | Yes | Yes | Good — same scoping as B | Used as supervision (§4.4); too coarse-grained to do per-user *bootstrap* alone (no per-user idempotence baked in) |
| **D. Wait for first manual launch** | No | Until user opens it | n/a | Rejected — defeats fleet auto-deploy promise |

**Decision: B (Active Setup) for bootstrap + C (Scheduled Task) for supervision and ongoing autostart.**

### 5.1 Active Setup version-bump strategy

`HKLM\...\Active Setup\...\Version` follows the form `MAJOR,MINOR,BUILD,REV` — comma-separated, four integer components, compared component-by-component as integers. Using dots ("1.0.0.0") silently disables comparison and is the #1 footgun.

Bump rules:
- `MAJOR` bumped on any breaking change to the firstrun helper's behavior (e.g., changing what HKCU keys it writes).
- `MINOR` bumped on any non-breaking firstrun helper change (e.g., adding a new Event-Log message).
- `BUILD` matches the agent's MSI build number (post-fix builds increment).
- `REV` reserved for hotfix re-pushes that don't change the firstrun helper but need a rerun.

The MSI installer's `<Component>` for the Active Setup entry has its own `Guid` and is replaced (not patched) on every upgrade — i.e., the Active Setup entry is a fully-managed MSI component, not a one-time install footprint.

### 5.2 Active Setup elevation note (security)

Active Setup `StubPath` runs in the logging-on user's session and inherits the user's full token — including admin rights when the user is an admin. This is well-understood Microsoft behavior, not a bug, but it means `hawcx-agent-firstrun.exe` runs elevated for admin users. Implications:
- The firstrun helper is held to the same DLL-sideload-defense bar as the main agent (§15.4).
- Helper does NOT call any Windows API that requires admin (HKCU writes don't; spawning the agent doesn't); it is a regular-user-tier program, just sometimes invoked elevated.
- Helper uses `SetTokenInformation` to drop UAC elevation if the spawned agent process inherits the elevated token by accident — defensive belt-and-suspenders.

## 6. Autostart-per-session: HKCU Run + Scheduled Task

Once §5's first-run helper has written `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\HawcxAgent`, every subsequent logon starts the agent automatically. This is the same mechanism Slack, Steam, Discord, etc. use. The Scheduled Task (§4.4) is the parallel, machine-managed path for the same effect; both exist for resilience.

**Why not `tauri-plugin-autostart`?** It writes to HKCU Run too, but the plugin's API is "user-driven toggle in the app UI" — fine for a Steam-style "Launch on startup" checkbox, wrong for "every user gets it on by default." We invoke the same API path the plugin would use, but at first-run rather than at user-toggle time.

**Why not the Startup folder?** `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\` is the same scope as HKCU Run but adds a visible `.lnk` file the user can casually delete. HKCU Run is registry-only and survives that.

**User opt-out path.** The agent's tray menu has a "Launch at logon" toggle (defaults ON, reflects the current HKCU Run state). Operators who want central disable:
- `HKLM\SOFTWARE\Hawcx\Agent\DisableAutostart = 1` (REG_DWORD) — the firstrun helper reads this and skips the Run-key write entirely; the Scheduled Task still runs unless separately disabled.
- A GPO that disables the `Hawcx\Hawcx Desktop Agent` Scheduled Task and deletes the HKCU Run-key per logon.

**Tamper detection.** On every startup, the agent checks that the HKCU Run-key still points to its own install path. If the value diverges (a different exe, a different command line), the agent logs an Event-Log warning (`Hawcx Desktop Agent`, ID `2001` — "Run-key tampered") and emits a tray notification. This is observability, not enforcement — the user already has the rights to do this — but it surfaces post-exploitation persistence attempts.

## 7. Lifecycle: install / upgrade / uninstall / rollback

### 7.1 Install

`msiexec /i hawcx-agent-1.0.0-x64.msi /quiet HAWCX_BASE_URL=https://idp.hawcx.com/v1 HAWCX_CONFIG_ID=cfg-... /l*v %LOCALAPPDATA%\Hawcx-install.log`

Per-machine MSI runs as SYSTEM (or as the elevated-admin context the deploy tool provides). LaunchConditions:
- Windows version: `Installed OR (VersionNT >= 603 AND WindowsBuild >= 18362)` — the first clause skips the check on upgrade, the second requires Windows 10 1903 (build 18362) or newer. We compare against the registry value `WindowsBuild` (read via `Property` element with `RegistrySearch`) NOT `VersionNT64`, because Windows 10 and 11 both report `VersionNT = 603`. (Earlier draft incorrectly used `VersionNT >= 1000`.)
- `Privileged` (admin install context required).
- Disk space sanity (~50 MB).

### 7.2 Upgrade-in-place

WiX `MajorUpgrade` element handles the same-product-different-version case:
```xml
<MajorUpgrade
    AllowDowngrades="no"
    DowngradeErrorMessage="A newer version of Hawcx Desktop Agent is already installed. Uninstall it first or push a higher-version MSI."
    Schedule="afterInstallExecute"
    AllowSameVersionUpgrades="yes"
/>
```

**File-in-use behavior.** With `MsiRMFilesInUse` schema element + Restart Manager integration (`<MsiAssembly RMFilesInUse="yes"/>`), the installer asks running agent processes to gracefully exit (sending `WM_QUERYENDSESSION`-style messages); the agent listens and shuts down cleanly. If the agent is uncontactable or refuses to exit, MSI prompts (or in `/quiet` mode, defers to next reboot via `<RebootControl>`).

**Schema migration across breaking DeviceRecord changes.** A.3 → A.3.1 → A.4 schema bumps were additive (`#[serde(default)]`); v1.x → v2.0 may not be. The agent's `storage::load_device_record` already handles forward-compat; the on-disk format declares its version (`schema_version` field added in this phase). If an agent reads a record with `schema_version > self.supported`, it logs Event-Log warning, ignores that record, surfaces it as `UakLost` to the user.

### 7.3 Uninstall

`msiexec /x {HAWCX-AGENT-PRODUCT-CODE} /quiet`

Files removed:
- `Program Files\Hawcx\Desktop Agent\` (managed by MSI)
- `HKLM\SOFTWARE\Hawcx\Agent` (managed by MSI)
- `HKLM\...\Active Setup\Installed Components\{HAWCX-AGENT-GUID}` (managed by MSI)
- The Scheduled Task `Hawcx\Hawcx Desktop Agent` (CustomAction)
- The firewall rule `Hawcx Desktop Agent (Loopback)` (CustomAction)

**Per-user state retention policy: PRESERVED by default.** Uninstall leaves:
- `%APPDATA%\Hawcx\agent\` (DPAPI-encrypted records, settings.json, port.json, certs)
- `HKCU\Software\Hawcx\Agent\` (per-user state)
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\HawcxAgent` (will dangle to a missing exe; the next install repairs it via Active Setup)
- `KeyCredentialManager` credentials named `Hawcx:<sha>` (per-user; no admin API to enumerate-and-delete from a SYSTEM uninstaller anyway)

**Why preserve?** Uninstall is often a precursor to reinstall (e.g., changing config_id at the OU level by replacing the package). Wiping user enrollments would force every user to re-enroll, which involves email-OTP and user friction at fleet scale.

**Force-purge path:** `msiexec /x {...} HAWCX_PURGE_USER_STATE=1` — a custom property that the uninstaller's CustomAction respects. The CustomAction writes a small flag to `HKLM\SOFTWARE\Hawcx\Agent\PurgePending = 1`, then on each user's next logon a per-user uninstall helper (registered via Active Setup with a new ComponentID) reads the flag, wipes that user's state, deletes itself. This is the only Microsoft-supported path for fleet-wide per-user cleanup from a per-machine uninstaller.

### 7.4 Rollback strategy

**Fleet-level:** ME EC supports staged rollouts (push to 5% of fleet, observe, then 25%, then 100%). Spec recommends:
1. Pre-prod ring: 1-5 internal devices.
2. Canary: 1-5% of customer fleet.
3. Wide: 25% of fleet, monitor for 24h.
4. Full: 100%.

**Per-device rollback:** ME EC can push the previous-version MSI; WiX's `MajorUpgrade AllowDowngrades="no"` blocks this by default. For a controlled downgrade:
1. Push MSI uninstall (`msiexec /x ...`).
2. Push prior-version MSI install.

User state is preserved across this round-trip (§7.3 default-preserve). Schema-incompatible downgrade — newer agent wrote a record format the older agent can't read — is detected by the older agent (per §7.2 schema_version handling) and surfaces as `UakLost`. **There is no auto-migration on downgrade**; the customer accepts that some users may need to re-enroll if the rollback crosses a schema boundary. Spec lists every release's schema_version in `docs/RELEASE-NOTES.md` so customers can decide.

**Hawcx-side recovery for a compromised release** (independent of customer rollback): the kill-switch advisory (§3) surfaces fleet-wide regardless of MSI version pushed, blocking the bad version from entering Hello-gated paths.

## 8. Process supervision and crash recovery

### 8.1 Restart-on-failure

The Scheduled Task `Hawcx\Hawcx Desktop Agent` (§4.4) has Restart-on-failure enabled: 30s delay, 3 retries within 1 hour.

If the agent panics, Windows Task Scheduler restarts it. The agent's `panic` handler (Rust `std::panic::set_hook`) writes:
- An Event-Log critical entry to the `Hawcx Desktop Agent` channel with backtrace.
- A line to `%LOCALAPPDATA%\Hawcx\agent\logs\agent.log` (the existing log path).

If the panic recurs 3 times within the same hour, Task Scheduler stops trying. The user sees no tray icon. Recovery: user logoff/logon (Active Setup is satisfied; the Run key path will re-fire), or a tray reinstall via the customer's IT.

### 8.2 Mid-session reboot / Windows Update / Modern Standby

- **Windows Update reboot:** kills the agent like any user-mode app. Next user logon re-spawns it via HKCU Run + Scheduled Task. No state loss (DPAPI ciphertext + settings persist).
- **Modern Standby resume:** the agent process survives standby; on resume, the wrap+presence caches are still warm. Caches expire normally on TTL.
- **RDP idle disconnect:** the user's session goes to `WTSDisconnected`. Per §4.3, the agent proactively clears wrap+presence caches when it detects the disconnect. On reconnect (`WTSActive`), Hello fires fresh.

### 8.3 Health probe + heartbeat

`/v1/health` is the local readiness signal (already implemented). For fleet observability (§13), the agent ALSO writes a heartbeat to a file `%LOCALAPPDATA%\Hawcx\agent\heartbeat.json` every 60s containing `{ version, sha256, started_at, last_hello_age_seconds, tpm_available, account_count }`. ME EC's inventory agent can pick this up via a custom file-based inventory query without any network call. Customers who want network-based heartbeat opt in via `HKLM\SOFTWARE\Hawcx\Agent\HeartbeatEndpoint = "https://collector.example.com/hawcx/v1/heartbeat"`; agent posts the same JSON, signed with the agent's TLS cert. Opt-in only — no default phone-home.

## 9. ManageEngine Endpoint Central deployment recipe

End-to-end, what the customer admin does:

1. **Hawcx-side: build pipeline produces signed MSI + SBOM + provenance.** GitHub/Azure Pipelines runs `cargo tauri build --no-bundle`, then WiX v6 against the hand-written `.wxs`, then `signtool sign` against the cloud HSM. SLSA L3 attestation is generated. Artifact published to Hawcx's release feed.
2. **Customer downloads + verifies.** Admin downloads the signed MSI from Hawcx releases. Verifies the SHA-256 against the release-notes-published hash; verifies the Authenticode signature shows "Hawcx Inc" as publisher; optionally verifies the SLSA provenance via `slsa-verifier` for paranoia.
3. **Upload to ME EC.** ME EC console → Software Deployment → Add Package → MSI. ME EC stores the package with its SHA-256.
4. **Configure deployment policy.** MSI properties at deploy time:
   ```
   HAWCX_BASE_URL=https://prod.idp.hawcx.com/v1
   HAWCX_CONFIG_ID=<customer's config_id from admin console>
   HAWCX_AGENT_DASHBOARD_ENABLED=1
   ```
   ME EC supports MSI properties via the deployment-config UI for MSI packages.
5. **Target a device collection.** Either an AD/Entra-joined group or an ME EC custom group. Schedule: "On-demand" for a pilot; "On agent check-in" for the wider rollout.
6. **Push.** ME EC's agent on each target fetches the MSI from the ME EC repository, runs `msiexec /i ... /quiet HAWCX_BASE_URL=... HAWCX_CONFIG_ID=...`. **Note:** ME EC's package distribution uses its own hash check (the SHA-256 it stored at upload time) to verify integrity in transit. ME EC does not, by default, verify the publisher's Authenticode signature pre-install — the customer can layer ME EC's separate **Application Control** module on top to enforce publisher allowlisting at the running-binary layer, but that's a separate product feature, not the MSI-distribution path. (Earlier draft incorrectly claimed ME EC pins the publisher cert at the tenant level for software deployment.)
7. **Verify per-device.** ME EC reports install status. Admin checks a sample device's `https://127.0.0.1:4443/v1/health` after the next user logon. Customer's existing inventory queries can read `HKLM\SOFTWARE\Hawcx\Agent\InstalledVersion` + `heartbeat.json` for fleet visibility (§13).

### 9.1 Independent Authenticode verification (recommended)

For customers who want pre-install signature verification, ME EC's Software Deployment can run a pre-install PowerShell script that calls `Get-AuthenticodeSignature` on the MSI and refuses to install if the signer is not Hawcx's known thumbprint. We ship a sample script in `docs/deployment-scripts/me-ec-pre-install-verify.ps1`.

### 9.2 GPO fallback (no MDM)

Customers without ME EC or Intune:
- Place the signed MSI on a network share readable by Domain Computers (Authenticated Users + machine accounts).
- Group Policy → Computer Configuration → Software Settings → Software Installation → Assigned → New Package.
- Targeting a security group of computers.
- Properties tab → Modifications → set MSI properties (`HAWCX_BASE_URL`, `HAWCX_CONFIG_ID`).

Active Directory replication delays mean rollout can take 24-48 hours for a 1000-machine fleet. ME EC pushes in minutes.

### 9.3 Intune fallback (Entra-only customers)

Microsoft Intune supports MSI deployment in two distinct shapes — pick **Win32 app**, NOT "Line-of-business app":

- **Win32 app (`.intunewin` package format)** — supports arbitrary `msiexec` install commands including `PROPERTY=VALUE` pairs. The recommended Microsoft path for MSI with properties.
- **Line-of-business (LoB) MSI app** — UI accepts only one command-line argument; Intune's installer strips most properties (only `/i`, `/qn`, `/quiet`, `/L*v` survive). NOT suitable for our case.

Steps for Win32 app deployment:
1. Wrap the signed MSI with Microsoft's `IntuneWinAppUtil.exe`: `IntuneWinAppUtil -c <source-folder> -s hawcx-agent-1.0.0-x64.msi -o <output-folder>`.
2. Endpoint Manager → Apps → Windows → Add → Win32 app → upload `.intunewin`.
3. Install command: `msiexec /i hawcx-agent-1.0.0-x64.msi /quiet HAWCX_BASE_URL=https://... HAWCX_CONFIG_ID=cfg-...`.
4. Uninstall command: `msiexec /x {HAWCX-AGENT-PRODUCT-CODE} /quiet`.
5. Detection rule: registry — `HKLM\SOFTWARE\Hawcx\Agent` `InstalledVersion` matches `1.0.0`.
6. Install context: System.

(Earlier draft incorrectly framed this as "MSI properties not directly settable via Intune UI as of Win11 23H2; workaround is wrapper PowerShell." The actual answer is "use Win32 app mode, not LoB.")

### 9.4 Multi-tenant within one customer

Real enterprises have BU-level config_ids (HR vs Engineering vs Finance). Two paths:
- **Multiple MSI deployments** — push MSI A to the HR OU with `HAWCX_CONFIG_ID=cfg-hr`, MSI B to Engineering with `HAWCX_CONFIG_ID=cfg-eng`. Same binary, different MSI properties at deploy time. ME EC + Intune both handle this cleanly; AD GPO can also target separate OUs with separate package configs.
- **GPO-based regkey override** — a single MSI with no `HAWCX_CONFIG_ID` set; the customer pushes a Group Policy Preferences regkey to `HKLM\SOFTWARE\Hawcx\Agent\ConfigId` per OU. The agent reads regkey on startup; precedence is `env var > regkey > MSI property > built-in default`.

### 9.5 Coexistence with prior POC builds

If the customer tested the unsigned dev MSI before A.6, the new signed MSI must:
1. Detect the prior install via WiX `<UpgradeCode>` (must match the dev MSI's UpgradeCode if the dev one was set; otherwise via product-name heuristic upgrade).
2. Major-upgrade the prior install (uninstall old, install new) preserving `%APPDATA%\Hawcx\agent\` per §7.3.
3. The Active Setup version bump forces firstrun re-execution for every user, which writes the new HKCU Run path.

We commit to a stable `UpgradeCode` GUID from v1.0.0 onwards. Pre-1.0.0 dev MSIs are documented as "must be uninstalled before installing v1.0.0."

## 10. Boot edge cases

| Scenario | Expected behavior |
|---|---|
| **Fresh-imaged Entra-joined laptop, no Hello configured** | Agent boots, picker empty. `/v1/health` returns 200 with `tpm.available=true`, `last_hello_age_seconds=null`. Status check II shows "Awaiting first reading…", III shows "Idle." First sign-in triggers Hello enrollment via the OS pre-flight. |
| **Hybrid-joined laptop (AD + Entra)** | Same as Entra-joined. Agent doesn't talk to either directory. |
| **Local account (no domain)** | Same. Agent's threat model is per-Windows-user. |
| **RDP session** | TPM may be a vTPM (Hyper-V Generation 2 VMs *can* have one if `Enable-VMTPM` was run; **not enabled by default**). KeyCredentialManager works in RDP. UserConsentVerifier returns `NotConfiguredForUser` if the RDP user has no Hello PIN — agent falls back to DpapiKeyStore. RDP-redirected biometric devices (Win11 22H2+) flow through UserConsentVerifier when both server and client are 22H2+. |
| **Citrix VDI session (persistent profile)** | TPM availability depends on the Citrix host configuration. Persistent VDI = enrollment works the same as bare metal. |
| **Citrix VDI session (non-persistent / pooled)** | Sniff via env var `CITRIX_NONPERSISTENT_DESKTOP=1` (we'll need Citrix to confirm this exists; otherwise via WMI `Win32_OperatingSystem.OSArchitecture` heuristic + Citrix Profile Management presence). On detection, agent refuses to enroll new accounts (logs Event-Log warning, returns `502 NON_PERSISTENT_DESKTOP_UNSUPPORTED`). Existing accounts continue to work for the lifetime of the session. |
| **Roaming profile (`%APPDATA%` on a network share)** | DPAPI ciphertext follows the roaming profile. Hello/TPM credentials do NOT roam. Cross-machine sign-in fails cleanly with `UakLost` → "TPM credentials are device-local; re-enroll on this machine." |
| **OneDrive Known Folder Move (`%APPDATA%\Roaming` redirected to OneDrive)** | DPAPI ciphertext gets uploaded to OneDrive. **Privacy concern** — encrypted blobs leave the device. Agent detects via env var `OneDrive` or by checking `%APPDATA%\Roaming` reparse-point status; if KFM is active, agent surfaces a tray banner: "Your encrypted Hawcx records sync to OneDrive. They're per-Windows-user encrypted and cannot be decrypted off this device, but consider whether your data-residency policy allows this." Operators can opt out via `HKLM\SOFTWARE\Hawcx\Agent\AppDataLocation = "%LOCALAPPDATA%"` to force local-only storage. |
| **Restricted user (no admin rights)** | MSI install needs admin (delivered via ME EC's SYSTEM-context agent). After install, agent runs as the logged-in user with whatever rights they have. No admin needed at runtime. |
| **First user logon to a fresh box, MSI just installed** | Active Setup fires `hawcx-agent-firstrun.exe` which writes HKCU Run + spawns the agent. User sees the tray icon within ~5s of desktop ready. |
| **Anti-virus / EDR quarantines `hawcx-desktop-agent.exe`** | Pre-deployment: hash + EV publisher pre-submitted to Microsoft Defender, CrowdStrike, SentinelOne, Symantec. Per-release re-submission is required because each new build hash is "unknown" to behavioral heuristics — typical SLA 24-72hrs. Spec includes a "EDR pre-submission checklist" for every release in `docs/RELEASE-PROCESS.md`. |
| **TPM disabled in BIOS** | `KeyCredentialManager::IsSupportedAsync` returns false. Agent boots, falls back to `DpapiKeyStore`, banner says "TPM unavailable." Existing accounts work; new enrollments emit `502 TPM_REQUIRED` per existing PR #11 behavior. |
| **Windows version < 10 1903** | Defended at install: MSI's `LaunchCondition` reads `WindowsBuild` from the registry and refuses install on `WindowsBuild < 18362`. Older systems get a clean error dialog rather than a runtime crash. |
| **Server Core / kiosk mode (no Explorer.exe)** | No system tray, no HKCU Run trigger, no Active Setup `StubPath` execution (Active Setup requires `userinit.exe`-style logon shell). Agent is unsupported on these targets. MSI's LaunchCondition refuses install when `MsiNTProductType ≠ 1` (non-workstation) AND `Win32_OperatingSystem.OperatingSystemSKU` is one of the Server Core SKUs. |
| **NTP not yet synced on first boot** | Agent's TLS cert generation uses system clock; if clock is ten years off, the cert is unusable. On startup, agent waits up to 30s for `w32time` service to report sync (`W32tm /query /status`); if still unsynced, logs warning and proceeds with whatever clock is set. (Realistic — Entra-joined boxes sync quickly via tenant time source.) |

## 11. Port + firewall policy adherence

### 11.1 Default Windows Defender Firewall

Loopback connections are **allowed by default** by Windows Defender Firewall (it's a default-allow rule, not a literal bypass). No explicit rule is required for `127.0.0.1:4443` to work on a default install.

The MSI installs an explicit allow rule anyway (`netsh advfirewall firewall add rule name="Hawcx Desktop Agent (Loopback)" dir=in action=allow program="%ProgramFiles%\Hawcx\Desktop Agent\hawcx-desktop-agent.exe" remoteip=127.0.0.1`) for the case where customer-managed group policy has forced default-deny. The rule is a no-op on default Windows.

### 11.2 Third-party endpoint protection

Crowdstrike Falcon, SentinelOne, Microsoft Defender for Endpoint, Symantec Endpoint Protection, Cisco AMP, etc. — most inspect loopback in their network module. Three observed failure modes:

- **Process blocked at launch:** EDR is configured to allow only signed publishers from an allowlist. Mitigation: EV Authenticode signature on the agent process, plus Hawcx pre-submitting the binary hash to each EDR vendor's whitelist database. Customer adds "Hawcx Inc" to their EDR's approved-publisher list — call out in the deployment guide.
- **TLS inspection MITM on loopback:** Some EDRs inject a CA into the local trust store and MITM `127.0.0.1`'s TLS. The agent's self-signed cert (from `tls.rs`) fails validation against the EDR's MITM. Mitigation: customer-side EDR exclusion for `127.0.0.1:4443`. Spec ships `docs/deployment-scripts/edr-exclusions/{crowdstrike,defender,sentinelone}.md` with vendor-specific exclusion procedures. Note: this exclusion narrows the EDR's coverage of the agent's loopback surface; spec's threat model §15 acknowledges this trade-off explicitly.
- **AppContainer Loopback Exemption:** Windows AppContainer (UWP/Edge/Store apps) blocks loopback by default. The customer must use `CheckNetIsolation.exe LoopbackExempt -a -n=<package family>` to add an exemption if they wrap a Hawcx-protected app in a UWP context. (Earlier draft incorrectly named the flag `EnableLoopback`; the actual mechanism is `LoopbackExempt`.) The Hawcx demo runs in a regular browser tab, not an AppContainer, so this isn't an issue for the SDK side; it's a customer integration concern.

### 11.3 Port-conflict fallback

> **⚠ Deviation note (PR-4 implementation, ratified 2026-05-05)** — The
> HMAC tag described below was dropped during implementation. The
> tag would have required the SDK to derive the same per-user secret
> via `KeyCredentialManager`, which is unreachable from a browser
> context (the SDK's runtime). The shipped scheme has only `port`,
> `pid`, `cert_sha256_hex`, and `issued_at_ms` — see
> `agent/src-tauri/src/port_json.rs`. Real authentication happens at
> the TLS handshake when the SDK validates the agent's pinned
> self-signed cert; the manifest is purely a discovery surface. The
> body below is preserved for design-evolution context.



If `127.0.0.1:4443` is taken when the agent starts (default port already used by another app), agent binds ephemeral `127.0.0.1:0`. Writes `%APPDATA%\Hawcx\agent\port.json`:
```json
{
  "port": 49832,
  "pid": 12345,
  "tag": "<HMAC-SHA256(shared_secret, port_str)>",
  "issued_at_ms": 1731234567890
}
```

The shared secret is derived per-user from a key kept in `KeyCredentialManager` named `Hawcx:port-tag-key` — a Hello-gated key the agent creates on first run if not present. The SDK reads the file, computes the same HMAC over the port string, and refuses to connect if the tag doesn't verify. This defeats the trivial port-redirect attack: a malicious process can write `port.json` first to redirect the SDK, but it cannot compute the HMAC because the secret is Hello-gated.

The SDK retries with backoff if `port.json` is missing on first read (cold-start race).

### 11.4 Network-isolated environments (air-gapped)

The agent doesn't need the IDP for *existing* enrollments (challenge handling is local against cached records). New enrollments need IDP reachability. Air-gapped customers either:
- Run a customer-side IDP (Hawcx Enterprise tier — separate spec).
- Pre-enroll devices on a connected network before air-gapping.

## 12. Entra (Azure AD) policy inheritance

### 12.1 What the agent does NOT touch

The Hawcx Desktop Agent is invisible to Entra. It doesn't authenticate against Entra, doesn't use AAD tokens, doesn't appear in Entra's sign-in logs. The agent's auth path:
```
User → Hello → Agent → Hawcx IDP (https://idp.hawcx.com)
```

Entra is in the picture for Conditional Access on the Hawcx-protected *application* (not on the agent itself):
```
User → Browser → App → Hawcx OAuth flow → IDP returns auth code → App's backend
```

Entra's CA evaluates the user's session at the App's IDP-initiated SAML/OIDC step, not at the Hawcx ZKA step.

**Important caveat surfaced by review:** The agent IS therefore a "device-blind" step-up factor — a non-compliant device that runs the agent can satisfy a Hello-protected sign-in flow without surfacing any device-compliance signal to Entra CA. If the customer's policy is "compliant device required for App X" AND App X uses Hawcx as IDP, that policy is enforced at the Hawcx-IDP-to-App handoff, not at the agent. §12.4 addresses how to surface Hawcx posture as a compliance signal.

### 12.2 What CA policies CAN affect the customer's flow

| CA policy | Effect on Hawcx |
|---|---|
| **"Require compliant device"** | Affects the App's IDP flow at the App's Entra integration. Orthogonal to the agent. |
| **"Block from non-corporate network"** | Affects the App. Agent is unaffected. |
| **"Require MFA"** | Entra's MFA grant evaluates the IdP's claims. For the agent's Hello to count as MFA, the Hawcx IDP must return the standard `amr=mfa` (and ideally `hwk` for hardware-key) claim on its OIDC token, AND the customer's CA grant must trust that. **This requires Hawcx-IDP-side claim emission, not just agent-side behavior.** Authentication-strength policies in Entra apply only to users who authenticate through Entra's own IdP — federated users (via Hawcx) cannot be subjected to them. The realistic story: customers configure their CA to accept Hawcx's `amr=mfa` claim as MFA-satisfying, and trust Hawcx's IDP attestation. |
| **"Restrict device usage to managed devices"** | Same as compliant-device — handled at the App's Entra integration, not the agent. |

### 12.3 Microsoft Azure Attestation (MAA) signals

Microsoft replaced Device Health Attestation (DHA) with **Microsoft Azure Attestation (MAA)** for Windows 11 starting mid-2023. MAA covers VBS, HVCI, Kernel DMA Protection, Firmware Protection — superset of DHA. (Earlier draft used "DHA" terminology, which is anachronistic for a 2026 spec.)

The agent doesn't currently produce attestation claims. A natural follow-up: emit a TPM-attested claim ("the Hawcx UAK lives on this TPM, attested by `MS_PLATFORM_KEY_STORAGE_PROVIDER`") that flows into the Hawcx IDP and is then surfaced in the OIDC token to the customer's App as a custom claim. Customer's CA can require it. Out of scope for A.6.

### 12.4 Surfacing agent posture as an Intune compliance signal

A.6 ships the building blocks (`heartbeat.json`, `HKLM\SOFTWARE\Hawcx\Agent\InstalledVersion`, Event-Log channel). A future deliverable wraps these in a custom Intune compliance settings catalog so customer admins can write CA policies like "device must run Hawcx Agent v1.0+ with TPM available." Defer to a follow-up; lay the groundwork here.

### 12.5 AppLocker / Smart App Control

If the customer enforces AppLocker default-deny, the MSI install succeeds (MSI runs as TrustedInstaller) but the agent binary won't launch. Mitigation: customer adds an AppLocker publisher rule for "Hawcx Inc." Document in the deployment guide.

**AppLocker amplification risk:** once "Hawcx Inc" is publisher-allowlisted, every future EV-signed binary from Hawcx is auto-trusted. A compromised build pipeline produces a signed binary that the customer's allowlist accepts. Mitigation: customer can layer a hash-rule on top ("Hawcx Inc, version >= 1.0.0") for tighter scoping; spec recommends this in the deployment guide.

Smart App Control (Windows 11 22H2+) is consumer-grade and rejects unsigned binaries. EV signing handles the install path. Reputation accumulation for SAC: 1-2 weeks of "rare app" warnings on first deployment of a new binary hash. Frequent point releases restart the reputation clock per binary; spec recommends batching releases (avoid v1.0.1, v1.0.2, v1.0.3 within a week) for SAC-enforced fleets.

## 13. Fleet observability

### 13.1 What every endpoint produces (no opt-in)

- **`HKLM\SOFTWARE\Hawcx\Agent\InstalledVersion`** — MSI-version string. Read by ME EC's inventory engine; aggregates to a fleet version-skew dashboard.
- **`HKLM\SOFTWARE\Hawcx\Agent\InstalledSha256`** — agent EXE hash at install time. For incident response: "is this device running the right Hawcx?"
- **Windows Event Log channel `Hawcx Desktop Agent`**:
  - ID 1000 — agent panic / crash (critical).
  - ID 1001 — agent start (informational).
  - ID 1002 — agent shutdown (informational).
  - ID 2000 — Hello refused / user cancelled (informational).
  - ID 2001 — HKCU Run-key tampered (warning).
  - ID 2002 — config_id changed at runtime (warning).
  - ID 3000 — kill-switch advisory matched, agent in restricted mode (critical).
  - ID 3001 — self-integrity check failed (critical).
- **`%LOCALAPPDATA%\Hawcx\agent\heartbeat.json`** — refreshed every 60s; SIEM and ME EC can ingest.

Customer's existing SIEM (Splunk, Sentinel, QRadar) ingests Event Log channel via the Microsoft-native Forwarder; no Hawcx-specific tooling needed.

### 13.2 Opt-in network heartbeat

Customers who want a network-aggregated view set `HKLM\SOFTWARE\Hawcx\Agent\HeartbeatEndpoint = "https://collector.example.com/hawcx/v1/heartbeat"`. Agent POSTs `heartbeat.json` content every 60s. Authentication: mutual TLS using the agent's existing self-signed cert; the customer's collector trusts the agent's per-device cert fingerprint enrolled via the same first-run flow.

**Default off.** No phone-home. Network heartbeat is purely a customer-side opt-in feature and never sends data to Hawcx-side infrastructure unless the customer's `HeartbeatEndpoint` happens to be Hawcx Cloud (which would be a separately-priced "Hawcx Fleet Manager" product, also out of scope here).

### 13.3 Version-skew aggregation

ME EC inventory script reads `HKLM\SOFTWARE\Hawcx\Agent\InstalledVersion` from every device, aggregates in the customer's ME EC dashboard. Sample query template ships in `docs/deployment-scripts/me-ec-inventory-hawcx.sql`. Same template adapted for Intune (`Get-IntuneManagedDevice | ...`) and SCCM (WQL).

## 14. Supply chain and signing infrastructure

### 14.1 Build provenance (SLSA L3 target)

The build pipeline runs in a hermetic GitHub Actions self-hosted runner (or Azure Pipelines self-hosted agent) with:
- Source pulled by SHA from the official `hawcx/hx_desktop_agent` repo.
- Toolchain pinned (Rust version, WiX version, signtool version, all transitive crates via `Cargo.lock`).
- Build script captured in the repo; no out-of-band steps.
- `actions/attest-build-provenance` (or equivalent in Azure Pipelines) produces an in-toto attestation signed by the runner's identity.
- Output: signed MSI + SBOM (CycloneDX 1.5 JSON) + provenance attestation, all published together.

Customers who want to verify provenance use `slsa-verifier` against the attestation. Documented in `docs/RELEASE-PROCESS.md`.

### 14.2 Signing-key custody

- **HSM-backed** (cloud HSM preferred for unattended CI: AWS CloudHSM, Azure Key Vault Premium, or YubiHSM 2 in a secure facility).
- **HSM activation/PIN reaches `signtool` via secrets manager** — GitHub Actions Secrets, Azure Key Vault, AWS Secrets Manager. Never embedded in pipeline YAML or environment variables visible in build logs.
- **OIDC federation preferred over long-lived secrets:** AWS IAM Roles for GitHub Actions, Azure Workload Identity. The HSM activation credential is short-lived (15 min) and scoped to the signing job.
- **M-of-N for production releases:** a signing job for a production release (vs. a pre-prod build) requires two engineer approvals via the CI's review-and-merge model. Pre-prod builds (`vX.Y.Z-rc.N`) sign automatically; production builds (`vX.Y.Z`) require a PR review + a manual approval gate.
- **Per-build attribution:** every signed artifact records the GitHub Actions run ID + the commit SHA + the requesting engineer's GitHub identity in the SBOM and the provenance attestation. Forensics on a malicious release identifies the build job.
- **Key rotation:** annual cycle. New cert procured 30 days before old expires. New cert + old cert both valid for 60 days (dual-publisher overlap). Old cert revoked after 60-day overlap. Documented in `docs/SIGNING-KEY-LIFECYCLE.md`.

### 14.3 Compromised-key incident response

If the EV cert is compromised:
1. **Immediate:** kill-switch advisory (§3) deny-listing every version signed with the compromised cert. Pushed to `<base_url>/.well-known/hawcx/advisories.json`. Every running agent fetches on next startup; agents already running keep running but enter restricted-mode (read-only `/v1/health`; no Hello-gated paths).
2. **Hours:** new EV cert procured (CA expedites compromise scenarios). New MSI signed. Released to customers via release-notes + ME EC repo update.
3. **Days:** customer admins push new MSI fleet-wide. Old version's running agents continue restricted-mode until upgraded.
4. **Weeks:** original cert revoked at the CA. Customer's AppLocker publisher rules (if hash-pinned per §12.5) need updating.

Spec ships `docs/INCIDENT-PLAYBOOK.md` with the full procedure including who-calls-who.

### 14.4 MSI-property secrets invariant

The CI lint (`tools/check-msi-properties.ps1`) scans the WiX `.wxs` for any property whose name matches a denylist:
- `*_TOKEN`, `*_KEY`, `*_SECRET`, `*_PASSWORD`, `*_PIN`, `*_CREDENTIAL`, `*_PRIVATE*`.

Build fails if any matches. New PRs that try to introduce a secret-like property name are caught by CI. The denylist is intentionally over-broad to make the cost of evading it (renaming a secret) high enough that someone notices.

### 14.5 Hawcx-side artifact repository

Signed MSIs published to `releases.hawcx.com/agent/v<VERSION>/hawcx-agent-<VERSION>-x64.msi`. Each release accompanied by:
- `hawcx-agent-<VERSION>-x64.msi.sha256` (Hawcx-side computed)
- `hawcx-agent-<VERSION>-x64.msi.intoto.jsonl` (provenance attestation)
- `hawcx-agent-<VERSION>-x64.msi.cdx.json` (CycloneDX SBOM)
- `RELEASE-NOTES-<VERSION>.md` (human-readable, includes schema_version)

All four are themselves signed (timestamped, content-addressable). Customer admins fetch all four for audit completeness; for fleet deploy, only the MSI is needed.

## 15. Threat model deltas vs the current POC

A.6's deployment story introduces new attacker classes that the existing `SECURITY-ARCHITECTURE.md §7` does not cover. Each row below extends the threat model document with a corresponding update.

| Attacker | Surface | Mitigation |
|---|---|---|
| **MDM platform admin** (rogue insider at the customer) | Can push any package to the fleet. Could push a malicious MSI claiming to be Hawcx, or modify deploy properties to point to an attacker IDP. | (a) MSI is EV-signed — admin can push but a swapped MSI fails publisher check on AppLocker-protected fleets. (b) Customer's `HAWCX_BASE_URL` deployment-config is auditable in ME EC. (c) Hawcx publishes per-release SHA-256 and provenance attestations — customer can verify out-of-band. (d) Spec recommends customer separate "package upload" rights from "deployment policy" rights in ME EC. |
| **Build-pipeline insider** (rogue Hawcx engineer or compromised CI runner) | Can produce a signed malicious MSI. | (a) M-of-N signing for production releases. (b) Per-build attribution in provenance. (c) Reproducible builds — a third party (the customer, or a Hawcx auditor) can re-derive the artifact and detect divergence. (d) Kill-switch advisory recovery if a malicious release escapes. |
| **SYSVOL replication attacker** (writes to AD's policy share) | Modify GPO XML that distributes the MSI. | Pre-2016 SYSVOL was Domain-Users-readable; modern SYSVOL is correctly ACL'd. Spec recommends customer audit SYSVOL ACLs as part of A.6 rollout (sample audit in `docs/deployment-scripts/sysvol-audit.ps1`). |
| **EDR exclusion abuser** | The customer adds Hawcx to an EDR exclusion list (per §11.2 mitigation); attacker replaces Hawcx binary with malicious one. | Self-integrity check (§3) catches this on agent startup. EDR exclusion narrows EDR's coverage but doesn't disable AppLocker / SAC / Authenticode verification. |
| **DLL sideload attacker** (planting a DLL in `Program Files\Hawcx\Desktop Agent\`) | Hawcx-EV-signed exe loads the planted DLL via standard search order. | (a) `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` called at process start in both `hawcx-desktop-agent.exe` and `hawcx-agent-firstrun.exe`. (b) Application manifest pins all required DLLs to `Application` directory or `KnownDLLs`. (c) `Program Files\Hawcx\` is admin-only-write; planting requires admin, which is the same threshold that already breaks the trust model. (d) Self-integrity check (§3) verifies the EXE; DLL-level integrity is via WiX's catalog signature. |
| **Build-output-tamper between Hawcx and customer** | Attacker MITMs `releases.hawcx.com` and serves a bad MSI. | (a) HTTPS to releases.hawcx.com with HSTS preload. (b) Customer verifies SHA-256 against release notes (out-of-band channel: signed mailing list, Slack notification, etc.). (c) Provenance attestation independently verifiable. |
| **Active Setup downgrade** | Attacker with HKLM write resets `Active Setup\...\Version` to force re-execution of an older `firstrun.exe`. | The MSI's `Component`'s ACL on the Active Setup HKLM key is admin-only-write. Attacker needs admin already; trust model already lost. Spec acknowledges this is observability-class, not enforcement-class — surfaces via Event-Log warning if version-string downgrade detected. |
| **Loopback peer attacker** (process running as same user) | Can connect to `127.0.0.1:4443` and exercise non-Hello-gated endpoints; can read picker metadata (`/v1/list_accounts`). | (a) Hello-gating on every state-modifying op (already implemented). (b) `port.json` HMAC tag (§11.3) prevents trivial port-redirect MITM. (c) Per-call peer-PID check via `GetExtendedTcpTable` is a future deliverable; A.6 acknowledges and defers. (d) Settings tab can no longer weaken the cache below `HKLM\SOFTWARE\Hawcx\Agent\MaxPresenceTtlSecs` (admin-imposed cap). |
| **WebView2 IPC attacker** (devtools-attach to the dashboard webview) | Attacker with same-user can attach a debugger to WebView2 and bypass Hello-gated dashboard IPC commands. | (a) Disable WebView2 remote debugging by default (`additional-browser-args=--remote-debugging-port=0`). (b) Dashboard window's `WebViewInstance` runs with `WebViewExecutionMode::SingleProcess` to reduce attach surface. (c) For users who need devtools, an HKLM-gated `EnableWebViewDebugging = 1` opt-in. |
| **WebView2 stale runtime** (Edge update blocked at customer) | Stale WebView2 has known CVEs. | A.6 doesn't pin WebView2 — uses Evergreen runtime — but logs the WebView2 version on startup and surfaces in `heartbeat.json`. Customer's compliance-scanner can flag stale Evergreen versions. Future: optional Fixed-Version WebView2 distribution channel, deferred. |
| **DPAPI ciphertext leaving device via OneDrive KFM** | Encrypted blobs on OneDrive cannot be decrypted off-device, but their existence + filenames leak metadata. | Tray banner warns user when KFM is detected (§10). `HKLM\...\AppDataLocation = "%LOCALAPPDATA%"` admin override forces local-only. |
| **Compromised MDM platform** (e.g., ME EC vendor-side breach) | Attacker controls every customer's deployment pipeline. | Out of Hawcx's defensive scope; documented as a customer-side risk. Hawcx's compensating control: kill-switch advisory + signed-release provenance lets customers detect a malicious deploy after the fact. |
| **Pre-existing surfaces (carried over from §7 of SECURITY-ARCHITECTURE.md)** | Same. | `SECURITY-ARCHITECTURE.md` updated in this PR to add the above attacker classes to §7. |

## 16. Verification plan

End-to-end demonstrations the deployment story works. Each produces a 60-90s screen recording + a `docs/deployment-verifications/N-<scenario>.md` log.

1. **Lab box, single user, default install.** Sign the MSI with the production cert; install via `msiexec /i ... /quiet HAWCX_BASE_URL=staging`. Reboot. Log in. Confirm tray icon within 5s, `/v1/health` returns 200, dashboard opens with Hello, sign-in works end-to-end.
2. **Lab box, two Windows users, FUS.** Same machine, two AD users. Each gets their own agent process on logon (different ports). `list_accounts` is per-user-isolated. FUS A → B → A: confirm presence/wrap caches correctly cleared on disconnect.
3. **Pristine VM via ME EC.** Win 11 VM joined to a test Entra tenant + ME EC agent. Push MSI from ME EC console targeting the VM. Confirm install completes, first user logon triggers Active Setup, agent runs.
4. **Pristine VM via Intune Win32.** Same flow, Intune-only customer scenario. Confirm `.intunewin` packaging, install command with MSI properties works.
5. **Air-gapped install.** Same as #1 but IDP unreachable. Existing enrollments work via cached records; new enrollments fail cleanly.
6. **AppLocker default-deny.** Configure AppLocker on a test VM. Push MSI. Without publisher rule: agent binary blocked at launch. With publisher rule: agent runs.
7. **EDR-blocked.** Deploy CrowdStrike Falcon (or Defender for Endpoint, or whichever Hawcx has lab access to) in default config. Push MSI. Document any quarantine-exclusion steps required.
8. **Two-machine roaming profile.** Same Entra account logs into Machine A → enrolls. Logs into Machine B (also Entra-joined, MSI installed). Agent on B sees no accounts (TPM bind is per-machine). Enrollment on B works independently.
9. **OneDrive KFM enabled.** Same as #1 but with OneDrive Known Folder Move covering `%APPDATA%\Roaming`. Confirm tray banner fires; confirm `HKLM\...\AppDataLocation` override works.
10. **Major upgrade.** Install v1.0.0 → enroll a user → push v1.1.0 MSI as a major upgrade → confirm user state preserved, agent re-launches via Active Setup version bump.
11. **Downgrade.** Same setup; push v1.0.0 over v1.1.0 → confirm `MajorUpgrade DowngradeErrorMessage` blocks.
12. **Force-uninstall + purge.** Install v1.0.0 → push `msiexec /x ... HAWCX_PURGE_USER_STATE=1` → confirm per-user state wiped on next user logon for every user that's ever logged on.
13. **Crash recovery.** SIGKILL the running agent → confirm Scheduled Task restarts within 30-60s. Three rapid kills within an hour → confirm Task Scheduler stops trying.
14. **Kill-switch advisory.** Deploy v1.0.0; serve an advisory marking v1.0.0 as denied; restart agent; confirm restricted-mode activation, banner, Event-Log entry. Push v1.0.1; confirm normal operation resumes.
15. **Self-integrity check.** Tamper with `hawcx-desktop-agent.exe` (overwrite a byte). Restart. Confirm self-integrity check fails, agent enters restricted mode.
16. **Reproducible build.** Two independent CI runs of the same source SHA produce byte-identical MSIs. (Validated by SHA-256 comparison.)

## 17. Open questions for SK / customer ops

- **EV cert procurement:** which CA, which legal entity name, which HSM. ~6-8 week procurement timeline; **critical-path item, start now**. Spec recommends: Sectigo or DigiCert (both have AWS CloudHSM integration), legal entity = "Hawcx Inc," HSM = AWS CloudHSM Premium (cloud-native, OIDC-federated CI access).
- **Build infrastructure choice:** GitHub Actions self-hosted runners or Azure Pipelines self-hosted agents. Both support OIDC federation to AWS. Pick on existing org tooling.
- **SLSA verifier integration:** does Hawcx commit to SLSA L3, and which verification chain (sigstore, in-toto)? Recommend in-toto + Microsoft's `azure-attestation` to align with customer-side Defender for Cloud signal collection.
- **ME EC test tenant:** internal Hawcx instance or partner with a customer? If partner, who.
- **Intune test tenant:** Microsoft 365 Developer tenant gives free Intune; sufficient for verification matrix.
- **EDR vendor for verification step #7:** CrowdStrike (most-deployed in target market), SentinelOne, Defender for Endpoint, or whichever the bellwether customer uses.
- **First-customer fleet size:** affects whether we're optimizing for 50-machine pilot or 50,000-machine rollout. Spec assumptions hold for both, but the per-customer EDR-exclusion onboarding cost scales linearly.
- **"v1.0" SemVer commitment:** when does breaking change → major bump? Spec recommends: schema_version bump = MAJOR; new feature without schema change = MINOR; bugfix = PATCH. Documented in `docs/RELEASE-PROCESS.md`.
- **Schema migration philosophy:** is v2.0 allowed to require re-enrollment, or do we promise auto-migration? Spec recommends documented schema bumps with a 1-version overlap window: v2.0 reads v1.x records, v3.0 may break v1.x.

## 18. Out of scope / explicit deferrals (consolidated)

Each line is a follow-up that depends on A.6 shipping but doesn't block it:

- **Auto-update mechanism** (Tauri updater plugin, in-place self-update with rollback) — biggest follow-up.
- **Hawcx-attested-device custom CA claim for Entra** (§12.3 hint).
- **macOS / Linux packaging** + Hello-equivalent abstractions.
- **ARM64 build.**
- **WinGet manifest publication** + Chocolatey internal repo packaging.
- **Windows logon credential provider** ("Hawcx unlocks my Windows") — separately scoped.
- **Per-call loopback peer-PID validation** (§15 "Loopback peer attacker" mitigation, future deliverable).
- **WebView2 Fixed-Version distribution channel** for customers who can't allow Edge auto-update.
- **Localized installer / tray / dashboard strings** (i18n).
- **WCAG conformance audit on installer dialogs and dashboard.**
- **WMI provider for compliance-signal publishing** (alternative to file-based heartbeat for custom Intune compliance scripts).
- **Customer-side IDP / on-prem Hawcx tier** (Hawcx Enterprise — separate product).
- **Mass-deploy of customer-issued enrollment tokens** (if Hawcx ever moves from email-OTP to bootstrap-token-based first-time enrollment).
- **Smart App Control reputation pre-allowlisting via Microsoft Partner program.**
- **Dual-publisher overlap automation** for cert rotation (§14.2 — manual for now).
- **Per-binary content-addressable transparency log** (Sigstore Rekor publication of every release for cross-customer auditability).

## 19. Plan of work

This spec → implementation plan in `docs/superpowers/plans/2026-05-05-phase-a6-mdm-deployment.md` (next session). Rough engineering breakdown:

| Workstream | Estimate | Critical path? | Depends on |
|---|---|---|---|
| **EV cert procurement** | 6-8 weeks | **YES — start immediately** | None |
| Hand-written WiX v6 `.wxs` (per-machine, registry, firewall, Active Setup, Scheduled Task, LaunchConditions, MSI properties, MajorUpgrade, force-purge custom action) | 2 weeks | yes | None for development; cert for sign |
| `hawcx-agent-firstrun.exe` (HKCU writes, helper spawn, audit log, self-integrity, DLL-sideload defense) | 1 week | yes | None |
| Tauri-side: read MSI properties from HKLM at startup; self-integrity check; Event-Log emission; heartbeat.json; CLI `--version`/`--health-check`/`--audit` | 1 week | yes | None |
| Port-conflict fallback with HMAC port.json | 3 days | yes | KeyCredentialManager named-key extension in tpm.rs (1 day) |
| Kill-switch advisory fetcher + restricted-mode | 4 days | yes | None |
| Schema_version on DeviceRecord + migration guard rails | 3 days | yes | None |
| FUS session-state monitor (cache-clear on disconnect) | 2 days | yes | None |
| Reproducible build pipeline + SLSA L3 + SBOM | 1.5 weeks | yes | EV cert for end-to-end test signing |
| HSM PIN delivery via OIDC federation | 1 week (CI infra) | yes | EV cert + cloud-HSM contract |
| M-of-N signing approval gates in CI | 2 days | yes | Pipeline infra above |
| ME EC pre-install verify script + Intune Win32 packaging template + GPO MSI packaging template | 3 days | no | None |
| Verification matrix execution (§16, 16 scenarios) | 2-3 weeks | no | EV cert + ME EC tenant + Intune tenant |
| Documentation: `docs/DEPLOYMENT.md`, `docs/RELEASE-PROCESS.md`, `docs/SIGNING-KEY-LIFECYCLE.md`, `docs/INCIDENT-PLAYBOOK.md`, customer-facing PDF | 1.5 weeks | no | None |
| Update `SECURITY-ARCHITECTURE.md §7` with new attacker classes from §15 | 2 days | no | None |

**Total engineering time:** ~7-8 weeks once EV cert is in hand. Cert procurement (~6-8 weeks) overlaps the engineering work; cert is needed only for the final signing tests and reproducible-build verification. **Net critical path: ~10-12 weeks from spec approval to first signed MSI.**

---
