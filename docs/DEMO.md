# Hawcx Desktop Agent — Demo Walkthrough

_Author: Selva Kumaraswamy, CTO_

This guide walks through running the Hawcx Desktop Agent POC end-to-end on a clean Windows 11 22H2+ machine.

## Prerequisites

- Windows 11 22H2 or later
- Windows Hello configured (PIN, fingerprint, or face). If `UserConsentVerifier` reports `NotConfiguredForUser` the demo cannot proceed. Configure under **Settings → Accounts → Sign-in options**.
- **One Hawcx identity = one Windows user account.** The agent's storage (DPAPI + TPM-resident UAK) is per-Windows-user, not per-biometric-template. If two humans share one Windows account and both enroll fingerprints, Windows Hello accepts either fingerprint as "this user" and the agent has no way to distinguish them — they map to the same Hawcx identity. For per-human isolation on a shared device, give each person their own Windows user account; the OS handles the rest. See [CLAUDE.md "Multi-user biometric isolation on a shared device"](../CLAUDE.md) for the threat-model rationale.
- [Rust toolchain](https://rustup.rs) — `rustc 1.77+` with the `x86_64-pc-windows-msvc` target.
- [Visual Studio 2022 Build Tools](https://visualstudio.microsoft.com/downloads/) with the **Desktop development with C++** workload (provides MSVC linker + Windows 11 SDK).
- [Node.js 20+](https://nodejs.org/) and npm.
- Google Chrome (other browsers are out of scope per spec §2).
- A Hawcx Config ID + Base URL (from your Hawcx Admin Console → Project Settings). Both env vars are required by both the agent and the demo server:
  ```powershell
  $env:HAWCX_CONFIG_ID = "..."
  $env:HAWCX_BASE_URL  = "https://<your-tenant>.hawcx.com/v1"
  ```

## 1. Build and run the agent

From a PowerShell prompt with the env vars above set:

```powershell
# One-time: load MSVC env (LIB / INCLUDE / PATH for kernel32.lib etc.)
. .\scripts\dev-env.ps1

cd agent\src-tauri
cargo install tauri-cli --version "^2.0" --locked  # one-time
cd ..
cargo tauri dev
```

> Every fresh PowerShell session needs `. .\scripts\dev-env.ps1` once before any `cargo` command, otherwise the linker can't find `kernel32.lib`. Skip this step only if you're running from a "Developer PowerShell for VS 2022" prompt, which sets the env automatically.

You should see:
- A tray icon appear in the system tray.
- Hovering shows the tooltip `Hawcx Agent v0.1.0 — Listening on 127.0.0.1:4443`.
- Right-click → tray menu shows `Hawcx Agent — Running` (disabled) and `Quit`.

Verify the server is healthy from a second terminal:

```powershell
curl.exe -k https://127.0.0.1:4443/v1/health
# → {"status":"ready","version":"0.1.0","supported_methods":["authenticate","enroll"]}
```

`-k` is needed only at this step; the next step makes the cert trusted.

## 2. Trust the agent's self-signed certificate

The agent generates a self-signed cert at first launch and writes it to `%APPDATA%\Hawcx\agent\certs\agent.pem`. Chrome will refuse `https://127.0.0.1:4443` until this cert is in your Trusted Root store.

Open **PowerShell as Administrator** and run:

```powershell
$cert = "$env:APPDATA\Hawcx\agent\certs\agent.pem"
Import-Certificate -FilePath $cert -CertStoreLocation Cert:\LocalMachine\Root
```

Verify in Chrome by visiting <https://127.0.0.1:4443/v1/health> — you should see the JSON without a security warning. (If Chrome still warns, fully quit and relaunch it so it re-reads the trust store.)

## 3. Build and run the demo app

Build the SDK wrapper, then start the Express server:

```powershell
cd sdk-wrapper
npm install
npm run build
cd ..\demo-app
npm install
npm start
```

Open <http://localhost:3000>.

## 4. Run the flow

1. Enter your email in the form and click **Sign in with Hawcx**.
2. **First time only:** the email-OTP enrollment flow will run (an OTP is emailed; enter it in the prompt). Once verified, a Windows Hello prompt appears for the enrollment confirmation. Approve it.
3. **Every time after that:** Windows Hello pops up directly (within ~1s). Authenticate with fingerprint, face, or PIN.
4. The page should display **Welcome, {email}** within ~3 seconds and show whether the desktop agent or browser fallback was used.

## 5. Verify the security properties

In a second terminal:

```powershell
# Loopback bind only — should NOT show 0.0.0.0
netstat -an | Select-String 4443

# Encrypted key on disk — should NOT contain readable PEM/key text
Get-Content "$env:APPDATA\Hawcx\agent\keys\*.key" -Encoding Byte -TotalCount 64 | Format-Hex
```

## One-time migration when upgrading to Phase A.3

Phase A.3 makes the agent the canonical UAK store (see [docs/SECURITY-ARCHITECTURE.md §11](SECURITY-ARCHITECTURE.md)). If you have an account that was bootstrapped *before* A.3 was enabled, the SDK's IndexedDB holds a `DeviceRecord` whose encrypted keyset was wrapped under the **old WebCrypto-generated UAK**. After upgrading, the agent serves a **new** UAK for the same email, the unwrap fails, and the SDK falls through to a fresh `setup_device` → IDP demands OTP on every login.

To migrate cleanly, do all three:

1. **Forget the agent's stored record.** Right-click the tray icon → **Accounts** → click each enrolled email to forget. Removes the agent's local UAK record.
2. **Wipe the SDK's IndexedDB.** DevTools (`F12`) → **Application** → **Storage** → **IndexedDB** → expand `https://localhost:3000` → right-click `HawcxAuthDB` → **Delete database**. Drops the SDK's stale `DeviceRecord` blob.
3. **(Optional) Server-side revoke.** If the IDP admin console shows a stale device record for the email, revoke it. Forces the IDP to rebuild trust against the new agent UAK on next sign-in.

After these three steps, hard-refresh (`Ctrl+Shift+R`) and sign up / sign in fresh. The first sign-in for each email runs OTP once (because the IDP has never seen this UAK pubkey); subsequent sign-ins are no-OTP, single Hello.

Net new users (anyone who first encounters the agent post-A.3) skip this migration entirely — there's no pre-existing IndexedDB UAK to conflict with.

## One-time migration when upgrading to Phase A.4

Phase A.4 moves the User App Key into the Windows TPM via NCrypt. The agent bumps the device fingerprint suffix from `bui = "com.hawcx.desktop-agent@1"` to `@2`, which makes A.3.1 records cryptographically incompatible with the IDP's stored `h2index` row for the same `(config_id, email)` pair. **Once an agent build with `@2` runs against an account, that account must be re-enrolled.**

This is intentional, by the version-rotation mechanism A.3.1 set up exactly for this case. The agent itself doesn't show a "needs re-enrollment" UI; instead:

1. **Forget any A.3.1 entries from the picker.** Right-click the tray icon → **Accounts** → forget each entry. Records that fail to load (post-`@2`) silently drop out of `list_accounts`, so this step is mostly a tidy-up.
2. **Sign in fresh.** Enter the email; the demo runs a fresh OTP and the agent enrolls under A.4. New record gets a `tpm_key_handle_name` and a TPM-resident UAK. Subsequent sign-ins re-derive SS via `NCryptSecretAgreement` against that key.

To verify the new key landed:

```powershell
certutil -store -user "Microsoft Platform Crypto Provider"
# Look for an entry named "hawcx-uak-<sha256-hex>"
```

Phase A.4 enrollment requires Windows TPM 2.0. On TPM-less Windows boxes (rare on Win11 hardware), the agent returns `502 TPM_REQUIRED` from `/v1/setup_device_full` for every new enrollment attempt. **There is no automatic fallback** — the SDK fork sees the error and the sign-in fails cleanly. PR #10 retired the previous `HAWCX_TPM_RESIDENT_UAK` opt-out env var; A.4 is now the only enrollment path.

The agent detects TPM unavailability at startup. If `RealBackend::new()` fails to open the Microsoft Platform Crypto Provider, the agent logs at `WARN` level: `TPM unavailable — /v1/setup_device_full will return 502 TPM_REQUIRED for any new enrollment. Existing A.3.1 records continue to work at challenge time via record-shape dispatch.` `/v1/health` reports `tpm_available: false` in this state — the SDK can read it before sign-in to detect the situation.

Records already enrolled under A.3.1 (pre-A.4 binaries) continue to verify at challenge time via the legacy in-memory X25519 path. Only new enrollments require TPM.

If you're stuck on TPM-less hardware and need to test the demo end-to-end, the path forward is to add a software-KSP fallback (a future revision); rolling back to a pre-A.4 binary is the only current workaround.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `cargo tauri dev` fails with `link.exe: extra operand` | Your shell's PATH has GNU `link` (e.g. Git Bash / coreutils) shadowing MSVC's linker. Run from PowerShell or a Visual Studio Developer Prompt. |
| Tray icon doesn't appear | Make sure no firewall or AV is blocking the agent. Check stderr output of `cargo tauri dev` for errors. |
| Chrome shows `NET::ERR_CERT_AUTHORITY_INVALID` after trust step | Quit Chrome fully (including background processes) and relaunch. |
| Hello prompt never appears | `UserConsentVerifier::CheckAvailabilityAsync` returned non-`Available`. Configure Windows Hello in **Settings → Accounts → Sign-in options**. |
| `HAWCX_CONFIG_ID is not set` on agent startup | Set the env var in the same shell that launches `cargo tauri dev`. |
| Welcome shows but says "no desktop agent" | Cert isn't trusted by Chrome. Run the `Import-Certificate` step in step 2 from an admin PowerShell. |
| `EXCHANGE_FAILED: HTTP 404` from `/api/exchange` | `HAWCX_BASE_URL` should include the `/v1` suffix for the protocol API. The demo server strips `/v1` automatically before initializing the OAuth client. |
| OTP fires on every login (Phase A.3) | The SDK's IndexedDB has a `DeviceRecord` from a pre-A.3 enrollment whose keyset can't be unwrapped with the agent's new UAK. See the **one-time migration** section above. |
| Picker shows an account named `<email>+<configId>:uak` | Pre-fix `_emailFromKey` wrote the SDK's composite key into the agent's `email` field. Forget the malformed account from the tray and re-enroll on a current build. |
