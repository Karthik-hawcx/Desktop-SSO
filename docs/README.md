# Hawcx Desktop Agent — POC

_Author: Selva Kumaraswamy, CTO_

A Windows-only desktop agent that **gates Hawcx authentication on Windows Hello**, with a roadmap toward fully replacing the Hawcx Web SDK in Rust.

> **End goal:** the Rust desktop agent owns the device-bound credential and performs the full Hawcx ZKA protocol natively (DPAPI-protected Ed25519 + AES-GCM-256 + DH/HKDF), so Chrome users get a sub-3-second biometric login with no browser-side crypto state.
>
> **Today (Option B):** the agent runs alongside the existing `@hawcx/core` Web SDK. When the agent is reachable, it fires Windows Hello as a pre-gate before the SDK's state-machine starts. When it's not, the browser falls back to the standard SDK flow with no behavior change.

## Repository layout

```
agent/                  # Tauri 2 + Rust desktop daemon (tray-only, no main window)
  src-tauri/
    src/
      main.rs           # entry, tray, AppState wiring
      server.rs         # axum + axum-server + rustls (loopback HTTPS)
      tls.rs            # rcgen self-signed cert (10-year POC validity)
      biometric.rs      # UserConsentVerifier wrapper (Windows Hello)
      crypto.rs         # Ed25519 keygen + signing + base64url
      storage.rs        # KeyStore trait + DPAPI-backed impl
      idp_client.rs     # IdpClient trait + HawcxIdpClient + MockIdpClient
      wire.rs           # IDP request/response types
      handlers/
        health.rs       # GET  /v1/health
        presence.rs     # POST /v1/presence_check  (Option-B entry point)
        enroll.rs       # POST /v1/enroll          (groundwork for Phase A)
        authenticate.rs # POST /v1/authenticate    (groundwork for Phase A)

sdk-wrapper/            # TypeScript module the demo app loads
  src/
    index.ts            # HawcxDesktopPresence — agent-detection + Hello pre-gate
    agent-client.ts     # localhost HTTPS client
    types.ts            # shared types

demo-app/               # Vanilla JS + Express server
  server.js             # serves the HTML, exposes /api/exchange via @hawcx/oauth-client
  login.js              # uses @hawcx/core's state machine, gated on the agent

docs/
  README.md             # this file
  ARCHITECTURE.md       # one-page architecture, trait boundaries
  DEMO.md               # step-by-step for running the demo

scripts/
  dev-env.ps1           # loads MSVC env (LIB/INCLUDE) for cargo on Windows
```

## How it works (Option B)

```
1. Browser opens http://localhost:3000
2. User enters email, clicks "Sign in with Hawcx"
3. HawcxDesktopPresence.gate(reason)
     └─ probe https://127.0.0.1:4443/v1/health (500ms timeout)
        ├─ unreachable → outcome: "agent_unavailable" → continue
        └─ reachable   → POST /v1/presence_check → Windows Hello prompt
                          ├─ user approves → outcome: "verified" → continue
                          └─ user cancels → outcome: "cancelled" → ABORT
4. createHawcxAuth({ configId, apiBase }).start(email)
     └─ runs the state machine: select_method → enter_code → ... → completed
5. auth.getCompletion() → { authCode, codeVerifier }
6. POST /api/exchange  (Express server side)
     └─ HawcxOAuth.exchangeCode(authCode, codeVerifier) → { idToken, claims }
7. Render "Welcome, {claims.email}"
```

## Hawcx integration constants (verified live)

| Aspect | Value |
|---|---|
| Auth header convention | `X-Config-Id: <configId>` (sent by both `@hawcx/core` and `@hawcx/oauth-client`) |
| Web SDK `apiBase` | `<host>/v1` (e.g. `https://hx-dev-eks-api.hawcx.com/v1`) |
| OAuth client `baseUrl` | `<host>` — no `/v1` (OAuth endpoints `/oauth2/token`, `/keys` live at the root) |
| Web SDK package | `@hawcx/core@2.4.1+` (vanilla JS) |
| Backend SDK | `@hawcx/oauth-client@4.0.1+` |
| State-machine final state | `{ status: 'completed', authCode, expiresAt, session }` — codeVerifier exposed via `auth.getCompletion()` |

## Quick start

```powershell
# Pre-reqs: Rust 1.95+, Node.js 20+, VS 2022 Build Tools (C++ workload + Win11 SDK), Windows Hello configured.

# 1. Configure (from your Hawcx Admin Console → Project Settings)
$env:HAWCX_CONFIG_ID = "..."
$env:HAWCX_BASE_URL  = "https://<your-tenant>.hawcx.com/v1"

# 2. Load MSVC env (every fresh shell, once)
. .\scripts\dev-env.ps1

# 3. Build + run the agent
cd agent\src-tauri
cargo install tauri-cli --version "^2.0" --locked  # one-time
cd ..
cargo tauri dev

# 4. (separate shell) Build SDK wrapper + start demo
cd sdk-wrapper
npm install ; npm run build
cd ..\demo-app
npm install ; npm start
```

Open <http://localhost:3000>. See [DEMO.md](DEMO.md) for the cert-trust step (admin) so the Hello pre-gate fires.

## Status

| Phase | Status | Notes |
|---|---|---|
| 1 — Tauri scaffold + tray | ✅ live | Tray visible, Quit menu works |
| 2 — Localhost HTTPS + CORS allow-list | ✅ live | `127.0.0.1:4443` only, `/v1/health` 200 |
| 3 — Cert trust documentation | ✅ doc / ⏸ admin | Single-line `Import-Certificate` in DEMO.md |
| 4 — Hello + crypto + DPAPI | ✅ tests pass | DPAPI ciphertext header verified on disk |
| 5 — IDP client behind a trait | ✅ tests pass | wiremock-backed; `X-Config-Id` confirmed |
| 6 — `/v1/enroll`, `/v1/authenticate` (Phase A groundwork) | ✅ compile + handler tests | Live IDP integration deferred to Phase A |
| 7 — SDK wrapper (Option B presence gate) | ✅ live | `tsc` clean; `HawcxDesktopPresence.gate(reason)` |
| 8 — Demo app end-to-end | ✅ live | Welcome rendered against real dev IDP |
| 9 — Docs (README/ARCHITECTURE/DEMO) | ✅ | this commit |
| A — Replace `@hawcx/core` device-challenge in Rust | 🔭 next | The agent already has the keystore + signing primitives |

## Roadmap to full Rust replacement (Phase A)

Today the Web SDK handles the `device_challenge` step internally using browser WebCrypto + IndexedDB-stored UAK keypair, deriving a shared secret via DH and signing the challenge. To put the desktop agent in that path:

1. **Intercept `device_challenge`** in `sdk-wrapper`. When the agent is available, route the challenge to a new `POST /v1/sdk_device_challenge` instead of letting the SDK handle it browser-side.
2. **Implement the ZKA tiers in Rust** (`crypto.rs` already does Tier 3 / Ed25519). Add:
   - DH shared-secret derivation (the SDK uses jwk-encoded peer keys + WebCrypto's `deriveBits`)
   - HKDF-SHA256 key derivation
   - AES-GCM-256 wrap/unwrap of the per-device record
3. **Migrate stored crypto state** out of IndexedDB and into the DPAPI keystore (`storage.rs`). The agent already has the `KeyStore` trait + DPAPI implementation; the data shape is what changes.
4. **Submit the signature** via the existing `submit_signature` action through the SDK wrapper, transparent to the demo.

Phase 4–6 of this POC laid the foundation: Ed25519, DPAPI, key lifecycle, IDP HTTP client. What's left is the additional ZKA primitives (DH/HKDF/AEAD) and the storage migration.

## Security properties enforced

- Bind only to `127.0.0.1`. CORS allow-list pinned to `http://localhost:3000` and `http://127.0.0.1:3000`.
- Ed25519 private keys at rest are wrapped with Windows DPAPI (user scope, no entropy). Confirmed via the on-disk `01 00 00 00 D0 8C 9D DF...` magic header.
- No private key bytes, decrypted material, or signature bytes appear in any log line.
- No `unwrap()` / `expect()` outside startup or tests.
- `cargo fmt --check` + `cargo clippy --all-targets -- -D warnings` + 17/17 tests clean.

See [ARCHITECTURE.md](ARCHITECTURE.md) for trait boundaries and the spec section → code mapping.
