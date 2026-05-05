# Architecture

_Author: Selva Kumaraswamy, CTO_

One-page architecture for the Hawcx Desktop Agent. Pairs with `README.md` (user-facing) and `SECURITY-ARCHITECTURE.md` (threat model). The original POC spec is at [hawcx-desktop-agent-poc-spec.md](../hawcx-desktop-agent-poc-spec.md); the wire-level Phase A.4 profile is at [Hawcx_v1_Windows_Agent_Profile.md](Hawcx_v1_Windows_Agent_Profile.md).

> **Status (2026-05-04):** Phase A.4 is canonical. UAK lives in the TPM as a non-extractable P-256 NCrypt key. The browser SDK's `CryptoStorage` round-trips through the agent (Phase A.3). The Phase A.2 hook surface is gone. Hello fires every sign-in.

---

## Process model

```mermaid
flowchart TB
    subgraph Process["hawcx-desktop-agent.exe (one per Windows user session)"]
        direction TB
        Tauri["Tauri 2 runtime"]
        TrayUI["Tray icon + menu<br/>(tray_icon.rs, main.rs)"]
        DashUI["Dashboard window<br/>(opt-in, dashboard.rs)"]
        Axum["axum HTTPS server<br/>127.0.0.1:4443<br/>(server.rs)"]
        Tracing["tracing → stdout +<br/>%LOCALAPPDATA%\Hawcx\agent\logs\agent.log<br/>(main.rs::init_tracing)"]
    end

    Tauri --> TrayUI
    Tauri --> DashUI
    Tauri --> Axum
    Tauri --> Tracing
    TrayUI -.->|menu items| DashUI
    DashUI -.->|"Tauri IPC<br/>(dashboard_*)"| Tauri
```

Single Rust binary. The user-facing surfaces (tray menu, optional dashboard window) and the network surface (loopback HTTPS at `127.0.0.1:4443`) live in one process. The dashboard window is **off by default**; set `HAWCX_AGENT_DASHBOARD_ENABLED=1` to expose it (Hello-gated to open).

Every sub-system is wired in `main.rs`. Order is load-bearing: rustls's `CryptoProvider` install must precede any TLS code (see CLAUDE.md "Tauri / Windows build environment gotchas").

---

## Module map

| File | Responsibility |
|---|---|
| `main.rs` | Entry point. Tracing init (stdout + file appender via `tracing-appender`), tray + menu, AppState wiring, "Open log file" / "Copy diagnostics" tray actions, `RunEvent::ExitRequested` guard so closing the dashboard doesn't shut down the agent (PR #16). |
| `server.rs` | axum + axum-server + rustls. Loopback bind, CORS allow-list, route table. Spec §4.4. |
| `tls.rs` | `rcgen`-issued self-signed cert (10y POC validity), persisted at `%APPDATA%\Hawcx\agent\certs\agent.{pem,key}`. |
| `state.rs` | `AppState` — `config`, `idp`, `key_store`, `app_handle: Arc<OnceLock<AppHandle>>` (set once during Tauri's `setup`; handlers use it to emit `device-enrolled` so the tray refreshes). |
| `config.rs` | Reads `HAWCX_CONFIG_ID`, `HAWCX_BASE_URL`, `HAWCX_AGENT_PORT`, `HAWCX_AGENT_DASHBOARD_ENABLED`. Fails fast on missing config. |
| `biometric.rs` | `UserConsentVerifier` wrapper. **Operator-configurable presence cache** — scope (`PerAccount` default / `Universal` / `Disabled`) and TTL (default 60s; `0` disables) read from `crate::settings`. Public surface: `verify_user_presence`, `verify_user_presence_for`, `note_presence_for` (records implicit-Hello fires from TpmKeyStore wrap-key derivation), `last_presence_seconds`, `clear_presence_cache`. |
| `settings.rs` | Operator-configurable runtime settings persisted to `settings.json` and surfaced via the dashboard's Settings tab. Today: presence cache scope + TTL. `current()` returns the live snapshot; `caching_active(&s)` is the "is the cache enabled at all" predicate. |
| `tpm.rs` | `KeyCredentialManager` integration. Per-credential AES wrap-key derivation: deterministic RSA signature → HKDF-SHA256 → 256-bit AES key. 5-minute wrap-key cache (separate from biometric presence cache). |
| `crypto.rs` | Ed25519 keygen + signing + base64url helpers (legacy / DPAPI fallback). |
| `ncrypt/mod.rs` | `NCryptBackend` trait. Process-wide backend installed at startup via `install_default`; `try_default_backend` for non-fatal sites. |
| `ncrypt/real.rs` | Win32 NCrypt FFI. Opens `MS_PLATFORM_CRYPTO_PROVIDER`, creates persistent P-256 keys with `NCRYPT_EXPORT_POLICY_PROPERTY = 0` (non-extractable), runs ECDH via `NCryptSecretAgreement` returning an opaque handle. **HKDF deviates from the profile:** the Microsoft Platform Crypto Provider rejects `BCRYPT_KDF_HKDF`'s parameter list, so `derive_hkdf` extracts the 32-byte SS via `NCryptDeriveKey(TRUNCATE)` and runs HKDF-SHA256 in the `hkdf` crate, then `Zeroize`s the SS buffer. The UAK private scalar still never leaves the TPM; only SS does, and only transiently. See [TECHNICAL-DESIGN.md → Known deviation](TECHNICAL-DESIGN.md#known-deviation--hkdf-runs-in-agent-memory). |
| `ncrypt/mock.rs` | In-memory P-256 backend for tests (zero OS prompts). |
| `idp_client.rs` | `IdpClient` trait + `HawcxIdpClient` (reqwest + rustls; 5s connect / 10s total; `X-Config-Id` header) + `MockIdpClient` for handler unit tests. |
| `wire.rs` | IDP request/response shapes. |
| `zka.rs` | Phase A.3.1 ZKA primitives — X25519 ECDH, HKDF-SHA256, AES-GCM-256, Ed25519, JWK helpers, `compute_dfp` (`@1`-suffixed `bui`), `derive_sk0_sk2`. |
| `zka_a4.rs` | Phase A.4 enrollment + challenge using TPM-resident UAK. NCrypt KDF_HKDF + `SS_tag` + 2-of-2 XOR split per `Hawcx_v1_Windows_Agent_Profile.md`. Returns typed `ZkaError::Tpm` for UAK_LOST recovery. |
| `storage.rs` | `KeyStore` trait + `DpapiKeyStore` + `TpmKeyStore`. `DeviceRecord` (encrypted), `DeviceRecordMeta` (plaintext `.meta` sidecar), `AccountSummary` (picker rows). Both meta types carry `tpm_key_handle_name` so the dashboard can derive the A.3.1-vs-A.4 phase pill without firing Hello. |
| `tray_icon.rs` | Embeds `tray-256.png`, composites a red-dot badge for the TPM-unavailable variant via the `image` crate. |
| `dashboard.rs` | 11 IPC commands for the dashboard window. Each command guards on `window.label() == "dashboard"` (per-call) and Tauri ACL pins them to the `dashboard` label (capability layer). Commands: `dashboard_health`, `dashboard_list_accounts`, `dashboard_log_tail`, `dashboard_log_dir`, `dashboard_diagnostics_bundle`, `dashboard_copy_to_clipboard`, `dashboard_open_path`, `dashboard_forget_account`, `dashboard_lock_now`, `dashboard_lock_and_hide`, `dashboard_probe_lan_reach`, `dashboard_probe_meta_sidecar`. |
| `error.rs` | `AgentError` enum + `IntoResponse`. See [Error mapping](#error-mapping). |
| `handlers/health.rs` | `GET /v1/health` + `build_response` shared with `dashboard_health` IPC. Returns `bind`, `tpm_available`, `supported_methods`, and the `preconditions` block (`last_hello_age_seconds`, `profile` constants, `tpm.{available,provider,export_policy,ready_to_sign}`). |
| `handlers/presence.rs` | `POST /v1/presence_check`. Used by `presence.gate()` in the SDK wrapper. |
| `handlers/list_accounts.rs` | `GET /v1/list_accounts`. Picker rows; reads `.meta` sidecars only (no Hello). |
| `handlers/uak.rs` | `POST /v1/uak_{create,lookup,derive,delete}`. Phase A.3 storage proxy. `derive` + `lookup` (legacy A.3 path) update the presence cache via `note_presence_for` after a successful keystore op when `is_hello_gated()` is true. |
| `handlers/setup.rs` | `POST /v1/setup_device_full`, `POST /v1/device_challenge_full`. Phase A.4 enrollment + challenge. Returns `502 TPM_REQUIRED` on TPM-less hosts. Both handlers also call `note_presence_for` after a successful keystore op (TpmKeyStore fires Hello implicitly). |
| `handlers/enroll.rs` · `handlers/authenticate.rs` | Legacy POC groundwork; kept for back-compat tests. Not on the live sign-in path. |

---

## Trait boundaries

The agent isolates its three side-effecting subsystems behind traits so they can be mocked in tests and swapped without touching call sites.

### `KeyStore` (`storage.rs`)

```rust
pub trait KeyStore: Send + Sync {
    // Phase 6 — legacy Ed25519 path (DPAPI).
    fn generate_and_store(&self, email: &str) -> Result<VerifyingKey, StoreError>;
    fn load(&self, email: &str) -> Result<SigningKey, StoreError>;
    fn exists(&self, email: &str) -> bool;

    // Phase A — full ZKA device records (UAK, peer pub, combinedprs, +A.4 fields).
    fn save_device_record(&self, config_id: &str, email: &str, record: &DeviceRecord)
        -> Result<(), StoreError>;
    fn load_device_record(&self, config_id: &str, email: &str)
        -> Result<DeviceRecord, StoreError>;
    fn delete_device_record(&self, config_id: &str, email: &str)
        -> Result<(), StoreError>;

    // Phase A.3.1 — read the (keyset, hindex, sk2) replay tuple without firing Hello.
    fn read_replay_tuple(&self, config_id: &str, email: &str)
        -> Option<(String, String, String)>;

    // Picker hydration (no Hello — reads .meta sidecar only).
    fn list_accounts(&self) -> Result<Vec<AccountSummary>, StoreError>;

    // True when load/save themselves require Hello (TpmKeyStore). Handlers
    // use this to skip a redundant explicit verify_user_presence call.
    fn is_hello_gated(&self) -> bool { false }

    // Phase A.4 — delete a TPM-resident UAK by NCrypt key name. Idempotent.
    fn delete_tpm_key(&self, _name: &str) -> Result<(), StoreError> { Ok(()) }

    // Phase A.4 hardening — bump last_used_at_ms on a successful sign-in
    // so the tray + dashboard render "X ago" timestamps. Optional
    // tpm_key_handle_name lets the caller backfill the .meta sidecar field
    // for records enrolled before that field landed (PR #15+).
    fn touch_last_used(
        &self, _config_id: &str, _email: &str, _now_ms: i64,
        _tpm_key_handle_name: Option<&str>,
    ) -> Result<(), StoreError> { Ok(()) }
}
```

**Implementations.** `TpmKeyStore` is the default on TPM-equipped Windows (`is_hello_gated() = true`; load/save derive an AES wrap key via `KeyCredentialManager` which fires Hello). `DpapiKeyStore` is the fallback on Windows installs without `KeyCredentialManager` — uses `CryptProtectData` (user scope, no entropy); not Hello-gated, callers must explicitly verify presence. `main.rs` chooses at startup based on `tpm::is_supported_blocking()`.

### `IdpClient` (`idp_client.rs`)

```rust
#[async_trait]
pub trait IdpClient: Send + Sync {
    async fn register_device(&self, req: &RegisterDeviceRequest<'_>)
        -> Result<RegisterDeviceResponse, IdpError>;
    async fn verify_assertion(&self, req: &VerifyAssertionRequest<'_>)
        -> Result<VerifyAssertionResponse, IdpError>;
}
```

`HawcxIdpClient` posts to `<base_url>/v1/devices/register` and similar with `X-Config-Id: <configId>`. 5s connect / 10s total timeout, no retries. `MockIdpClient` (`idp_client::testing`) captures requests for assertion in handler unit tests.

> **Note.** The active sign-in path (Phase A.4) does **not** flow through `IdpClient`. The browser SDK talks to the Hawcx IDP directly with `X-Config-Id`; the agent's role is the local crypto + UAK + presence gate. `IdpClient` is wired for the legacy `/v1/enroll` and `/v1/authenticate` handlers and Phase-A groundwork.

### `NCryptBackend` (`ncrypt/mod.rs`)

```rust
pub trait NCryptBackend: Send + Sync {
    fn create_or_open_uak(&self, name: &str) -> Result<UakHandle, NCryptError>;
    fn open_uak(&self, name: &str) -> Result<UakHandle, NCryptError>;
    fn secret_agreement(&self, uak: &UakHandle, peer_public_sec1: &[u8])
        -> Result<SecretHandle, NCryptError>;
    fn derive_hkdf(&self, secret: &SecretHandle, salt: &[u8], info: &[u8])
        -> Result<Zeroizing<[u8; 32]>, NCryptError>;
    fn delete_uak(&self, name: &str) -> Result<(), NCryptError>;
    fn ephemeral_public_for_secret_agreement(&self)
        -> Result<(EphemeralSecret, [u8; 65]), NCryptError>;
}
```

`RealBackend` (Windows-only) talks to `MS_PLATFORM_CRYPTO_PROVIDER` directly via Win32 NCrypt FFI. The shared secret `SS` never leaves the TPM in scalar form — `secret_agreement` returns an opaque `SecretHandle` and `derive_hkdf` runs `KDF_HKDF` via NCrypt, returning only the 32-byte HKDF output. `MockBackend` is in-memory P-256 for tests.

---

## State plumbing

```rust
// state.rs — handlers extract this via axum's State extractor.
#[derive(Clone)]
pub struct AppState {
    pub config:     Arc<Config>,
    pub idp:        Arc<dyn IdpClient>,
    pub key_store:  Arc<dyn KeyStore>,
    pub app_handle: Arc<OnceLock<tauri::AppHandle>>,  // set in Tauri setup
}
```

Cloning is cheap — every field is `Arc`. `app_handle` starts empty and is populated during Tauri's `setup` callback so the axum tasks (which start before that) can later emit `device-enrolled` events to refresh the tray.

---

## Sign-in flow (Phase A.4)

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant W as sdk-wrapper
    participant A as Agent (axum)
    participant K as TpmKeyStore
    participant H as Windows Hello
    participant T as TPM (NCrypt)
    participant I as Hawcx IDP

    B->>W: presence.gate(reason)
    W->>A: POST /v1/presence_check
    A->>H: UserConsentVerifier
    H-->>A: Verified
    A-->>W: outcome:"verified"
    A->>A: biometric cache (config_id|email, now)

    B->>I: select_method, enter_code (OTP if first time)
    B->>A: POST /v1/device_challenge_full {challenge, combinedsalt, ...}
    A->>K: load_device_record(config_id, email)
    K->>H: KeyCredentialManager.RequestSignAsync<br/>(deterministic msg)
    H-->>K: signature → HKDF → AES wrap key
    K-->>A: DeviceRecord (incl. tpm_key_handle_name)
    A->>A: biometric::note_presence_for (implicit-Hello refresh)
    A->>T: secret_agreement(UAK, peer_pub) → opaque SS handle
    A->>T: derive_hkdf → NCryptDeriveKey(TRUNCATE) → 32-byte SS
    A->>A: HKDF-SHA256 in Rust → sk0, sk2, hds, ss_tag<br/>(SS Zeroized after expand; not returned to SDK)
    A->>A: 2-of-2 XOR split: d_seed = d_client ⊕ d_server
    A->>A: Ed25519 sign(challenge ‖ domain)
    A-->>B: {signature, mapp}
    B->>I: submit_signature
    I-->>B: {status:"completed", authCode}
```

**Protocol invariants** (enforced by `zka_a4` + `Hawcx_v1_Windows_Agent_Profile.md`):

- The TPM never exports the UAK private scalar (created with `NCRYPT_EXPORT_POLICY_PROPERTY = 0`).
- The `SS` shared-secret bytes **do** enter agent memory in the A.4 path (the platform provider's `BCRYPT_KDF_HKDF` doesn't work — see [TECHNICAL-DESIGN.md → Known deviation](TECHNICAL-DESIGN.md#known-deviation--hkdf-runs-in-agent-memory)). SS is `Zeroize`d after the HKDF expand and is not returned over the loopback API. In the legacy A.3.1 path, SS is computed in Rust via X25519 and *is* returned to the SDK as `ss_bits`.
- `d_seed` is reconstructed in agent memory only for the duration of the Ed25519 signature; zeroized via `Zeroizing` on drop.
- `combinedprs` (the wrapped Ed25519 seed half) lives only inside the wrapped `DeviceRecord`; the IDP holds `d_server` (the other half) for the session.

---

## HTTP surface

All endpoints live on `https://127.0.0.1:4443`. CORS is pinned to `http://localhost:3000` and `http://127.0.0.1:3000` (`server.rs::ALLOWED_ORIGINS`). `X-Config-Id` is the IDP auth header.

| Method | Path | Phase | Purpose |
|---|---|---|---|
| `GET` | `/v1/health` | — | Liveness + capabilities. Includes `bind`, `preconditions{}`, `tpm_available`. Shared `build_response` with `dashboard_health` IPC. |
| `POST` | `/v1/presence_check` | — | Fire Hello; record in presence cache. |
| `GET` | `/v1/list_accounts` | A.5 | Picker rows from `.meta` sidecars (no Hello). |
| `POST` | `/v1/uak_create`, `/v1/uak_lookup`, `/v1/uak_derive`, `/v1/uak_delete` | A.3 | CryptoStorage proxy for the SDK fork. |
| `POST` | `/v1/setup_device_full` | A.4 | Full Rust enrollment with TPM-resident UAK. `502 TPM_REQUIRED` on TPM-less hosts. |
| `POST` | `/v1/device_challenge_full` | A.4 | Full Rust challenge response. Returns `412 UAK_LOST` if the persistent NCrypt key is gone (image-restore recovery). |
| `POST` | `/v1/enroll`, `/v1/authenticate` | legacy | POC groundwork. Kept for back-compat tests. |

---

## IPC surface (dashboard)

11 Tauri IPC commands, all in `dashboard.rs`. Two-layer authentication:

1. **Capability ACL** — `agent/src-tauri/capabilities/dashboard.json` pins these commands to the `"dashboard"` window label.
2. **Per-call guard** — every command starts with `if window.label() != "dashboard" { return Err(...) }` (belt-and-suspenders against ACL misconfiguration).

| Command | Returns / does |
|---|---|
| `dashboard_health` | `HealthResponse` (same as `GET /v1/health`). |
| `dashboard_list_accounts` | `Vec<AccountSummary>` for the Accounts tab. |
| `dashboard_log_tail` | Last N lines of `agent.log`, with optional level filter + search. |
| `dashboard_log_dir` | Resolved log directory (server-side path expansion). |
| `dashboard_diagnostics_bundle` | Redacted text bundle (matches the tray's "Copy diagnostics"). |
| `dashboard_copy_to_clipboard` | Writes a string via `arboard`. |
| `dashboard_open_path` | Opens a path in the default OS handler via `tauri-plugin-opener`. |
| `dashboard_forget_account` | Calls `KeyStore::delete_device_record` + `delete_tpm_key`. |
| `dashboard_lock_now` | Clears presence cache + wrap-key cache. |
| `dashboard_lock_and_hide` | `lock_now` + hide window (idle auto-lock target). |
| `dashboard_probe_lan_reach` | Static "loopback only" proof for §7.4. |
| `dashboard_probe_meta_sidecar` | Returns `.meta` sidecar with replay-tuple fields truncated for visibility. |

None of these expose key bytes, decrypted material, or signatures. Spec §4.10.

---

## Error mapping

`error::AgentError` → HTTP status:

| Variant | Status | Code | Trigger |
|---|---|---|---|
| `BadRequest(_)` | 400 | `BAD_REQUEST` | Missing/invalid email, unparseable challenge, etc. |
| `HelloDeclined` | 401 | `HELLO_DECLINED` | User cancelled the Hello prompt |
| `HelloUnavailable(_)` | 401 | `HELLO_UNAVAILABLE` | Hello not configured / hardware absent / disabled by policy |
| `DeviceNotRegistered` | 404 | `DEVICE_NOT_REGISTERED` | KeyStore lookup miss in `/v1/authenticate` |
| `UakLost` | 412 | `UAK_LOST` | The persistent NCrypt UAK disappeared (image-restore, KSP reset). Triggers re-enroll on the SDK side. |
| `IdpRejected(_)` | 502 | `IDP_REJECTED` | Hawcx IDP returned non-2xx or transport error |
| `TpmRequired` | 502 | `TPM_REQUIRED` | Phase A.4 path requested but `RealBackend::new()` failed at startup |
| `Internal(_)` | 500 | `INTERNAL` | Bug; should not be reachable in normal operation |

`AgentError::IntoResponse` writes a `tracing::warn!` line with the variant string for every error response — safe because each variant is constructed only from non-sensitive fields.

---

## Logging discipline

`init_tracing` layers a stdout subscriber and a non-blocking file appender (`tracing-appender`) writing to `%LOCALAPPDATA%\Hawcx\agent\logs\agent.log`. The appender's `WorkerGuard` is parked in a static `OnceLock<WorkerGuard>` so writes survive process exit. Level filter from `HAWCX_AGENT_LOG_LEVEL`.

Module-level rule (enforced by code review and asserted by `diagnostics_bundle_redacts_emails_and_does_not_leak_secrets` test):

- **Safe to log:** email addresses, `config_id`, correlation IDs, HTTP status codes, error variant names, IDP request URLs (path only).
- **Never log:** private key bytes (raw, DPAPI-decrypted, or NCrypt-derived), signature bytes, full challenges, project API keys, decrypted `combinedprs`.
- **Diagnostics bundle:** emails are SHA-256-truncated to 12 hex chars; `config_id` truncated to first 8.

---

## Spec section → code map

| Spec § | Subject | Code |
|---|---|---|
| §3.1 | Components | this doc + `README.md` repo layout |
| §3.2 | Returning user happy path | `handlers/setup.rs::challenge_handler` (A.4) |
| §3.3 | First-run enrollment | `handlers/setup.rs::setup_handler` (A.4) |
| §4.2 | Tauri config + deps | `agent/src-tauri/{tauri.conf.json,Cargo.toml}` |
| §4.3 | Tray behavior | `main.rs::build_tray` + `tray_icon.rs` |
| §4.4.1 | Bind address + TLS | `server.rs::run` + `tls.rs` |
| §4.4.2 | CORS | `server.rs::build_cors_layer` |
| §4.4.3 | HTTP endpoints | `handlers/{health,presence,list_accounts,uak,setup,enroll,authenticate}.rs` |
| §4.5 | Biometric integration | `biometric.rs` |
| §4.6 | Cryptography | `crypto.rs` (Ed25519) + `zka.rs` (A.3.1) + `zka_a4.rs` (A.4) + `ncrypt/` (TPM FFI) + `tpm.rs` (wrap key) |
| §4.7 | Local storage + DPAPI | `storage.rs` |
| §4.8 | IDP client | `idp_client.rs` + `wire.rs` |
| §4.9 | Configuration | `config.rs` |
| §4.10 | Logging | `main.rs::init_tracing` + log discipline above |
| §5 | SDK wrapper | `sdk-wrapper/src/{index,agent-client,crypto-storage,types}.ts` |
| §6 | Demo app | `demo-app/{server.js,login.js,vendor/hawcx-core}` |
| §11 | Phase A.3 — agent as canonical UAK store | shipped 2026-05-01 (PRs #1–#3) |
| §11.5 | Replay-tuple `.meta` sidecar audit | `storage.rs::read_replay_tuple` |
| §12 | Algorithm constants | `handlers/health.rs::Profile` (mirrors the spec table) |
| (PR #15) | Hello-gated dashboard window | `dashboard.rs` + `agent/ui/dashboard/` |

---

## Where this doc was honest about being out of date

This file was rewritten 2026-05-04 after a four-phase backlog. The previous version described the Phase 6 POC, called Phase A "tomorrow," and listed an obsolete `KeyStore` trait. If you find a section here that still doesn't match `git log --oneline agent/src-tauri/src/`, it has drifted again — flag it, or open a PR. Doc-discipline is in [CLAUDE.md](../CLAUDE.md).
