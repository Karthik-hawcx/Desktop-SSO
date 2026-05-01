# Architecture

One-page architecture for the Hawcx Desktop Agent POC. For the full spec see [hawcx-desktop-agent-poc-spec.md](../hawcx-desktop-agent-poc-spec.md).

## Today (Option B): presence-gate alongside `@hawcx/core`

```
┌─────────────────────────────────────────────────────────────┐
│  Demo Web App (Chrome, http://localhost:3000)               │
│  - HawcxDesktopPresence.gate(reason) → Hello pre-gate       │
│  - createHawcxAuth({configId, apiBase}) drives state machine│
│  - On completed: POST /api/exchange (PKCE)                  │
└─────────┬─────────────────────────────────────────┬─────────┘
          │ loopback HTTPS                          │ wire (X-Config-Id)
          ▼                                         ▼
┌─────────────────────────────────┐  ┌──────────────────────────────────┐
│  Hawcx Desktop Agent (Rust)     │  │  Hawcx IDP                       │
│  127.0.0.1:4443                 │  │  https://<tenant>.hawcx.com      │
│  - GET  /v1/health              │  │  - /v1/...   (state machine)     │
│  - POST /v1/presence_check 🟢   │  │  - /oauth2/token  (code exchange)│
│  - POST /v1/enroll        ⚪    │  │  - /keys          (JWKS)         │
│  - POST /v1/authenticate  ⚪    │  └──────────────────────────────────┘
└─────────────────────────────────┘                  ▲
          🟢 used in Option B                       │
          ⚪ groundwork for Phase A                  │
                                                    │ /api/exchange (server)
                              ┌─────────────────────┴──────────────────┐
                              │  Demo Express server                   │
                              │  HawcxOAuth.exchangeCode → claims      │
                              └────────────────────────────────────────┘
```

## Tomorrow (Phase A): full Rust replacement of the device-challenge handler

```
@hawcx/core's state-machine emits a `device_challenge` step. Today the SDK
handles this in-browser with WebCrypto + IndexedDB. In Phase A, the
sdk-wrapper intercepts it and routes to a new agent endpoint that does the
full ZKA in Rust:

    SDK state-machine
       │
       ├─ select_method, enter_code → handled in browser as today
       └─ device_challenge ─────► sdk-wrapper detects agent
                                  │
                                  ▼
                        Rust agent: DH + HKDF + AES-GCM-256 + Ed25519 sign
                                  │  (Tiers 1+2+3, all DPAPI-protected)
                                  ▼
                        Returns submit_signature action body to SDK,
                        which posts it transparently to the IDP.
```

## Trait boundaries

The agent isolates two side-effecting subsystems behind traits so they can be mocked in tests and swapped in v2:

### `KeyStore` (storage.rs)

```rust
pub trait KeyStore: Send + Sync {
    fn generate_and_store(&self, email: &str) -> Result<VerifyingKey, StoreError>;
    fn load(&self, email: &str) -> Result<SigningKey, StoreError>;
    fn exists(&self, email: &str) -> bool;
}
```

POC implementation: `DpapiKeyStore` — Ed25519 secret keys wrapped with `CryptProtectData` (user scope, no entropy), persisted at `%APPDATA%\Hawcx\agent\keys\{sha256_hex(email)}.key`.

v2 drop-in: `TpmKeyStore` will implement the same trait against the platform TPM via `windows::Win32::Security::Credentials::*`. No call sites change.

### `IdpClient` (idp_client.rs)

```rust
#[async_trait]
pub trait IdpClient: Send + Sync {
    async fn register_device(&self, req: &RegisterDeviceRequest<'_>)
        -> Result<RegisterDeviceResponse, IdpError>;
    async fn verify_assertion(&self, req: &VerifyAssertionRequest<'_>)
        -> Result<VerifyAssertionResponse, IdpError>;
}
```

Production implementation: `HawcxIdpClient` — `reqwest` + rustls, 5s connect / 10s total timeouts, no retries. Sends `X-Hawcx-Project-Key` header (final convention §7-pending).

Test implementation: `idp_client::testing::MockIdpClient` — captures requests for assertion in handler unit tests without spinning up wiremock.

## State plumbing

```rust
// state.rs — handlers extract this via axum's State extractor.
#[derive(Clone)]
pub struct AppState {
    pub config:    Arc<Config>,
    pub idp:       Arc<dyn IdpClient>,
    pub key_store: Arc<dyn KeyStore>,
}
```

Cloning is cheap — every field is an `Arc`. `main.rs` constructs the state once at startup and passes it to `server::run`.

## Spec section → code map

| Spec § | Subject | Code |
|---|---|---|
| §3.1 | Components | this doc + repo layout in [README.md](README.md) |
| §3.2 | Returning user happy path | `handlers/authenticate.rs` |
| §3.3 | First-run enrollment | `handlers/enroll.rs` |
| §4.2 | Tauri config + deps | `agent/src-tauri/tauri.conf.json` + `Cargo.toml` |
| §4.3 | Tray behavior | `main.rs::build_tray` |
| §4.4.1 | Bind address + TLS | `server.rs::run` + `tls.rs` |
| §4.4.2 | CORS | `server.rs::build_cors_layer` |
| §4.4.3 | Endpoints | `handlers/{health,enroll,authenticate}.rs` |
| §4.5 | Biometric integration | `biometric.rs` |
| §4.6 | Cryptography | `crypto.rs` |
| §4.7 | Local storage + DPAPI | `storage.rs` |
| §4.8 | IDP client | `idp_client.rs` + `wire.rs` |
| §4.9 | Configuration | `config.rs` |
| §4.10 | Logging | `main.rs::init_tracing` + log discipline in handlers |
| §5 | SDK wrapper | `sdk-wrapper/src/{index,agent-client,types}.ts` |
| §6 | Demo app | `demo-app/{server.js,login.js}` |
| §7 | Open questions | `wire.rs` (header + structs) + TODO comments in `sdk-wrapper/src/index.ts` |

## Error mapping

`error::AgentError` → HTTP status (per spec §4.4.3):

| Variant | Status | Code | Trigger |
|---|---|---|---|
| `DeviceNotRegistered` | 404 | `DEVICE_NOT_REGISTERED` | KeyStore lookup miss in /v1/authenticate |
| `HelloDeclined` | 401 | `HELLO_DECLINED` | User cancelled the Hello prompt |
| `HelloUnavailable(_)` | 401 | `HELLO_UNAVAILABLE` | Hello not configured / hardware absent / disabled by policy |
| `BadRequest(_)` | 400 | `BAD_REQUEST` | Missing/invalid email, unparseable challenge, etc. |
| `IdpRejected(_)` | 502 | `IDP_REJECTED` | Hawcx IDP returned non-2xx or transport error |
| `Internal(_)` | 500 | `INTERNAL` | Bug; should not be reachable in normal operation |

## Logging discipline

`main.rs::init_tracing` configures `tracing-subscriber` with `EnvFilter` from `HAWCX_AGENT_LOG_LEVEL`. Module-level rule (enforced by code review):

- **Safe to log:** email addresses, correlation IDs, HTTP status codes, error variant names, IDP request URLs (path only, no auth headers).
- **Never log:** private key bytes (raw or DPAPI-decrypted), signature bytes, full challenges, project API keys.

`error::AgentError::IntoResponse` writes a `tracing::warn!` line with the variant string for every error response — this is safe because each variant is constructed only from non-sensitive fields.
