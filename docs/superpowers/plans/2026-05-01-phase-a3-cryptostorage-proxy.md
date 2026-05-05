# Phase A.3 — `CryptoStorage` proxy implementation plan

_Author: Selva Kumaraswamy, CTO_

**Status: ✅ Complete.** Shipped via PRs #1, #2, #3 (dark merge → toggle flip → cleanup). Inline checkboxes were not ticked during implementation; the merged commits on `main` are authoritative. Subsequent A.3.1 (full byte-exact) and A.4 (TPM-resident UAK) supersede the toggle/legacy paths described in the later tasks here — read this plan for historical context only.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Spec:** [`docs/superpowers/specs/2026-05-01-phase-a3-cryptostorage-proxy-design.md`](../specs/2026-05-01-phase-a3-cryptostorage-proxy-design.md) (commit `5904c5b` on `main`)

**Goal:** Make the agent the canonical UAK store: SDK's `CryptoStorage` proxies UAK reads/writes/derive operations to the agent over loopback HTTPS; UAK private bytes never live in IndexedDB when the agent is reachable.

**Architecture:** Hybrid byte-exact — SDK keeps doing JWK serialization, hindex transcript building, and AES-GCM seal/open of the keyset. Agent owns the UAK private bytes and one composite operation (X25519 ECDH + HKDF → return sk0+sk2+ss_bits). Four new agent endpoints: `uak_create` / `uak_lookup` / `uak_derive` / `uak_delete`. SDK uses graceful fallback to original IndexedDB `CryptoStorage` when the agent is unreachable. PR 1 ships dark — toggle stays off in `main` until live test green.

**Tech stack:** Rust 1.81+ (axum, tokio, x25519-dalek, ed25519-dalek, hkdf, aes-gcm, sha2, serde_json), TypeScript 5+ (sdk-wrapper), JavaScript ESM (vendored `@hawcx/core`), Tauri 2.

---

## File structure

**Agent (Rust):**
- `agent/src-tauri/src/zka.rs` — extract reusable `derive_sk0_sk2` helper from existing inline ECDH+HKDF blocks; add JWK encode/decode helpers
- `agent/src-tauri/src/handlers/uak.rs` — **new file**, four handlers + integration tests
- `agent/src-tauri/src/handlers/mod.rs` — register new module
- `agent/src-tauri/src/server.rs` — register four new routes
- `agent/src-tauri/src/handlers/health.rs` — advertise four new methods
- `agent/src-tauri/tests/fixtures/uak_derive_reference.json` — **new file**, JSON fixture with WebCrypto-computed expected outputs for byte-equality test

**SDK fork (vendored, JavaScript ESM):**
- `demo-app/vendor/hawcx-core/crypto/crypto-storage.js` — add `RemoteCryptoStorage` class + `createCryptoStorage` factory
- `demo-app/vendor/hawcx-core/internal/device-handler.js` — gate `saveUakKeyPair` and atomicity-cleanup branch on `cryptoStorage.isRemote`
- `demo-app/vendor/hawcx-core/infrastructure/crypto/native-web-crypto-service.js` — branch UAK keygen for remote storage
- `demo-app/vendor/hawcx-core/crypto/zkp.js` — branch deriveBits/deriveHKDFKey calls for remote storage

**SDK wrapper (TypeScript):**
- `sdk-wrapper/src/crypto-storage.ts` — **new file**, `AgentCryptoStorage` class
- `sdk-wrapper/src/index.ts` — re-export

**Demo:**
- `demo-app/login.js` — wire `AgentCryptoStorage` into `createHawcxAuth({...})`; toggle-off default

**Test fixtures (Node-side reference):**
- `agent/src-tauri/tests/fixtures/generate_reference.mjs` — **new file**, one-shot Node script that produces `uak_derive_reference.json` via WebCrypto

---

## Branch strategy

All work happens on a feature branch `feat/phase-a3-cryptostorage-proxy`. Final task pushes the branch and opens a PR against `main` for dark-merge.

---

## Task 0: Set up feature branch

**Files:** repository root

- [ ] **Step 1: Create and switch to feature branch**

```bash
git checkout -b feat/phase-a3-cryptostorage-proxy
```

Expected: switched to new branch tracking nothing yet.

- [ ] **Step 2: Verify clean working tree**

```bash
git status
```

Expected: `On branch feat/phase-a3-cryptostorage-proxy. nothing to commit, working tree clean.`

---

## Task 1: Extract `derive_sk0_sk2` helper in zka.rs

The X25519 ECDH + HKDF blocks for sk0 and sk2 currently live inline inside `setup_device` (lines 124–147) and partially inside `handle_device_challenge` (lines 234–245). Extract into a reusable public function so the new `handlers/uak.rs::derive_handler` can call it without duplication.

**Files:**
- Modify: `agent/src-tauri/src/zka.rs`
- No new files

- [ ] **Step 1: Write the failing test**

Add at the bottom of the existing `#[cfg(test)] mod tests { ... }` block in `agent/src-tauri/src/zka.rs`:

```rust
    #[test]
    fn derive_sk0_sk2_deterministic_for_fixed_inputs() {
        // Fixed test vectors so the byte-equality contract is enforced.
        let uak_private: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let peer_public: [u8; 32] = [
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4,
            0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14,
            0x6f, 0x88, 0x2b, 0x4f,
        ];
        let salt0 = [0x00; 32];
        let salt1 = [0x01; 32];

        let (sk0_a, sk2_a, ss_a) =
            super::derive_sk0_sk2(&uak_private, &peer_public, &salt0, &salt1).expect("derive");
        let (sk0_b, sk2_b, ss_b) =
            super::derive_sk0_sk2(&uak_private, &peer_public, &salt0, &salt1).expect("derive");
        assert_eq!(sk0_a, sk0_b);
        assert_eq!(sk2_a, sk2_b);
        assert_eq!(ss_a, ss_b);
        assert_eq!(sk0_a.len(), 32);
        assert_eq!(sk2_a.len(), 32);
        assert_eq!(ss_a.len(), 32);
    }
```

- [ ] **Step 2: Run test to verify it fails**

```bash
cd agent/src-tauri && cargo test zka::tests::derive_sk0_sk2_deterministic_for_fixed_inputs 2>&1 | tail -10
```

Expected: compile error `function or associated item 'derive_sk0_sk2' not found in 'zka'`.

- [ ] **Step 3: Add the helper as a public function in `agent/src-tauri/src/zka.rs`**

Insert after the existing `pub fn handle_device_challenge` block (around line 285, before the `// Crypto helpers` comment):

```rust
/// Derive (sk0, sk2, ss_bits) from a UAK X25519 private key and a peer
/// X25519 public key. Used by both `setup_device` (during initial DH) and
/// the new `/v1/uak_derive` endpoint introduced in Phase A.3.
///
/// The HKDF info strings (`Symmetrickey0`, `Symmetrickey2`) and the salt
/// inputs MUST match the SDK's WebCrypto-side derivation exactly — the
/// IDP-recognized hindex algorithm depends on byte-for-byte equality.
pub fn derive_sk0_sk2(
    uak_private: &[u8; 32],
    peer_public: &[u8; 32],
    salt0: &[u8],
    salt1: &[u8],
) -> Result<([u8; 32], [u8; 32], [u8; 32]), ZkaError> {
    let uak_secret = X25519Secret::from(*uak_private);
    let peer = X25519Public::from(*peer_public);
    let ss = uak_secret.diffie_hellman(&peer);
    let ss_bytes = ss.to_bytes();

    let sk0 = hkdf_expand(&ss_bytes, salt0, INFO_SYMMETRICKEY0)?;
    let sk2 = hkdf_expand(&ss_bytes, salt1, b"Symmetrickey2")?;

    Ok((sk0, sk2, ss_bytes))
}
```

- [ ] **Step 4: Run test to verify it passes**

```bash
cd agent/src-tauri && cargo test zka::tests::derive_sk0_sk2_deterministic_for_fixed_inputs 2>&1 | tail -5
```

Expected: `test result: ok. 1 passed`.

- [ ] **Step 5: Run the full zka test suite to confirm no regression**

```bash
cd agent/src-tauri && cargo test zka:: 2>&1 | tail -10
```

Expected: all existing zka tests still pass (4 tests including the new one).

- [ ] **Step 6: Commit**

```bash
git add agent/src-tauri/src/zka.rs
git commit -m "feat(zka): extract derive_sk0_sk2 helper for Phase A.3 reuse"
```

---

## Task 2: Add X25519 JWK encode/decode helpers in zka.rs

The agent's `DeviceRecord` stores raw 32-byte X25519 public bytes. The new `uak_create` and `uak_lookup` handlers need to return JWK form. Add small helpers — these are pure encoding, no crypto.

**Files:**
- Modify: `agent/src-tauri/src/zka.rs`

- [ ] **Step 1: Write the failing tests**

Add at the bottom of `mod tests { ... }`:

```rust
    #[test]
    fn x25519_jwk_round_trip() {
        let raw: [u8; 32] = [42u8; 32];
        let jwk = super::x25519_public_to_jwk(&raw);
        assert_eq!(jwk.kty, "OKP");
        assert_eq!(jwk.crv, "X25519");
        let back = super::x25519_public_from_jwk(&jwk).expect("decode");
        assert_eq!(back, raw);
    }

    #[test]
    fn x25519_jwk_rejects_wrong_kty() {
        let bad = super::X25519Jwk {
            kty: "EC".into(),
            crv: "X25519".into(),
            x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        assert!(super::x25519_public_from_jwk(&bad).is_err());
    }

    #[test]
    fn x25519_jwk_rejects_wrong_crv() {
        let bad = super::X25519Jwk {
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        assert!(super::x25519_public_from_jwk(&bad).is_err());
    }
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
cd agent/src-tauri && cargo test zka::tests::x25519_jwk 2>&1 | tail -10
```

Expected: compile errors about `X25519Jwk`, `x25519_public_to_jwk`, `x25519_public_from_jwk` not found.

- [ ] **Step 3: Add JWK helpers in `agent/src-tauri/src/zka.rs`**

Add near the top of the file, after `pub const ALGORITHM_X25519` (line 53):

```rust
/// X25519 public key in JWK OKP form (RFC 8037).
/// `x` is base64url-no-padding-encoded 32-byte raw public key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X25519Jwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
}

pub fn x25519_public_to_jwk(raw: &[u8; 32]) -> X25519Jwk {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    X25519Jwk {
        kty: "OKP".into(),
        crv: "X25519".into(),
        x: URL_SAFE_NO_PAD.encode(raw),
    }
}

pub fn x25519_public_from_jwk(jwk: &X25519Jwk) -> Result<[u8; 32], ZkaError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    if jwk.kty != "OKP" {
        return Err(ZkaError::Invalid(format!(
            "expected JWK kty=OKP, got {}",
            jwk.kty
        )));
    }
    if jwk.crv != "X25519" {
        return Err(ZkaError::Invalid(format!(
            "expected JWK crv=X25519, got {}",
            jwk.crv
        )));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(&jwk.x)
        .map_err(|e| ZkaError::Invalid(format!("invalid base64url in JWK x field: {e}")))?;
    if bytes.len() != 32 {
        return Err(ZkaError::Invalid(format!(
            "JWK x field must decode to 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
cd agent/src-tauri && cargo test zka::tests::x25519_jwk 2>&1 | tail -10
```

Expected: 3 tests pass.

- [ ] **Step 5: Run full zka tests**

```bash
cd agent/src-tauri && cargo test zka:: 2>&1 | tail -5
```

Expected: 7 tests pass (4 existing + 3 new).

- [ ] **Step 6: Commit**

```bash
git add agent/src-tauri/src/zka.rs
git commit -m "feat(zka): add X25519 JWK encode/decode helpers"
```

---

## Task 3: Create `handlers/uak.rs` skeleton + register routes

Create the new module with empty handlers wired to routes. Register in `mod.rs`, `server.rs`, and `health.rs`. After this task the agent compiles with four new (no-op) endpoints; the next four tasks fill them in via TDD.

**Files:**
- Create: `agent/src-tauri/src/handlers/uak.rs`
- Modify: `agent/src-tauri/src/handlers/mod.rs`
- Modify: `agent/src-tauri/src/server.rs`
- Modify: `agent/src-tauri/src/handlers/health.rs`

- [ ] **Step 1: Create the skeleton handler module**

Write `agent/src-tauri/src/handlers/uak.rs`:

```rust
// Phase A.3 — UAK proxy endpoints. The SDK's CryptoStorage forwards UAK
// keypair lifecycle and X25519+HKDF derivation to the agent over loopback
// HTTPS. The UAK private bytes are persisted in DPAPI/TPM-wrapped storage
// and never returned to the SDK.
//
// Endpoints:
//   POST /v1/uak_create  — generate + persist; return public JWK
//   POST /v1/uak_lookup  — metadata only (does the record exist?)
//   POST /v1/uak_derive  — Hello-gated; X25519 ECDH + HKDF; return sk0+sk2+ss_bits
//   POST /v1/uak_delete  — remove record (no Hello — see spec §5.4)

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::error::AgentError;
use crate::state::AppState;
use crate::zka::X25519Jwk;

#[derive(Debug, Deserialize)]
pub struct CreateRequest {
    pub config_id: String,
    pub email: String,
    pub domain: String,
}

#[derive(Debug, Serialize)]
pub struct CreateResponse {
    pub public_jwk: X25519Jwk,
}

#[derive(Debug, Deserialize)]
pub struct LookupRequest {
    pub config_id: String,
    pub email: String,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum LookupResponse {
    Found {
        exists: bool,
        public_jwk: X25519Jwk,
    },
    NotFound {
        exists: bool,
    },
}

#[derive(Debug, Deserialize)]
pub struct DeriveRequest {
    pub config_id: String,
    pub email: String,
    pub peer_public_jwk: X25519Jwk,
    pub salt0: String,
    pub salt1: String,
}

#[derive(Debug, Serialize)]
pub struct DeriveResponse {
    pub sk0: String,
    pub sk2: String,
    pub ss_bits: String,
}

#[derive(Debug, Deserialize)]
pub struct DeleteRequest {
    pub config_id: String,
    pub email: String,
}

#[derive(Debug, Serialize)]
pub struct DeleteResponse {
    pub deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub async fn create_handler(
    State(_state): State<AppState>,
    Json(_req): Json<CreateRequest>,
) -> Result<Json<CreateResponse>, AgentError> {
    Err(AgentError::Internal("uak_create not implemented yet".into()))
}

pub async fn lookup_handler(
    State(_state): State<AppState>,
    Json(_req): Json<LookupRequest>,
) -> Result<Json<LookupResponse>, AgentError> {
    Err(AgentError::Internal("uak_lookup not implemented yet".into()))
}

pub async fn derive_handler(
    State(_state): State<AppState>,
    Json(_req): Json<DeriveRequest>,
) -> Result<Json<DeriveResponse>, AgentError> {
    Err(AgentError::Internal("uak_derive not implemented yet".into()))
}

pub async fn delete_handler(
    State(_state): State<AppState>,
    Json(_req): Json<DeleteRequest>,
) -> Result<Json<DeleteResponse>, AgentError> {
    Err(AgentError::Internal("uak_delete not implemented yet".into()))
}
```

- [ ] **Step 2: Register the module in `agent/src-tauri/src/handlers/mod.rs`**

Add `pub mod uak;` to the existing module list. The full file becomes:

```rust
// HTTP handlers for the localhost agent.
// Each module exposes an axum handler for a single endpoint.

pub mod authenticate;
pub mod enroll;
pub mod health;
pub mod list_accounts;
pub mod presence;
pub mod sdk_challenge;
pub mod sdk_setup;
pub mod uak;
```

- [ ] **Step 3: Register routes in `agent/src-tauri/src/server.rs`**

Find the `Router::new()` block (around line 45) and add four routes alongside the existing ones. After the existing `.route("/v1/list_accounts", ...)` line, insert:

```rust
        .route("/v1/uak_create", post(handlers::uak::create_handler))
        .route("/v1/uak_lookup", post(handlers::uak::lookup_handler))
        .route("/v1/uak_derive", post(handlers::uak::derive_handler))
        .route("/v1/uak_delete", post(handlers::uak::delete_handler))
```

- [ ] **Step 4: Update `agent/src-tauri/src/handlers/health.rs` `supported_methods`**

Replace the `vec![...]` block in `handler()` with:

```rust
        supported_methods: vec![
            "presence_check",
            "authenticate",
            "enroll",
            "sdk_setup_device",
            "sdk_device_challenge",
            "list_accounts",
            "uak_create",
            "uak_lookup",
            "uak_derive",
            "uak_delete",
        ],
```

- [ ] **Step 5: Verify everything compiles**

```bash
cd agent/src-tauri && cargo check 2>&1 | tail -5
```

Expected: `Finished` with no errors.

- [ ] **Step 6: Run all existing tests to confirm no regression**

```bash
cd agent/src-tauri && cargo test 2>&1 | tail -5
```

Expected: all tests pass (29 tests now — 26 existing + 3 from Task 2 + verify Task 1 still green).

- [ ] **Step 7: Commit**

```bash
git add agent/src-tauri/src/handlers/uak.rs agent/src-tauri/src/handlers/mod.rs agent/src-tauri/src/handlers/health.rs agent/src-tauri/src/server.rs
git commit -m "feat(uak): scaffold Phase A.3 handlers and routes (stubs return 500)"
```

---

## Task 4: Implement `uak_create` handler (TDD)

Generate a fresh X25519 keypair, persist via `KeyStore::save_device_record`, fire the existing `device-enrolled` Tauri event, return the public JWK. The agent's `DeviceRecord` stores `uak_secret` (X25519 private) + `uak_public` (X25519 public) + a sibling Ed25519 keypair already; we'll only populate the X25519 fields and leave the Ed25519 fields zeroed for now (the SDK still owns the Ed25519 signing key — see spec §3 "Agent record ↔ UAK" decision).

**Files:**
- Modify: `agent/src-tauri/src/handlers/uak.rs`

- [ ] **Step 1: Inspect the existing `DeviceRecord` shape**

```bash
grep -nA 15 "^pub struct DeviceRecord" agent/src-tauri/src/zka.rs
```

Read what fields exist. The handler will build a `DeviceRecord` with the X25519 fields populated and Ed25519/AES-GCM fields zero-initialized (since the SDK owns those). If the existing struct doesn't allow that without breaking `handle_device_challenge` callers, we'll need a follow-up to make Ed25519 fields optional. **Document any blocker discovered here as a Task 4b before proceeding.**

- [ ] **Step 2: Write the failing test**

Add at the bottom of `agent/src-tauri/src/handlers/uak.rs` inside a new `#[cfg(test)] mod tests { ... }` block:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::idp_client::MockIdpClient;
    use crate::storage::DpapiKeyStore;
    use std::sync::Arc;

    fn test_state() -> (AppState, tempfile::TempDir) {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let key_store: Arc<dyn crate::storage::KeyStore> =
            Arc::new(DpapiKeyStore::at_dir(tmp.path().to_path_buf()).expect("store"));
        let mock = Arc::new(MockIdpClient::ok("auth-code", "device-1"));
        let cfg = Arc::new(Config {
            base_url: url::Url::parse("https://test.example/").unwrap(),
            config_id: "test-config-id".into(),
            agent_port: 4443,
        });
        (
            AppState {
                config: cfg,
                idp: mock,
                key_store,
                app_handle: Arc::new(std::sync::OnceLock::new()),
            },
            tmp,
        )
    }

    #[tokio::test]
    async fn create_persists_and_returns_jwk() {
        let (state, _tmp) = test_state();
        let req = CreateRequest {
            config_id: "tenant-A".into(),
            email: "alice@example.com".into(),
            domain: "example.com".into(),
        };
        let resp = create_handler(State(state.clone()), Json(req))
            .await
            .expect("create succeeds");
        // JWK must round-trip back to 32 raw bytes.
        let raw = crate::zka::x25519_public_from_jwk(&resp.0.public_jwk).expect("decode");
        assert_eq!(raw.len(), 32);
        // A subsequent load_device_record must succeed.
        let _record = state
            .key_store
            .load_device_record("tenant-A", "alice@example.com")
            .expect("record persisted");
    }
}
```

- [ ] **Step 3: Run the test to verify it fails**

```bash
cd agent/src-tauri && cargo test handlers::uak::tests::create_persists_and_returns_jwk 2>&1 | tail -10
```

Expected: FAIL with "uak_create not implemented yet" (the stub returns Internal error).

- [ ] **Step 4: Implement `create_handler`**

Replace the body of `create_handler` in `agent/src-tauri/src/handlers/uak.rs` with:

```rust
use rand::rngs::OsRng;
use tauri::Emitter;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

use crate::zka::{x25519_public_to_jwk, DeviceRecord, ALGORITHM_X25519};

pub async fn create_handler(
    State(state): State<AppState>,
    Json(req): Json<CreateRequest>,
) -> Result<Json<CreateResponse>, AgentError> {
    if req.email.trim().is_empty() {
        return Err(AgentError::BadRequest("email is required".into()));
    }
    if req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest("config_id is required".into()));
    }

    tracing::info!(
        email = %req.email,
        config_id = %req.config_id,
        "Creating UAK record"
    );

    // Generate a fresh X25519 keypair. Ed25519 fields stay zero — the SDK
    // owns signing-key derivation (see spec §3 "Agent record ↔ UAK").
    let uak_secret = X25519Secret::random_from_rng(OsRng);
    let uak_public = X25519Public::from(&uak_secret);
    let public_bytes = uak_public.to_bytes();

    let record = DeviceRecord {
        config_id: req.config_id.clone(),
        email: req.email.clone(),
        algorithm_type: ALGORITHM_X25519.into(),
        uak_secret: uak_secret.to_bytes(),
        peer_public: [0u8; 32],
        combinedprs: Vec::new(),
        iv0: [0u8; 12],
        domain: req.domain.clone(),
        enrolled_at_ms: chrono_now_ms(),
        expires_at_ms: 0,
    };

    state
        .key_store
        .save_device_record(&req.config_id, &req.email, &record)
        .map_err(|e| AgentError::Internal(format!("uak persist failed: {e}")))?;

    if let Some(handle) = state.app_handle.get() {
        if let Err(e) = handle.emit("device-enrolled", ()) {
            tracing::warn!(error = %e, "Failed to emit device-enrolled event");
        }
    }

    Ok(Json(CreateResponse {
        public_jwk: x25519_public_to_jwk(&public_bytes),
    }))
}

fn chrono_now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
```

If the `DeviceRecord` struct doesn't allow zero-initialized Ed25519/AES-GCM fields (e.g., it has a non-Optional Vec that must be non-empty), task 4 stops here and the implementer adds a follow-up making those fields `Option<…>` before continuing. The spec explicitly notes a future `UakRecord` rename — this is the right time if the change is intrusive.

- [ ] **Step 5: Run the test**

```bash
cd agent/src-tauri && cargo test handlers::uak::tests::create_persists_and_returns_jwk 2>&1 | tail -10
```

Expected: PASS.

- [ ] **Step 6: Run all tests to confirm no regression**

```bash
cd agent/src-tauri && cargo test 2>&1 | tail -5
```

Expected: all tests pass.

- [ ] **Step 7: Commit**

```bash
git add agent/src-tauri/src/handlers/uak.rs
git commit -m "feat(uak): implement uak_create handler"
```

---

## Task 5: Implement `uak_lookup` handler (TDD)

Read-only check whether a UAK record exists. No Hello prompt — mirrors `list_accounts` privacy posture.

**Files:**
- Modify: `agent/src-tauri/src/handlers/uak.rs`

- [ ] **Step 1: Write the failing test**

Add to the `mod tests` block in `agent/src-tauri/src/handlers/uak.rs`:

```rust
    #[tokio::test]
    async fn lookup_returns_exists_after_create() {
        let (state, _tmp) = test_state();
        // First create.
        let _ = create_handler(
            State(state.clone()),
            Json(CreateRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
                domain: "example.com".into(),
            }),
        )
        .await
        .expect("create");

        // Lookup must report exists=true with a JWK.
        let resp = lookup_handler(
            State(state.clone()),
            Json(LookupRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
            }),
        )
        .await
        .expect("lookup");
        match resp.0 {
            LookupResponse::Found { exists, public_jwk } => {
                assert!(exists);
                let raw = crate::zka::x25519_public_from_jwk(&public_jwk).unwrap();
                assert_eq!(raw.len(), 32);
            }
            LookupResponse::NotFound { .. } => panic!("expected Found"),
        }
    }

    #[tokio::test]
    async fn lookup_returns_not_found_for_unknown_email() {
        let (state, _tmp) = test_state();
        let resp = lookup_handler(
            State(state),
            Json(LookupRequest {
                config_id: "tenant-A".into(),
                email: "ghost@example.com".into(),
            }),
        )
        .await
        .expect("lookup");
        match resp.0 {
            LookupResponse::NotFound { exists } => assert!(!exists),
            LookupResponse::Found { .. } => panic!("expected NotFound"),
        }
    }
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
cd agent/src-tauri && cargo test handlers::uak::tests::lookup 2>&1 | tail -10
```

Expected: 2 failures with "uak_lookup not implemented yet".

- [ ] **Step 3: Implement `lookup_handler`**

Replace the body of `lookup_handler` in `agent/src-tauri/src/handlers/uak.rs`:

```rust
pub async fn lookup_handler(
    State(state): State<AppState>,
    Json(req): Json<LookupRequest>,
) -> Result<Json<LookupResponse>, AgentError> {
    if req.email.trim().is_empty() || req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest("email and config_id required".into()));
    }

    match state.key_store.load_device_record(&req.config_id, &req.email) {
        Ok(record) => {
            let public_x25519 = X25519Public::from(X25519Secret::from(record.uak_secret));
            let jwk = x25519_public_to_jwk(&public_x25519.to_bytes());
            Ok(Json(LookupResponse::Found {
                exists: true,
                public_jwk: jwk,
            }))
        }
        Err(_) => Ok(Json(LookupResponse::NotFound { exists: false })),
    }
}
```

- [ ] **Step 4: Run the tests**

```bash
cd agent/src-tauri && cargo test handlers::uak::tests::lookup 2>&1 | tail -10
```

Expected: 2 tests pass.

- [ ] **Step 5: Commit**

```bash
git add agent/src-tauri/src/handlers/uak.rs
git commit -m "feat(uak): implement uak_lookup handler"
```

---

## Task 6: Implement `uak_derive` handler (TDD with byte-equality fixture)

The hot path. Fires Hello (per-account presence cache), loads the UAK record, derives sk0/sk2/ss_bits via the Task 1 `zka::derive_sk0_sk2` helper. The fixture-based test asserts byte-equality with a WebCrypto-computed reference output.

**Files:**
- Create: `agent/src-tauri/tests/fixtures/generate_reference.mjs` (Node script)
- Create: `agent/src-tauri/tests/fixtures/uak_derive_reference.json` (committed)
- Modify: `agent/src-tauri/src/handlers/uak.rs`

- [ ] **Step 1: Write the Node fixture-generation script**

Create `agent/src-tauri/tests/fixtures/generate_reference.mjs`:

```js
// One-shot fixture generator. Run with `node generate_reference.mjs > uak_derive_reference.json`
// from this directory. Captures the WebCrypto-computed (sk0, sk2, ss_bits)
// for a fixed UAK private + peer public + salts so the Rust derive_handler
// can assert byte-equality.
//
// We use raw buffers + Node's crypto.subtle (Node 19+) so the inputs are
// reproducible across machines.

import { webcrypto } from 'node:crypto';
const { subtle } = webcrypto;

const uakPrivateRaw = Buffer.from(
  '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
  'hex'
);
const peerPublicRaw = Buffer.from(
  'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
  'hex'
);
const salt0 = Buffer.alloc(32, 0x00);
const salt1 = Buffer.alloc(32, 0x01);

// Reconstruct the UAK as a CryptoKey for deriveBits.
async function importX25519Private(raw) {
  // PKCS#8 wrapping for raw X25519 private key (RFC 8410).
  const pkcs8Header = Buffer.from('302e020100300506032b656e04220420', 'hex');
  const pkcs8 = Buffer.concat([pkcs8Header, raw]);
  return subtle.importKey('pkcs8', pkcs8, { name: 'X25519' }, false, ['deriveBits']);
}
async function importX25519Public(raw) {
  // SPKI wrapping for raw X25519 public key (RFC 8410).
  const spkiHeader = Buffer.from('302a300506032b656e032100', 'hex');
  const spki = Buffer.concat([spkiHeader, raw]);
  return subtle.importKey('spki', spki, { name: 'X25519' }, false, []);
}

const priv = await importX25519Private(uakPrivateRaw);
const pub = await importX25519Public(peerPublicRaw);
const ss = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, priv, 256));

async function hkdfSha256(ikm, salt, info, len) {
  const ikmKey = await subtle.importKey('raw', ikm, { name: 'HKDF' }, false, ['deriveBits']);
  return new Uint8Array(
    await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt, info: Buffer.from(info, 'utf8') },
      ikmKey,
      len * 8
    )
  );
}

const sk0 = await hkdfSha256(ss, salt0, 'Symmetrickey0', 32);
const sk2 = await hkdfSha256(ss, salt1, 'Symmetrickey2', 32);

console.log(
  JSON.stringify(
    {
      uak_private_hex: uakPrivateRaw.toString('hex'),
      peer_public_hex: peerPublicRaw.toString('hex'),
      salt0_hex: salt0.toString('hex'),
      salt1_hex: salt1.toString('hex'),
      ss_bits_hex: Buffer.from(ss).toString('hex'),
      sk0_hex: Buffer.from(sk0).toString('hex'),
      sk2_hex: Buffer.from(sk2).toString('hex'),
    },
    null,
    2
  )
);
```

- [ ] **Step 2: Run the fixture script and capture the output**

```bash
cd agent/src-tauri/tests/fixtures && node generate_reference.mjs > uak_derive_reference.json
cat uak_derive_reference.json
```

Expected: a JSON document with all hex fields populated. Inspect to confirm `ss_bits_hex`, `sk0_hex`, `sk2_hex` are 64-char hex strings (32 bytes each).

- [ ] **Step 3: Write the failing test in `handlers/uak.rs`**

Add to `mod tests`:

```rust
    #[tokio::test]
    async fn derive_matches_webcrypto_reference() {
        // Loads tests/fixtures/uak_derive_reference.json and asserts the
        // agent's derive_handler produces byte-identical sk0/sk2/ss_bits.
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/uak_derive_reference.json"
        ))
        .expect("fixture parse");

        let uak_private = hex::decode(fixture["uak_private_hex"].as_str().unwrap()).unwrap();
        let peer_public = hex::decode(fixture["peer_public_hex"].as_str().unwrap()).unwrap();
        let salt0 = hex::decode(fixture["salt0_hex"].as_str().unwrap()).unwrap();
        let salt1 = hex::decode(fixture["salt1_hex"].as_str().unwrap()).unwrap();
        let expected_sk0 = hex::decode(fixture["sk0_hex"].as_str().unwrap()).unwrap();
        let expected_sk2 = hex::decode(fixture["sk2_hex"].as_str().unwrap()).unwrap();
        let expected_ss = hex::decode(fixture["ss_bits_hex"].as_str().unwrap()).unwrap();

        // Insert the UAK directly into a key store, then call derive_handler.
        let (state, _tmp) = test_state();
        let mut uak_arr = [0u8; 32];
        uak_arr.copy_from_slice(&uak_private);
        let record = crate::zka::DeviceRecord {
            config_id: "tenant-A".into(),
            email: "alice@example.com".into(),
            algorithm_type: crate::zka::ALGORITHM_X25519.into(),
            uak_secret: uak_arr,
            peer_public: [0u8; 32],
            combinedprs: Vec::new(),
            iv0: [0u8; 12],
            domain: "example.com".into(),
            enrolled_at_ms: 0,
            expires_at_ms: 0,
        };
        state
            .key_store
            .save_device_record("tenant-A", "alice@example.com", &record)
            .unwrap();

        // Build the request from fixture inputs.
        let mut peer_arr = [0u8; 32];
        peer_arr.copy_from_slice(&peer_public);
        let req = DeriveRequest {
            config_id: "tenant-A".into(),
            email: "alice@example.com".into(),
            peer_public_jwk: crate::zka::x25519_public_to_jwk(&peer_arr),
            salt0: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&salt0),
            salt1: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&salt1),
        };

        // SAFETY: the test_state uses DpapiKeyStore which is non-Hello-gated,
        // so derive_handler should not actually fire UserConsentVerifier.
        let resp = derive_handler(State(state), Json(req))
            .await
            .expect("derive succeeds");

        let sk0 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&resp.0.sk0)
            .unwrap();
        let sk2 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&resp.0.sk2)
            .unwrap();
        let ss = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&resp.0.ss_bits)
            .unwrap();

        assert_eq!(sk0, expected_sk0, "sk0 byte-equality with WebCrypto");
        assert_eq!(sk2, expected_sk2, "sk2 byte-equality with WebCrypto");
        assert_eq!(ss, expected_ss, "ss_bits byte-equality with WebCrypto");
    }
```

The test imports `hex` and `base64`. `base64` is already in `Cargo.toml`. Add `hex` to dev-dependencies (next step).

- [ ] **Step 4: Add `hex` to dev-dependencies in `agent/src-tauri/Cargo.toml`**

Locate the `[dev-dependencies]` section. Add:

```toml
hex = "0.4"
```

- [ ] **Step 5: Run the test to verify it fails**

```bash
cd agent/src-tauri && cargo test handlers::uak::tests::derive_matches_webcrypto_reference 2>&1 | tail -10
```

Expected: FAIL with "uak_derive not implemented yet".

- [ ] **Step 6: Implement `derive_handler`**

Replace the body in `agent/src-tauri/src/handlers/uak.rs`:

```rust
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::biometric::{self, BiometricError};
use crate::zka::{derive_sk0_sk2, x25519_public_from_jwk};

pub async fn derive_handler(
    State(state): State<AppState>,
    Json(req): Json<DeriveRequest>,
) -> Result<Json<DeriveResponse>, AgentError> {
    if req.email.trim().is_empty() || req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest("email and config_id required".into()));
    }

    let salt0 = URL_SAFE_NO_PAD
        .decode(&req.salt0)
        .map_err(|e| AgentError::BadRequest(format!("salt0 base64url decode: {e}")))?;
    let salt1 = URL_SAFE_NO_PAD
        .decode(&req.salt1)
        .map_err(|e| AgentError::BadRequest(format!("salt1 base64url decode: {e}")))?;

    let peer_public = x25519_public_from_jwk(&req.peer_public_jwk)
        .map_err(|e| AgentError::BadRequest(format!("peer_public_jwk: {e}")))?;

    // TpmKeyStore::load_device_record fires Hello cryptographically. For
    // DPAPI fallback (non-TPM machines) we run an explicit presence gate.
    if !state.key_store.is_hello_gated() {
        let reason = format!("Sign in to Hawcx as {}", req.email);
        biometric::verify_user_presence_for(&req.config_id, &req.email, &reason)
            .await
            .map_err(map_hello)?;
    }

    let record = state
        .key_store
        .load_device_record(&req.config_id, &req.email)
        .map_err(|e| AgentError::Internal(format!("uak load failed: {e}")))?;

    let (sk0, sk2, ss_bits) = derive_sk0_sk2(&record.uak_secret, &peer_public, &salt0, &salt1)
        .map_err(|e| AgentError::Internal(format!("derive failed: {e}")))?;

    Ok(Json(DeriveResponse {
        sk0: URL_SAFE_NO_PAD.encode(sk0),
        sk2: URL_SAFE_NO_PAD.encode(sk2),
        ss_bits: URL_SAFE_NO_PAD.encode(ss_bits),
    }))
}

fn map_hello(e: BiometricError) -> AgentError {
    match e {
        BiometricError::Canceled => AgentError::HelloDeclined,
        other => AgentError::HelloUnavailable(other.to_string()),
    }
}
```

- [ ] **Step 7: Run the test**

```bash
cd agent/src-tauri && cargo test handlers::uak::tests::derive_matches_webcrypto_reference 2>&1 | tail -10
```

Expected: PASS. If it fails on byte-equality, the bug is in either (a) the `Symmetrickey0`/`Symmetrickey2` info strings (compare to `INFO_SYMMETRICKEY0` constant), (b) the salt0/salt1 ordering (we pass salt0 to sk0 and salt1 to sk2 — same as `setup_device`), or (c) HKDF length (we expand 32 bytes; the SDK requests 256 bits — equivalent). Diagnose by printing both sides' hex and comparing.

- [ ] **Step 8: Commit**

```bash
git add agent/src-tauri/Cargo.toml agent/src-tauri/src/handlers/uak.rs agent/src-tauri/tests/fixtures/generate_reference.mjs agent/src-tauri/tests/fixtures/uak_derive_reference.json
git commit -m "feat(uak): implement uak_derive with WebCrypto byte-equality fixture"
```

---

## Task 7: Implement `uak_delete` handler (TDD)

Removes the agent's UAK record. No Hello (see spec §5.4). Fires `device-enrolled` event so tray rebuilds.

**Files:**
- Modify: `agent/src-tauri/src/handlers/uak.rs`

- [ ] **Step 1: Write the failing tests**

Add to `mod tests`:

```rust
    #[tokio::test]
    async fn delete_removes_record() {
        let (state, _tmp) = test_state();
        // Create first.
        let _ = create_handler(
            State(state.clone()),
            Json(CreateRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
                domain: "example.com".into(),
            }),
        )
        .await
        .unwrap();
        // Delete.
        let resp = delete_handler(
            State(state.clone()),
            Json(DeleteRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
            }),
        )
        .await
        .expect("delete");
        assert!(resp.0.deleted);
        // Lookup must now report not-found.
        let lookup = lookup_handler(
            State(state),
            Json(LookupRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
            }),
        )
        .await
        .unwrap();
        match lookup.0 {
            LookupResponse::NotFound { .. } => {}
            LookupResponse::Found { .. } => panic!("record should be gone"),
        }
    }

    #[tokio::test]
    async fn delete_unknown_email_reports_not_found() {
        let (state, _tmp) = test_state();
        let resp = delete_handler(
            State(state),
            Json(DeleteRequest {
                config_id: "tenant-A".into(),
                email: "ghost@example.com".into(),
            }),
        )
        .await
        .expect("delete");
        assert!(!resp.0.deleted);
        assert_eq!(resp.0.reason.as_deref(), Some("not_found"));
    }
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
cd agent/src-tauri && cargo test handlers::uak::tests::delete 2>&1 | tail -10
```

Expected: 2 failures with "uak_delete not implemented yet".

- [ ] **Step 3: Implement `delete_handler`**

Replace the body:

```rust
pub async fn delete_handler(
    State(state): State<AppState>,
    Json(req): Json<DeleteRequest>,
) -> Result<Json<DeleteResponse>, AgentError> {
    if req.email.trim().is_empty() || req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest("email and config_id required".into()));
    }

    // Pre-check existence so we can return a useful reason on miss.
    let exists = state
        .key_store
        .load_device_record(&req.config_id, &req.email)
        .is_ok();
    if !exists {
        return Ok(Json(DeleteResponse {
            deleted: false,
            reason: Some("not_found".into()),
        }));
    }

    state
        .key_store
        .delete_device_record(&req.config_id, &req.email)
        .map_err(|e| AgentError::Internal(format!("uak delete failed: {e}")))?;

    if let Some(handle) = state.app_handle.get() {
        if let Err(e) = handle.emit("device-enrolled", ()) {
            tracing::warn!(error = %e, "Failed to emit device-enrolled event after delete");
        }
    }

    Ok(Json(DeleteResponse {
        deleted: true,
        reason: None,
    }))
}
```

- [ ] **Step 4: Run the tests**

```bash
cd agent/src-tauri && cargo test handlers::uak::tests::delete 2>&1 | tail -10
```

Expected: 2 tests pass.

- [ ] **Step 5: Run the full test suite**

```bash
cd agent/src-tauri && cargo test 2>&1 | tail -5
```

Expected: all tests pass (~33 tests now).

- [ ] **Step 6: Commit**

```bash
git add agent/src-tauri/src/handlers/uak.rs
git commit -m "feat(uak): implement uak_delete handler"
```

---

## Task 8: clippy + format sweep

Belt-and-braces gate before moving from Rust to JavaScript work.

**Files:** none

- [ ] **Step 1: Run cargo fmt**

```bash
cd agent/src-tauri && cargo fmt
```

Expected: no output (already formatted) or a small diff. Stage and commit if any changes.

- [ ] **Step 2: Run clippy**

```bash
cd agent/src-tauri && cargo clippy --all-targets -- -D warnings 2>&1 | tail -20
```

Expected: `Finished` with no warnings. Fix any clippy nits found inline.

- [ ] **Step 3: Run all tests one more time**

```bash
cd agent/src-tauri && cargo test 2>&1 | tail -5
```

Expected: all pass.

- [ ] **Step 4: Commit any fmt/clippy fixes**

If `git status` shows changes:
```bash
git add -u
git commit -m "chore(agent): cargo fmt + clippy sweep after Task 7"
```

If clean, skip this step.

---

## Task 9: SDK fork — add `RemoteCryptoStorage` class to `crypto-storage.js`

The patched JavaScript file gets a new class implementing the same shape as the existing `CryptoStorage`, plus a factory that returns it when the agent is reachable.

**Files:**
- Modify: `demo-app/vendor/hawcx-core/crypto/crypto-storage.js`

- [ ] **Step 1: Inspect the existing `CryptoStorage` shape (lines you'll mirror)**

```bash
grep -nE "async (save|get|delete|removeUakAndDeviceRecord|init|isPersistent|normalizeKey)" demo-app/vendor/hawcx-core/crypto/crypto-storage.js
```

Make a note of every async method name on `CryptoStorage`. `RemoteCryptoStorage` must implement at least `init`, `isPersistent`, `saveDeviceRecord`, `getDeviceRecord`, `saveUakKeyPair` (will throw — see spec §6.1), `getUakKeyPair`, `deleteUakKeyPair`, `removeUakAndDeviceRecord` (if it exists).

- [ ] **Step 2: Add `RemoteCryptoStorage` class**

Append to `demo-app/vendor/hawcx-core/crypto/crypto-storage.js` (after the existing `export class CryptoStorage` block):

```js
/**
 * RemoteCryptoStorage — Phase A.3 proxy.
 *
 * Backs the SDK's UAK lifecycle and X25519+HKDF derivation operations onto
 * the local Hawcx Desktop Agent over loopback HTTPS. The UAK private bytes
 * never leave the agent (TPM-wrapped on Windows; DPAPI fallback). The
 * SDK-side DeviceRecord (encrypted keyset blob from the IDP) still lives
 * in IndexedDB — we delegate to a local fallback `CryptoStorage` for that.
 *
 * Used by `createCryptoStorage({ agentBaseUrl })` when the agent is
 * reachable. If unreachable, `createCryptoStorage` returns a plain
 * `CryptoStorage` instead and the browser-only flow continues.
 */
export class RemoteCryptoStorage {
  constructor({ agentBaseUrl, configId }) {
    this.agentBaseUrl = agentBaseUrl;
    this.configId = configId;
    this.isRemote = true;
    // Nested CryptoStorage just for the SDK-side DeviceRecord (keyset blob).
    this._localForDeviceRecord = new CryptoStorage();
  }

  async init() {
    return this._localForDeviceRecord.init();
  }

  isPersistent() {
    return this._localForDeviceRecord.isPersistent();
  }

  async saveDeviceRecord(record) {
    return this._localForDeviceRecord.saveDeviceRecord(record);
  }

  async getDeviceRecord(key) {
    return this._localForDeviceRecord.getDeviceRecord(key);
  }

  async saveUakKeyPair(_key, _keyPair) {
    throw new Error(
      'RemoteCryptoStorage: UAK keypair lifecycle is owned by the agent. ' +
        'Call createAndPersistUak instead.'
    );
  }

  async getUakKeyPair(key) {
    // The SDK code path that consumed a CryptoKey gets refactored in zkp.js
    // and device-handler.js (Tasks 11–13). Here we return a thin handle the
    // refactored callers recognize.
    const email = this._emailFromKey(key);
    const resp = await this._post('/v1/uak_lookup', { config_id: this.configId, email });
    if (!resp.exists) return null;
    return { remote: true, configId: this.configId, email, public_jwk: resp.public_jwk };
  }

  async deleteUakKeyPair(key) {
    const email = this._emailFromKey(key);
    await this._post('/v1/uak_delete', { config_id: this.configId, email });
  }

  /**
   * Called by the SDK's client.js (lines ~198, ~386, ~517) on sign-out and
   * on certain failure recoveries. Clears both the SDK-side DeviceRecord
   * (encrypted keyset blob in IDB) AND the agent-side UAK.
   */
  async clearAllForIdentifier(identifier, configId) {
    // Clear the SDK-side record locally.
    if (typeof this._localForDeviceRecord.clearAllForIdentifier === 'function') {
      await this._localForDeviceRecord.clearAllForIdentifier(identifier, configId);
    }
    // Clear the agent-side UAK.
    try {
      await this._post('/v1/uak_delete', {
        config_id: configId ?? this.configId,
        email: String(identifier),
      });
    } catch (e) {
      console.warn('[RemoteCryptoStorage] uak_delete during clearAllForIdentifier failed:', e);
    }
  }

  /**
   * Phase A.3 — generate + persist a UAK in the agent.
   * Returns the public JWK only.
   */
  async createAndPersistUak(key, domain) {
    const email = this._emailFromKey(key);
    return this._post('/v1/uak_create', { config_id: this.configId, email, domain });
  }

  /**
   * Phase A.3 — composite ECDH+HKDF op for setup_device / device_challenge.
   * Returns base64url-decoded Uint8Arrays for sk0, sk2, ss_bits.
   */
  async deriveSk0Sk2(key, peerPublicJwk, salt0, salt1) {
    const email = this._emailFromKey(key);
    const resp = await this._post('/v1/uak_derive', {
      config_id: this.configId,
      email,
      peer_public_jwk: peerPublicJwk,
      salt0: b64uEncode(salt0),
      salt1: b64uEncode(salt1),
    });
    return {
      sk0: b64uDecode(resp.sk0),
      sk2: b64uDecode(resp.sk2),
      ss_bits: b64uDecode(resp.ss_bits),
    };
  }

  async isReachable() {
    try {
      const r = await fetch(`${this.agentBaseUrl}/v1/health`, {
        method: 'GET',
        mode: 'cors',
        credentials: 'omit',
      });
      return r.ok;
    } catch {
      return false;
    }
  }

  _emailFromKey(key) {
    // The SDK's storage key for UAK is the lowercased email today; if the
    // SDK's normalizeKey ever changes shape, update this together.
    return String(key);
  }

  async _post(path, body) {
    const resp = await fetch(`${this.agentBaseUrl}${path}`, {
      method: 'POST',
      mode: 'cors',
      credentials: 'omit',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!resp.ok) {
      const detail = await resp.json().catch(() => ({}));
      throw new Error(
        `Hawcx Agent ${path} failed: HTTP ${resp.status} ${detail.error ?? ''} ${
          detail.message ?? ''
        }`.trim()
      );
    }
    return resp.json();
  }
}

function b64uEncode(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64uDecode(s) {
  const pad = s.length % 4;
  const padded = pad ? s + '='.repeat(4 - pad) : s;
  const decoded = atob(padded.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(decoded.length);
  for (let i = 0; i < decoded.length; i++) out[i] = decoded.charCodeAt(i);
  return out;
}
```

- [ ] **Step 3: Add the `createCryptoStorage` factory at the bottom of the file**

Append:

```js
/**
 * Factory: returns a RemoteCryptoStorage when the agent is reachable, else
 * the original IndexedDB-backed CryptoStorage. Use this in place of
 * `new CryptoStorage()` to opt into Phase A.3 with graceful fallback.
 */
export async function createCryptoStorage(opts = {}) {
  const { agentBaseUrl, configId } = opts;
  if (agentBaseUrl) {
    const remote = new RemoteCryptoStorage({ agentBaseUrl, configId });
    if (await remote.isReachable()) return remote;
  }
  return new CryptoStorage();
}
```

- [ ] **Step 4: Verify the file still parses**

```bash
node --check demo-app/vendor/hawcx-core/crypto/crypto-storage.js
```

Expected: silent (no syntax errors).

- [ ] **Step 5: Commit**

```bash
git add demo-app/vendor/hawcx-core/crypto/crypto-storage.js
git commit -m "feat(sdk-fork): add RemoteCryptoStorage and createCryptoStorage factory"
```

---

## Task 10: SDK fork — patch `internal/device-handler.js`

`handleSetupDevice` calls `cryptoStorage.saveUakKeyPair(uakKey, materials.uakKeyPair)` at line 346. With `RemoteCryptoStorage` that throws (the agent already persisted via `uak_create`). Gate on `cryptoStorage.isRemote`. Same gate on the atomicity-cleanup branch (lines 388–417) that wipes a partial UAK on `saveDeviceRecord` failure.

**Files:**
- Modify: `demo-app/vendor/hawcx-core/internal/device-handler.js`

- [ ] **Step 1: Locate the exact lines**

```bash
grep -nE "saveUakKeyPair|deleteUakKeyPair|cleanupError" demo-app/vendor/hawcx-core/internal/device-handler.js
```

Capture the line numbers. Expect to see `saveUakKeyPair` around line 346 and the cleanup `deleteUakKeyPair` calls around lines 388–417.

- [ ] **Step 2: Read the surrounding context to understand the cleanup flow**

```bash
sed -n '340,420p' demo-app/vendor/hawcx-core/internal/device-handler.js
```

Identify the two branches: (a) the `saveUakKeyPair` call after `generateZkpMaterials`, (b) the `deleteUakKeyPair` calls inside `catch` blocks.

- [ ] **Step 3: Apply the gate**

For the `saveUakKeyPair` call (around line 346), wrap with:

```js
        // Phase A.3: when CryptoStorage is remote, the agent persists the
        // UAK during the prior createAndPersistUak step. Skip the SDK-side
        // save to avoid the throw + atomicity cleanup that would tear down
        // the agent's record.
        if (!cryptoStorage.isRemote) {
            await cryptoStorage.saveUakKeyPair(uakKey, materials.uakKeyPair);
            // Verify UAK keypair was actually persisted (critical for device trust)
            const verifyUak = await cryptoStorage.getUakKeyPair(uakKey);
            if (!verifyUak) {
                console.warn("[handleSetupDevice] UAK keypair failed to persist in IndexedDB. " +
                    "Cleanup recommended.");
            }
        }
```

For each `deleteUakKeyPair(uakKey)` inside `catch` blocks (the cleanup branches around lines 388–417), wrap each call:

```js
            if (!cryptoStorage.isRemote) {
                try {
                    await cryptoStorage.deleteUakKeyPair(uakKey);
                } catch (cleanupError) {
                    console.error("[handleSetupDevice] Failed to clean up UAK after error:", cleanupError);
                }
            }
            // When remote, the agent's UAK is the canonical record — leave
            // it. If setup_device legitimately failed, the user can re-run
            // and uak_create overwrites idempotently.
```

(Match the existing surrounding code structure; the `cleanupError` variable name and the console.error format are pre-existing.)

- [ ] **Step 4: Verify the file still parses**

```bash
node --check demo-app/vendor/hawcx-core/internal/device-handler.js
```

Expected: silent.

- [ ] **Step 5: Commit**

```bash
git add demo-app/vendor/hawcx-core/internal/device-handler.js
git commit -m "feat(sdk-fork): gate saveUakKeyPair and cleanup on cryptoStorage.isRemote"
```

---

## Task 11: SDK fork — patch `client.js` to accept `cryptoStorage` from config

Today `client.js` line 54 hard-codes `this.cryptoStorage = new CryptoStorage();`. To inject the agent-backed storage from outside (the demo's `createHawcxAuth({ cryptoStorage })` call in Task 14), the constructor must read it from `config`. This is the missing 5th SDK fork file.

**Files:**
- Modify: `demo-app/vendor/hawcx-core/client.js`

- [ ] **Step 1: Locate the constructor and the hard-coded assignment**

```bash
grep -nC 3 "this.cryptoStorage = new CryptoStorage" demo-app/vendor/hawcx-core/client.js
```

- [ ] **Step 2: Replace the hard-coded line with a config-aware fallback**

Change:

```js
        this.cryptoStorage = new CryptoStorage();
```

To:

```js
        // Phase A.3 — accept an injected cryptoStorage so the demo can
        // wire AgentCryptoStorage / RemoteCryptoStorage. Falls back to the
        // original IndexedDB-backed CryptoStorage when not provided.
        this.cryptoStorage = config && config.cryptoStorage
            ? config.cryptoStorage
            : new CryptoStorage();
```

- [ ] **Step 3: Verify the file parses**

```bash
node --check demo-app/vendor/hawcx-core/client.js
```

Expected: silent.

- [ ] **Step 4: Commit**

```bash
git add demo-app/vendor/hawcx-core/client.js
git commit -m "feat(sdk-fork): accept injected cryptoStorage in createHawcxAuth config"
```

---

## Task 12: SDK fork — patch `crypto/zkp.js`

Replace the `cryptoService.deriveHKDFKey` calls for sk0 and sk2 with a `cryptoStorage.deriveSk0Sk2` call when storage is remote. Also replace the `generateUAK` call with `cryptoStorage.createAndPersistUak`.

**Files:**
- Modify: `demo-app/vendor/hawcx-core/crypto/zkp.js`

- [ ] **Step 1: Read the existing flow around lines 73–100**

```bash
sed -n '70,105p' demo-app/vendor/hawcx-core/crypto/zkp.js
```

Capture how `uakPair`, `peerPublicKeyJWK`, `salt0`, `salt1`, `ss`, `sk0`, `sk2`, `sk2Bits` are constructed. This is what the patch must preserve when storage is remote.

- [ ] **Step 2: Apply the patch**

Right before the existing `generateUAK` call (around line 74), insert:

```js
    // Phase A.3 fork: when storage is remote, the agent owns UAK lifecycle.
    // We bypass the local WebCrypto generateUAK + deriveBits + deriveHKDFKey
    // sequence in favor of a single uak_create + uak_derive round-trip.
    if (cryptoStorage && cryptoStorage.isRemote) {
        // 1. Ask the agent to generate + persist; receive only the public JWK.
        const created = await cryptoStorage.createAndPersistUak(uakKey, domain);
        // For downstream code that expects a uakPair, supply a remote handle.
        var uakPair = { __remote: true, public_jwk: created.public_jwk };

        // 2. Composite derive — agent does ECDH + HKDF.
        const derived = await cryptoStorage.deriveSk0Sk2(uakKey, peerPublicKeyJWK, salt0, salt1);
        var ssBits = derived.ss_bits;
        // sk0 and sk2 must be importable as AES-GCM keys for the wrap/unwrap
        // operations that follow. Re-import the raw bytes via WebCrypto.
        var sk0 = await crypto.subtle.importKey(
            'raw',
            derived.sk0,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
        var sk2 = await crypto.subtle.importKey(
            'raw',
            derived.sk2,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
        var sk2Bits = derived.sk2;
    } else {
        // Original WebCrypto path — unchanged from pre-A.3.
        var uakPair = await cryptoService.generateUAK(algorithmInfo.dhAlgorithm, algorithmInfo.dhCurve);
        // ... existing deriveBits + deriveHKDFKey calls follow here, untouched ...
```

Then close the `else` block before the next code block that consumes `uakPair`/`sk0`/`sk2`/`sk2Bits`. The exact placement depends on where the existing `generateUAK` and HKDF calls live; read lines 70–100 carefully and preserve the original behavior in the `else` branch.

**Important:** the variable names need adjustment if the existing code uses `let` or `const` — JavaScript `var` hoisting lets us declare in both branches without conflict; `let`/`const` would scope-trap. Match the original declaration style or hoist with `let` declared outside the `if`.

- [ ] **Step 3: Verify the file parses**

```bash
node --check demo-app/vendor/hawcx-core/crypto/zkp.js
```

Expected: silent.

- [ ] **Step 4: Commit**

```bash
git add demo-app/vendor/hawcx-core/crypto/zkp.js
git commit -m "feat(sdk-fork): branch UAK keygen + sk0/sk2 derive on remote storage"
```

---

## Task 13: Add `AgentCryptoStorage` to sdk-wrapper

Same shape as `RemoteCryptoStorage` from Task 9, but in the wrapper package so the demo (and any consumer) can `import { AgentCryptoStorage } from '@hawcx/desktop-agent'` without reaching into the vendored fork.

**Files:**
- Create: `sdk-wrapper/src/crypto-storage.ts`
- Modify: `sdk-wrapper/src/index.ts`

- [ ] **Step 1: Create the wrapper class**

Write `sdk-wrapper/src/crypto-storage.ts`:

```ts
// AgentCryptoStorage — Phase A.3.
// Same wire-shape as the vendored fork's RemoteCryptoStorage, but living
// in the wrapper package so consumers don't import from a forked SDK.
//
// The class is the SDK-facing surface; consumers pass it into
// `createHawcxAuth({ cryptoStorage: ... })`. If the agent is unreachable,
// `AgentCryptoStorage.createOrFallback({ ... })` returns null and the caller
// should construct the original CryptoStorage via the SDK's default path.

import { AGENT_BASE_URL } from './types.js';

export interface AgentCryptoStorageOptions {
  agentBaseUrl?: string;
  configId: string;
}

export class AgentCryptoStorage {
  public readonly isRemote = true;
  private readonly agentBaseUrl: string;
  private readonly configId: string;

  private constructor(opts: AgentCryptoStorageOptions) {
    this.agentBaseUrl = opts.agentBaseUrl ?? AGENT_BASE_URL;
    this.configId = opts.configId;
  }

  /**
   * Probe the agent and return a configured AgentCryptoStorage if it's
   * reachable, else null. Caller is responsible for falling back to the
   * SDK's default CryptoStorage when this returns null.
   */
  static async createOrFallback(
    opts: AgentCryptoStorageOptions
  ): Promise<AgentCryptoStorage | null> {
    const ac = new AgentCryptoStorage(opts);
    if (await ac.isReachable()) return ac;
    return null;
  }

  async isReachable(): Promise<boolean> {
    try {
      const r = await fetch(`${this.agentBaseUrl}/v1/health`, {
        method: 'GET',
        mode: 'cors',
        credentials: 'omit',
      });
      return r.ok;
    } catch {
      return false;
    }
  }

  async init(): Promise<void> {}
  isPersistent(): boolean {
    return true;
  }

  // SDK-side DeviceRecord (encrypted keyset blob from the IDP) still lives
  // in IndexedDB; the wrapper class stays light and delegates to the SDK's
  // default if a consumer routes saveDeviceRecord/getDeviceRecord here.
  // For Phase A.3 we expect the demo to construct ONE CryptoStorage per
  // session — the SDK fork's RemoteCryptoStorage owns DeviceRecord
  // persistence directly. This class exists for future consumers who want
  // a non-fork integration path; today it is a thin wire client only.

  async createAndPersistUak(
    email: string,
    domain: string
  ): Promise<{ public_jwk: { kty: string; crv: string; x: string } }> {
    return this._post('/v1/uak_create', {
      config_id: this.configId,
      email,
      domain,
    });
  }

  async lookupUak(
    email: string
  ): Promise<{ exists: boolean; public_jwk?: { kty: string; crv: string; x: string } }> {
    return this._post('/v1/uak_lookup', { config_id: this.configId, email });
  }

  async deriveSk0Sk2(
    email: string,
    peerPublicJwk: { kty: string; crv: string; x: string },
    salt0: Uint8Array,
    salt1: Uint8Array
  ): Promise<{ sk0: Uint8Array; sk2: Uint8Array; ss_bits: Uint8Array }> {
    const resp = await this._post('/v1/uak_derive', {
      config_id: this.configId,
      email,
      peer_public_jwk: peerPublicJwk,
      salt0: b64uEncode(salt0),
      salt1: b64uEncode(salt1),
    });
    return {
      sk0: b64uDecode(resp.sk0),
      sk2: b64uDecode(resp.sk2),
      ss_bits: b64uDecode(resp.ss_bits),
    };
  }

  async deleteUak(email: string): Promise<void> {
    await this._post('/v1/uak_delete', { config_id: this.configId, email });
  }

  private async _post(path: string, body: unknown): Promise<any> {
    const resp = await fetch(`${this.agentBaseUrl}${path}`, {
      method: 'POST',
      mode: 'cors',
      credentials: 'omit',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!resp.ok) {
      const detail = await resp.json().catch(() => ({}));
      throw new Error(
        `Hawcx Agent ${path} failed: HTTP ${resp.status} ${detail.error ?? ''} ${detail.message ?? ''}`.trim()
      );
    }
    return resp.json();
  }
}

function b64uEncode(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64uDecode(s: string): Uint8Array {
  const pad = s.length % 4;
  const padded = pad ? s + '='.repeat(4 - pad) : s;
  const decoded = atob(padded.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(decoded.length);
  for (let i = 0; i < decoded.length; i++) out[i] = decoded.charCodeAt(i);
  return out;
}
```

- [ ] **Step 2: Re-export from `sdk-wrapper/src/index.ts`**

Append to the existing exports:

```ts
export { AgentCryptoStorage } from './crypto-storage.js';
export type { AgentCryptoStorageOptions } from './crypto-storage.js';
```

- [ ] **Step 3: Type-check**

```bash
cd sdk-wrapper && npx tsc --noEmit 2>&1 | tail -10
```

Expected: silent (no errors).

- [ ] **Step 4: Build the wrapper**

```bash
cd sdk-wrapper && npx tsc 2>&1 | tail -5 && ls dist/
```

Expected: `dist/crypto-storage.js`, `dist/crypto-storage.d.ts` appear.

- [ ] **Step 5: Commit**

```bash
git add sdk-wrapper/src/crypto-storage.ts sdk-wrapper/src/index.ts sdk-wrapper/dist/
git commit -m "feat(sdk-wrapper): add AgentCryptoStorage class"
```

---

## Task 14: Demo wiring — add A.3 toggle (off by default)

The demo's `login.js` constructs `CryptoStorage` indirectly through `createHawcxAuth`. Phase A.3 introduces a `createCryptoStorage({ agentBaseUrl, configId })` factory in the SDK fork. Demo wiring just calls the factory and passes the result into `createHawcxAuth({ cryptoStorage })`. The toggle stays OFF by default for PR 1 dark-merge.

**Files:**
- Modify: `demo-app/login.js`

- [ ] **Step 1: Locate the existing `ENABLE_AGENT_CRYPTO_HOOKS` toggle and `createHawcxAuth` call**

```bash
grep -nE "ENABLE_AGENT_CRYPTO_HOOKS|createHawcxAuth" demo-app/login.js
```

- [ ] **Step 2: Add a sibling toggle for A.3 and wire the factory**

Right after the existing `const ENABLE_AGENT_CRYPTO_HOOKS = false;` line, add:

```js
// Phase A.3 — when true, route the SDK's UAK reads/writes/derive through
// the local agent over loopback. Default false until live-staging green
// (see docs/superpowers/specs/2026-05-01-phase-a3-cryptostorage-proxy-design.md
// §11). When false, SDK uses the original IndexedDB-backed CryptoStorage.
const ENABLE_AGENT_CRYPTOSTORAGE = false;
```

Then locate the existing `createHawcxAuth({ ... })` call and prepare the cryptoStorage:

```js
import { createCryptoStorage } from '/vendor/hawcx-core/crypto/crypto-storage.js';

let cryptoStorage = undefined;
if (ENABLE_AGENT_CRYPTOSTORAGE) {
  cryptoStorage = await createCryptoStorage({
    agentBaseUrl: 'https://127.0.0.1:4443',
    configId: window.__HAWCX_CONFIG_ID__,
  });
}

const auth = createHawcxAuth({
  configId: window.__HAWCX_CONFIG_ID__,
  apiBase: window.__HAWCX_BASE_URL__,
  ...(cryptoStorage ? { cryptoStorage } : {}),
});
```

Adjust placement so `cryptoStorage` is available before `createHawcxAuth` runs; use top-level `await` since the demo is already an ES module.

- [ ] **Step 3: Sanity-check the demo still loads with the toggle off**

Restart the demo server (kill existing if running):

```bash
pkill -f "node server.js" 2>/dev/null; cd demo-app && HAWCX_CONFIG_ID=hawjBxzOpJf1tJPJYRoJkjyT6XmNS82b HAWCX_BASE_URL=https://hx-dev-eks-api.hawcx.com/v1 node server.js &
sleep 2 && curl -s http://localhost:3000/ -o /dev/null -w "%{http_code}\n"
```

Expected: `200`. Open the demo manually and verify the existing flow still works (toggle off → original IndexedDB path).

- [ ] **Step 4: Commit**

```bash
git add demo-app/login.js
git commit -m "feat(demo): wire ENABLE_AGENT_CRYPTOSTORAGE toggle (off by default)"
```

---

## Task 15: SDK-wrapper fallback test (Coverage Gap #6)

When the agent is unreachable, `AgentCryptoStorage.createOrFallback` must return `null` so the caller can construct the SDK's default `CryptoStorage` instead.

**Files:**
- Create: `sdk-wrapper/src/crypto-storage.test.ts`
- Modify: `sdk-wrapper/package.json` (add a test runner if missing)

- [ ] **Step 1: Check whether sdk-wrapper has a test runner configured**

```bash
cat sdk-wrapper/package.json | grep -E '"test"|"vitest"|"jest"'
```

If a test runner is configured, use it. If not, add `vitest` as the lightest option:

```bash
cd sdk-wrapper && npm install --save-dev vitest @vitest/coverage-v8
```

Add to `package.json` scripts:

```json
"test": "vitest run"
```

- [ ] **Step 2: Write the failing test**

Create `sdk-wrapper/src/crypto-storage.test.ts`:

```ts
import { describe, it, expect, vi, afterEach } from 'vitest';
import { AgentCryptoStorage } from './crypto-storage.js';

describe('AgentCryptoStorage.createOrFallback', () => {
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  it('returns an AgentCryptoStorage when health probe succeeds', async () => {
    globalThis.fetch = vi.fn(async () => new Response('{"status":"ready"}', { status: 200 })) as any;
    const ac = await AgentCryptoStorage.createOrFallback({
      agentBaseUrl: 'https://127.0.0.1:4443',
      configId: 'tenant-A',
    });
    expect(ac).not.toBeNull();
    expect(ac!.isRemote).toBe(true);
  });

  it('returns null when fetch rejects', async () => {
    globalThis.fetch = vi.fn(async () => {
      throw new Error('econnrefused');
    }) as any;
    const ac = await AgentCryptoStorage.createOrFallback({
      agentBaseUrl: 'https://127.0.0.1:4443',
      configId: 'tenant-A',
    });
    expect(ac).toBeNull();
  });

  it('returns null when health endpoint reports non-200', async () => {
    globalThis.fetch = vi.fn(async () => new Response('{}', { status: 503 })) as any;
    const ac = await AgentCryptoStorage.createOrFallback({
      agentBaseUrl: 'https://127.0.0.1:4443',
      configId: 'tenant-A',
    });
    expect(ac).toBeNull();
  });
});
```

- [ ] **Step 3: Run the test**

```bash
cd sdk-wrapper && npx vitest run crypto-storage.test 2>&1 | tail -10
```

Expected: 3 tests pass. If the import path of `./crypto-storage.js` doesn't resolve under vitest, add a `vitest.config.ts` with `resolve.extensions = ['.ts', '.js']`.

- [ ] **Step 4: Commit**

```bash
git add sdk-wrapper/package.json sdk-wrapper/package-lock.json sdk-wrapper/src/crypto-storage.test.ts sdk-wrapper/vitest.config.ts 2>/dev/null
git commit -m "test(sdk-wrapper): fallback when agent unreachable"
```

---

## Task 16: Final test sweep + clippy + lint

Belt-and-braces gate before pushing the branch and opening the PR.

**Files:** none

- [ ] **Step 1: Rust full sweep**

```bash
cd agent/src-tauri && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test 2>&1 | tail -10
```

Expected: format clean, clippy clean, all tests pass.

- [ ] **Step 2: TypeScript build + test**

```bash
cd sdk-wrapper && npx tsc && npx vitest run 2>&1 | tail -10
```

Expected: build clean, tests pass.

- [ ] **Step 3: JavaScript syntax checks**

```bash
node --check demo-app/vendor/hawcx-core/crypto/crypto-storage.js
node --check demo-app/vendor/hawcx-core/internal/device-handler.js
node --check demo-app/vendor/hawcx-core/crypto/zkp.js
node --check demo-app/login.js
```

Expected: silent for all four.

- [ ] **Step 4: Verify the demo still loads with the toggle OFF**

```bash
pkill -f "node server.js" 2>/dev/null; cd demo-app && HAWCX_CONFIG_ID=hawjBxzOpJf1tJPJYRoJkjyT6XmNS82b HAWCX_BASE_URL=https://hx-dev-eks-api.hawcx.com/v1 node server.js &
sleep 2 && curl -s http://localhost:3000/ -o /dev/null -w "%{http_code}\n"
```

Expected: `200`. Open in browser, complete the existing OTP-based sign-in to confirm no regression in the dark-merge configuration.

- [ ] **Step 5: Commit any cleanup**

If `git status` shows changes (e.g., regenerated lockfiles, fmt fixes):

```bash
git add -u
git commit -m "chore: format + lint sweep before PR 1 dark-merge"
```

---

## Task 17: Push branch + open PR for dark-merge

Final task — push the branch, open the PR against `main`. The PR description references the spec, lists what's NOT enabled (toggle off), and points at the §10.3 acceptance flow that gates the toggle flip in PR 2.

**Files:** none

- [ ] **Step 1: Push the branch**

```bash
git push -u origin feat/phase-a3-cryptostorage-proxy
```

- [ ] **Step 2: Open the PR**

```bash
gh pr create --title "Phase A.3 (PR 1, dark-merge): CryptoStorage proxy infrastructure" --body "$(cat <<'EOF'
## Summary

- Adds four new agent endpoints: `/v1/uak_create`, `/v1/uak_lookup`, `/v1/uak_derive`, `/v1/uak_delete`
- Adds `RemoteCryptoStorage` class + `createCryptoStorage` factory in vendored `@hawcx/core` fork
- Patches `internal/device-handler.js` and `crypto/zkp.js` to branch UAK keygen + derive on remote storage
- Adds `AgentCryptoStorage` class in `sdk-wrapper`
- Wires `ENABLE_AGENT_CRYPTOSTORAGE = false` toggle in `demo-app/login.js` (default OFF — dark-merge)
- Includes WebCrypto byte-equality fixture for `uak_derive` (`tests/fixtures/uak_derive_reference.json`)
- Includes SDK-wrapper fallback test when agent is unreachable

## Spec

[`docs/superpowers/specs/2026-05-01-phase-a3-cryptostorage-proxy-design.md`](docs/superpowers/specs/2026-05-01-phase-a3-cryptostorage-proxy-design.md) (commit `5904c5b` on `main`).

## Dark-merge contract

`ENABLE_AGENT_CRYPTOSTORAGE` ships `false`. The SDK uses the original IndexedDB `CryptoStorage` for every consumer. The new endpoints exist on the agent but are not exercised by the demo. **PR 2 flips the toggle** after the §10.3 acceptance test passes against staging IDP.

## Acceptance gate (PR 2 — not this PR)

§10.3 step #4: opening Incognito on the same Windows user signs into the same email without an OTP. Today this fails (SDK has no UAK in the fresh IndexedDB profile). After A.3 is enabled, the agent serves the UAK and Incognito sign-in succeeds with a single Hello.

## Test plan

- [x] Rust unit tests — 7 new tests in `handlers/uak::tests` (create/lookup/derive/delete) plus `derive_sk0_sk2` round-trip in `zka::tests`
- [x] WebCrypto byte-equality fixture — `tests/fixtures/uak_derive_reference.json` generated from `generate_reference.mjs`; `derive_matches_webcrypto_reference` test asserts agent's outputs match WebCrypto's
- [x] SDK-wrapper fallback test — `crypto-storage.test.ts`
- [x] JavaScript syntax checks via `node --check` on all four patched fork files
- [x] Demo loads + completes OTP sign-in with toggle OFF (no regression)
- [ ] *Deferred to PR 2:* manual flip of `ENABLE_AGENT_CRYPTOSTORAGE = true` on test VM and full §10.3 acceptance flow against staging IDP

🤖 Generated with [Claude Code](https://claude.com/claude-code)
EOF
)"
```

- [ ] **Step 3: Capture the PR URL and post to the user**

The `gh pr create` command prints the URL. Surface it to the user so they can review.

---

## Self-review

After the above tasks land, run a quick mental check:

1. **Spec coverage:**
   - §3 decisions table — Q1 sign-through-agent ✅ (Tasks 4–7); Q2 fork now ✅ (Tasks 9–12); Q3 hybrid byte-exact ✅ (Tasks 1, 6 fixture); Q4 fallback ✅ (Task 15); Migration ✅ (none, documented in spec §11 PR 2); Agent record ↔ UAK collapse ✅ (Task 4 reuses existing `DeviceRecord`); Rollout flag ✅ (Task 14).
   - §5 four endpoints ✅ (Tasks 4–7).
   - §6 SDK fork — four files patched ✅ (Tasks 9, 10, 11 [N/A], 12).
   - §7 agent endpoint changes ✅ (Tasks 1, 3–7).
   - §8 sdk-wrapper class ✅ (Task 13).
   - §9 demo wiring ✅ (Task 14).
   - §10 test plan — unit ✅, integration round-trip ✅ via fixture, fallback ✅ (Task 15), hindex byte-equality ✅ (Task 6 fixture). Live staging test deferred to PR 2 (per spec §11).
   - §11 rollout — PR 1 ships dark ✅ (Task 14 toggle off, Task 17 PR description states it).
   - §12 risk mitigations — JWK round-trip guard documented in `RemoteCryptoStorage`'s `getUakKeyPair` comment in Task 9; SDK should re-import via WebCrypto before any IDP-bound use (already done by `crypto.subtle.importKey` in Task 12's HKDF re-import path).
   - §13 open questions — left as open in spec; Task 14's toggle name follows §13.1 implicitly (we keep dynamic toggle, no early endpoint removal). Open questions don't gate this PR.

2. **Placeholder scan:** All tasks contain concrete code. Task 11 is intentionally empty (skip-or-implement based on caller location); flagged with explicit "skip if N/A" guidance. No "TBD"/"TODO"/"add error handling" placeholders.

3. **Type consistency:**
   - `DeriveResponse` fields: `sk0` / `sk2` / `ss_bits` (snake_case in JSON, matches spec §5.3).
   - `LookupResponse` is a `serde(untagged)` enum — `Found { exists, public_jwk }` and `NotFound { exists }`. JS test in Task 5 destructures via `match` on the variant; SDK fork's `getUakKeyPair` reads `resp.exists` first (works for both variants because both have an `exists` field).
   - `AgentCryptoStorage.createOrFallback` returns `Promise<AgentCryptoStorage | null>` — Task 15 test asserts both branches.
   - `RemoteCryptoStorage.isRemote = true` is referenced from Task 10 (`if (!cryptoStorage.isRemote)`). Match.

If implementing reveals a deeper consistency issue with `DeviceRecord` (e.g., the existing struct's non-Optional Ed25519/AES-GCM fields prevent zero-init in Task 4), the implementer adds a Task 4b that makes those fields `Option<...>` before continuing — and the spec's "future `UakRecord` rename" note in §6.1 may become non-deferred work.
