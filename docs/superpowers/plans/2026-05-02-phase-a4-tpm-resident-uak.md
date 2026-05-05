# Phase A.4 — TPM-resident UAK via NCrypt P-256 Implementation Plan

_Author: Selva Kumaraswamy, CTO_

**Status: ✅ Complete.** Shipped via PRs #7 (dark merge + Profile-faithful recipe) → #8 (single-Hello UX + TPM telemetry chip) → #9 (default flip) → #10 (drop `HAWCX_TPM_RESIDENT_UAK` toggle). Inline checkboxes were not ticked during execution; the merged commits on `main` are authoritative. The §11.3 acceptance gate is **partially met**: Tests A and B passed on the dev box; Tests C/D/E remain hardware-bound (different Windows user / second machine / TPM-less VM).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the User App Key (UAK) from agent memory into the Windows TPM via NCrypt. ECDH happens via `NCryptSecretAgreement` on a TPM-resident P-256 key handle that survives reboots; the private bytes never appear in agent userland. Wire format and SDK fork are unchanged.

**Architecture:** New `ncrypt.rs` module wraps the Win32 NCrypt API behind a `NCryptBackend` trait (with a mock impl for fast tests). New `zka_a4.rs` module reimplements the recipe-faithful enrollment + challenge using the trait. The existing A.3.1 path in `zka.rs` stays in place. A runtime feature flag `HAWCX_TPM_RESIDENT_UAK=1` gates which path runs at enrollment. Existing A.3.1 records keep working at challenge time via record-shape dispatch (presence of `tpm_key_handle_name` field).

**Tech Stack:** Rust 1.x, `windows` 0.58 crate (`Win32_Security_Cryptography` feature, NCrypt FFI), `p256` 0.13 crate (MockBackend ECDH for tests), `aes-gcm`, `hkdf`, `sha2`, `ed25519-dalek`, `zeroize`.

---

## File structure

| File | Responsibility |
|---|---|
| `agent/src-tauri/Cargo.toml` | Add `p256` dep |
| `agent/src-tauri/src/ncrypt.rs` (NEW) | NCrypt FFI wrapper + `NCryptBackend` trait + `MockBackend` (cfg(test)) + `RealBackend` |
| `agent/src-tauri/src/zka_a4.rs` (NEW) | A.4 setup_device + handle_device_challenge against `NCryptBackend` |
| `agent/src-tauri/src/zka.rs` (MODIFY) | Add `aes_gcm_decrypt` helper (re-exported from `zka_a4.rs`); leave A.3.1 path untouched |
| `agent/src-tauri/src/storage.rs` (MODIFY) | Extend `DeviceRecord` with A.4 fields (additive); extend `DeviceRecordMeta` with `tpm_key_handle_name`; add `KeyStore::delete_tpm_key` trait method |
| `agent/src-tauri/src/error.rs` (MODIFY) | Add `AgentError::TpmRequired` variant |
| `agent/src-tauri/src/config.rs` (MODIFY) | Read `HAWCX_TPM_RESIDENT_UAK` env var |
| `agent/src-tauri/src/state.rs` (MODIFY, if needed) | Surface `tpm_resident_uak` flag on `AppState` |
| `agent/src-tauri/src/handlers/setup.rs` (MODIFY) | Dispatch on flag → A.3.1 vs A.4; map `TpmRequired` |
| `agent/src-tauri/src/handlers/uak.rs` (MODIFY) | `delete_handler` also calls `delete_tpm_key` |
| `agent/src-tauri/src/handlers/health.rs` (MODIFY) | Add `tpm_resident_uak` capability flag |
| `agent/src-tauri/src/main.rs` (MODIFY, minimal) | Initialize `ncrypt::install_real_backend()` (or equivalent global init) |
| `docs/DEMO.md` (MODIFY) | Add A.4 migration note (documents the silent-skip + re-enroll on `bui = @2` bump) |

---

## Task 0: Plan-vs-spec gap review (no code changes)

**Files:** none

- [ ] **Step 1: Read the spec end to end**

```bash
cat docs/superpowers/specs/2026-05-02-phase-a4-tpm-resident-uak-design.md
```

- [ ] **Step 2: Cross-check against this plan's task list**

Walk every locked decision in spec §3 and confirm a task implements it. Walk §6.1 through §6.5 and confirm a task touches the named module. Walk §11.1 (unit tests) and confirm a task adds the test.

- [ ] **Step 3: Document any gaps inline (no commit)**

If any spec requirement has no plan task: add the task before starting Task 1. If any plan task implies a spec change: pause and ask the user.

**Known spec deltas accepted into this plan:**
- The spec proposed a single `zka.rs` rewrite. The plan instead adds a sibling `zka_a4.rs` module so the A.3.1 path stays in place during the dark-merge window. Functional intent unchanged.
- The spec mentions wiring the feature flag in §12 but doesn't pin the exact env var name. Plan locks it as `HAWCX_TPM_RESIDENT_UAK` (truthy strings: `1`, `true`, `yes`).
- The spec's `peer_public` field is widened from `[u8; 32]` (A.3.1) to `Vec<u8>` (65 bytes for SEC1-uncompressed P-256). Plan uses `Vec<u8>` to keep serde compat across both paths.

---

## Task 1: Cargo deps + `AgentError::TpmRequired` + feature flag plumbing

**Files:**
- Modify: `agent/src-tauri/Cargo.toml`
- Modify: `agent/src-tauri/src/error.rs`
- Modify: `agent/src-tauri/src/config.rs`
- Modify: `agent/src-tauri/src/state.rs` (if `Config` is referenced via `state.config`)

- [ ] **Step 1: Add `p256` dependency to `Cargo.toml`**

Locate the `[dependencies]` block (or the per-dep `[dependencies.foo]` blocks at the bottom) and add:

```toml
[dependencies.p256]
version = "0.13"
features = ["ecdh", "arithmetic"]
```

`zeroize` is already present (`zeroize = { version = "1", features = ["derive"] }`).

- [ ] **Step 2: Run cargo check to confirm dep resolves**

```bash
cd agent/src-tauri && cargo check 2>&1 | tail -3
```

Expected: `Finished ...` with no errors.

- [ ] **Step 3: Add `AgentError::TpmRequired` variant**

In `agent/src-tauri/src/error.rs`, locate the existing `AgentError` enum and add:

```rust
#[error("TPM 2.0 required for this operation but unavailable on this device")]
TpmRequired,
```

In the same file's `IntoResponse` impl (or `axum::response::IntoResponse` impl), add the mapping:

```rust
AgentError::TpmRequired => (
    StatusCode::BAD_GATEWAY,
    Json(json!({
        "error": "TPM_REQUIRED",
        "message": "This device does not have a TPM 2.0; Hawcx Desktop Agent requires it for Phase A.4 enrollment.",
    })),
).into_response(),
```

- [ ] **Step 4: Add `tpm_resident_uak: bool` to `Config`**

In `agent/src-tauri/src/config.rs`, find the `Config` struct and add:

```rust
pub tpm_resident_uak: bool,
```

In the same file's `from_env` (or equivalent loader) function, add:

```rust
let tpm_resident_uak = matches!(
    std::env::var("HAWCX_TPM_RESIDENT_UAK").ok().as_deref(),
    Some("1") | Some("true") | Some("yes") | Some("TRUE") | Some("YES")
);
```

…and include `tpm_resident_uak` in the returned `Config { ... }` struct literal.

- [ ] **Step 5: Cargo check + commit**

```bash
cd agent/src-tauri && cargo check 2>&1 | tail -3
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/Cargo.toml agent/src-tauri/src/error.rs agent/src-tauri/src/config.rs
git commit -m "feat(agent): add p256 dep + TpmRequired error + HAWCX_TPM_RESIDENT_UAK flag"
```

---

## Task 2: `ncrypt.rs` scaffold — types, errors, trait

**Files:**
- Create: `agent/src-tauri/src/ncrypt.rs`
- Modify: `agent/src-tauri/src/main.rs` (add `mod ncrypt;`)

- [ ] **Step 1: Create `ncrypt.rs` with the public surface**

```rust
// Phase A.4 — Windows NCrypt wrapper for TPM-resident UAK keys.
//
// The Win32 NCrypt API (also called "Cryptography Next Generation" / CNG)
// exposes asymmetric crypto via a provider-and-key-handle model. On Windows
// 11 with TPM 2.0, the "Microsoft Platform Crypto Provider" backs key handles
// directly with the TPM — private key material never appears in any process
// memory. We use it for the User App Key (UAK), a P-256 ECDH key whose
// private side is created and used inside the TPM via NCryptSecretAgreement.
//
// All TPM-touching calls live behind the `NCryptBackend` trait so unit tests
// can use the in-memory MockBackend (which fires zero OS prompts).

use std::sync::Arc;

use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum NCryptError {
    #[error("Microsoft Platform Crypto Provider unavailable on this device — TPM 2.0 required")]
    TpmRequired,
    #[error("NCrypt operation failed: 0x{hresult:08X} ({context})")]
    Hresult { hresult: i32, context: &'static str },
    #[error("user declined the Windows Hello prompt or device is locked out")]
    UserDeclined,
    #[error("malformed key material: {0}")]
    Malformed(&'static str),
    #[error("named key not found: {0}")]
    NotFound(String),
}

/// Public interface every NCrypt operation flows through. The mock impl
/// exists for unit tests; the real impl is installed at agent startup.
pub trait NCryptBackend: Send + Sync {
    /// Create a new persistent P-256 ECDH key bound to the TPM (or return
    /// the existing key if one already exists with this name).
    /// Idempotent.
    fn create_or_open_uak(&self, name: &str) -> Result<UakHandle, NCryptError>;

    /// Open an existing persistent key by name. Errors with `NotFound` if
    /// the key was deleted or never existed.
    fn open_uak(&self, name: &str) -> Result<UakHandle, NCryptError>;

    /// Run ECDH against the TPM-resident UAK. `peer_public_sec1` is the
    /// uncompressed SEC1 P-256 point (`0x04 || x || y`, 65 bytes). Returns
    /// the raw 32-byte shared secret extracted via NCRYPT_KDF_RAW_SECRET.
    /// May fire the OS Windows Hello prompt under
    /// NCRYPT_UI_FORCE_HIGH_PROTECTION.
    fn ecdh(&self, uak: &UakHandle, peer_public_sec1: &[u8]) -> Result<Zeroizing<[u8; 32]>, NCryptError>;

    /// Export the UAK's public side as uncompressed SEC1 (65 bytes). No
    /// Hello required (public key only).
    fn export_uak_public(&self, uak: &UakHandle) -> Result<[u8; 65], NCryptError>;

    /// Permanently delete the persistent key. Idempotent — `Ok(())` even
    /// if the key did not exist.
    fn delete_uak(&self, name: &str) -> Result<(), NCryptError>;

    /// Generate an ephemeral P-256 keypair in the backend's process memory
    /// (NOT in the TPM). Used at enrollment to seed the recipe's hindex
    /// transcript: returns `(secret, sec1_uncompressed_public)`. The secret
    /// is dropped after one ECDH call.
    fn ephemeral_p256_keypair(&self) -> Result<(EphemeralSecret, [u8; 65]), NCryptError>;
}

/// Opaque handle to an NCrypt key. The Real impl wraps an HCRYPTKEY-like
/// resource handle; the Mock impl wraps a private key directly.
pub struct UakHandle(pub(crate) UakHandleInner);

/// Internal — not exposed publicly, but consumed by the impls in this
/// module. Variants are crate-public for impl access.
pub(crate) enum UakHandleInner {
    Real(crate::ncrypt::real::RealKey),
    Mock(crate::ncrypt::mock::MockKey),
}

/// Opaque ephemeral keypair secret, used once for ECDH at enrollment.
pub struct EphemeralSecret(pub(crate) EphemeralSecretInner);

pub(crate) enum EphemeralSecretInner {
    Real(p256::SecretKey),
    Mock(p256::SecretKey),
}

/// Process-wide backend, installed at startup. `default_backend()` panics
/// if nothing was installed; `install_default(...)` panics if called twice.
static BACKEND: std::sync::OnceLock<Arc<dyn NCryptBackend>> = std::sync::OnceLock::new();

pub fn install_default(backend: Arc<dyn NCryptBackend>) {
    BACKEND
        .set(backend)
        .map_err(|_| ())
        .expect("ncrypt::install_default called twice");
}

pub fn default_backend() -> Arc<dyn NCryptBackend> {
    BACKEND
        .get()
        .cloned()
        .expect("ncrypt::install_default has not been called yet")
}

mod mock;
mod real;
```

- [ ] **Step 2: Wire the module into `main.rs`**

In `agent/src-tauri/src/main.rs`, add `mod ncrypt;` alongside the other `mod ...;` declarations. Don't call `install_default` yet — Task 3 / Task 4 set up the backend.

- [ ] **Step 3: Cargo check — expect failures because `mock` and `real` submodules don't exist yet**

```bash
cd agent/src-tauri && cargo check 2>&1 | grep -E "error\[|file not found" | head -5
```

Expected: errors about `mock.rs` and `real.rs` not found. That's fine — we add them next.

- [ ] **Step 4: Commit the scaffold (won't compile until Task 3+4)**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/ncrypt.rs agent/src-tauri/src/main.rs
git commit -m "feat(ncrypt): scaffold NCryptBackend trait + handle types"
```

---

## Task 3: `ncrypt::mock` — in-memory P-256 backend for tests

**Files:**
- Create: `agent/src-tauri/src/ncrypt/mock.rs`

- [ ] **Step 1: Convert `ncrypt.rs` to a directory module**

```bash
cd agent/src-tauri/src
mkdir ncrypt
mv ncrypt.rs ncrypt/mod.rs
```

- [ ] **Step 2: Create the mock backend**

`agent/src-tauri/src/ncrypt/mock.rs`:

```rust
// In-memory NCryptBackend used by unit tests. Performs P-256 ECDH using
// the `p256` crate; no OS prompts, no TPM access. Stores keys in a
// process-local Mutex<HashMap<name, secret>>.

use std::collections::HashMap;
use std::sync::Mutex;

use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey, SecretKey};
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use super::{
    EphemeralSecret, EphemeralSecretInner, NCryptBackend, NCryptError, UakHandle, UakHandleInner,
};

/// Stored mock key: keep the secret bytes (so MockKey instances can clone the
/// SecretKey on demand). Production-grade impls would Zeroize on drop.
pub(crate) struct MockKey {
    pub(crate) secret: SecretKey,
}

#[derive(Default)]
pub struct MockBackend {
    keys: Mutex<HashMap<String, SecretKey>>,
}

impl MockBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl NCryptBackend for MockBackend {
    fn create_or_open_uak(&self, name: &str) -> Result<UakHandle, NCryptError> {
        let mut g = self.keys.lock().unwrap();
        let secret = g
            .entry(name.to_string())
            .or_insert_with(|| SecretKey::random(&mut OsRng))
            .clone();
        Ok(UakHandle(UakHandleInner::Mock(MockKey { secret })))
    }

    fn open_uak(&self, name: &str) -> Result<UakHandle, NCryptError> {
        let g = self.keys.lock().unwrap();
        g.get(name)
            .cloned()
            .map(|secret| UakHandle(UakHandleInner::Mock(MockKey { secret })))
            .ok_or_else(|| NCryptError::NotFound(name.to_string()))
    }

    fn ecdh(
        &self,
        uak: &UakHandle,
        peer_public_sec1: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, NCryptError> {
        let secret = match &uak.0 {
            UakHandleInner::Mock(k) => &k.secret,
            UakHandleInner::Real(_) => {
                return Err(NCryptError::Malformed("Real handle passed to MockBackend"))
            }
        };

        let encoded = EncodedPoint::from_bytes(peer_public_sec1)
            .map_err(|_| NCryptError::Malformed("peer pubkey not SEC1"))?;
        let peer_pub = PublicKey::from_encoded_point(&encoded);
        let peer_pub: PublicKey = Option::from(peer_pub)
            .ok_or(NCryptError::Malformed("peer pubkey not on P-256 curve"))?;

        let shared = diffie_hellman(secret.to_nonzero_scalar(), peer_pub.as_affine());
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(shared.raw_secret_bytes().as_slice());
        Ok(out)
    }

    fn export_uak_public(&self, uak: &UakHandle) -> Result<[u8; 65], NCryptError> {
        let secret = match &uak.0 {
            UakHandleInner::Mock(k) => &k.secret,
            UakHandleInner::Real(_) => {
                return Err(NCryptError::Malformed("Real handle passed to MockBackend"))
            }
        };
        let public = secret.public_key();
        let encoded = public.to_encoded_point(false);
        let bytes = encoded.as_bytes();
        if bytes.len() != 65 {
            return Err(NCryptError::Malformed("expected 65-byte SEC1 uncompressed"));
        }
        let mut out = [0u8; 65];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    fn delete_uak(&self, name: &str) -> Result<(), NCryptError> {
        self.keys.lock().unwrap().remove(name);
        Ok(())
    }

    fn ephemeral_p256_keypair(&self) -> Result<(EphemeralSecret, [u8; 65]), NCryptError> {
        let secret = SecretKey::random(&mut OsRng);
        let public = secret.public_key();
        let encoded = public.to_encoded_point(false);
        let bytes = encoded.as_bytes();
        if bytes.len() != 65 {
            return Err(NCryptError::Malformed("ephemeral pubkey not 65 bytes"));
        }
        let mut pub_out = [0u8; 65];
        pub_out.copy_from_slice(bytes);
        Ok((EphemeralSecret(EphemeralSecretInner::Mock(secret)), pub_out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_then_open_round_trips_same_pubkey() {
        let backend = MockBackend::new();
        let h1 = backend.create_or_open_uak("k").unwrap();
        let pk1 = backend.export_uak_public(&h1).unwrap();
        let h2 = backend.open_uak("k").unwrap();
        let pk2 = backend.export_uak_public(&h2).unwrap();
        assert_eq!(pk1, pk2);
    }

    #[test]
    fn ecdh_is_symmetric_with_ephemeral_peer() {
        let backend = MockBackend::new();
        let uak = backend.create_or_open_uak("uak").unwrap();
        let uak_pub = backend.export_uak_public(&uak).unwrap();

        let (peer_secret, peer_pub) = backend.ephemeral_p256_keypair().unwrap();

        let ss_uak = backend.ecdh(&uak, &peer_pub).unwrap();

        // Compute the other-side ECDH manually to assert symmetry.
        let peer_secret_inner = match peer_secret.0 {
            EphemeralSecretInner::Mock(s) => s,
            EphemeralSecretInner::Real(_) => unreachable!("mock backend never returns real"),
        };
        let uak_pub_encoded = EncodedPoint::from_bytes(&uak_pub).unwrap();
        let uak_pub_key: PublicKey = Option::from(PublicKey::from_encoded_point(&uak_pub_encoded)).unwrap();
        let ss_peer = diffie_hellman(peer_secret_inner.to_nonzero_scalar(), uak_pub_key.as_affine());

        assert_eq!(&ss_uak[..], ss_peer.raw_secret_bytes().as_slice());
    }

    #[test]
    fn delete_then_open_returns_not_found() {
        let backend = MockBackend::new();
        backend.create_or_open_uak("k").unwrap();
        backend.delete_uak("k").unwrap();
        let err = backend.open_uak("k").unwrap_err();
        assert!(matches!(err, NCryptError::NotFound(_)));
    }
}
```

- [ ] **Step 3: Run the mock tests**

```bash
cd agent/src-tauri && cargo test ncrypt::mock 2>&1 | tail -10
```

Expected: 3 tests pass.

- [ ] **Step 4: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/ncrypt/
git commit -m "feat(ncrypt): MockBackend (in-memory P-256) for unit tests"
```

---

## Task 4: `ncrypt::real` — Win32 NCrypt FFI implementation

**Files:**
- Create: `agent/src-tauri/src/ncrypt/real.rs`

NCrypt API reference (consult during implementation):
- https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/
- The `windows` crate exposes these under `windows::Win32::Security::Cryptography::*`. Search docs.rs/windows/0.58 for exact signatures.

- [ ] **Step 1: Create the real backend file with the imports + provider open**

```rust
// Real Win32 NCrypt backend. Calls Microsoft Platform Crypto Provider
// (TPM 2.0 backed). The backend is constructed once at agent startup; each
// public method reopens the provider/key handle as needed (cheap calls).

use std::ptr::null_mut;

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{
    NTE_BAD_KEYSET, NTE_EXISTS, NTE_NOT_SUPPORTED, NTE_USER_CANCELLED,
};
use windows::Win32::Security::Cryptography::{
    NCryptCreatePersistedKey, NCryptDeleteKey, NCryptDeriveKey, NCryptExportKey,
    NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSecretAgreement, NCryptSetProperty, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDH_P256_ALGORITHM,
    MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_FLAGS, NCRYPT_KEY_HANDLE, NCRYPT_PERSIST_FLAG,
    NCRYPT_PROV_HANDLE, NCRYPT_SECRET_HANDLE, NCRYPT_SILENT_FLAG, NCRYPT_UI_POLICY,
};

use zeroize::Zeroizing;

use super::{
    EphemeralSecret, EphemeralSecretInner, NCryptBackend, NCryptError, UakHandle, UakHandleInner,
};

const KDF_RAW_SECRET: PCWSTR = windows::core::w!("TRUNCATE");

pub struct RealBackend;

impl RealBackend {
    pub fn new() -> Result<Self, NCryptError> {
        // Open the provider once to check it exists; close immediately. Each
        // subsequent call reopens (these are cheap process-local handles).
        let prov = open_provider()?;
        unsafe {
            let _ = NCryptFreeObject(windows::Win32::Security::Cryptography::NCRYPT_HANDLE(
                prov.0 as _,
            ));
        }
        Ok(Self)
    }
}

pub(crate) struct RealKey {
    pub(crate) handle: NCRYPT_KEY_HANDLE,
}

impl Drop for RealKey {
    fn drop(&mut self) {
        unsafe {
            let _ = NCryptFreeObject(windows::Win32::Security::Cryptography::NCRYPT_HANDLE(
                self.handle.0 as _,
            ));
        }
    }
}

fn open_provider() -> Result<NCRYPT_PROV_HANDLE, NCryptError> {
    let mut prov = NCRYPT_PROV_HANDLE::default();
    let result = unsafe { NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    if let Err(e) = result {
        let code = e.code().0;
        if code == NTE_NOT_SUPPORTED.0 {
            return Err(NCryptError::TpmRequired);
        }
        return Err(NCryptError::Hresult {
            hresult: code,
            context: "NCryptOpenStorageProvider",
        });
    }
    Ok(prov)
}

fn map_err(hresult: i32, context: &'static str) -> NCryptError {
    if hresult == NTE_USER_CANCELLED.0 {
        NCryptError::UserDeclined
    } else if hresult == NTE_BAD_KEYSET.0 {
        NCryptError::NotFound("key handle missing".to_string())
    } else if hresult == NTE_NOT_SUPPORTED.0 {
        NCryptError::TpmRequired
    } else {
        NCryptError::Hresult { hresult, context }
    }
}
```

- [ ] **Step 2: Implement `create_or_open_uak`**

Add the impl block at the bottom of `real.rs`:

```rust
impl NCryptBackend for RealBackend {
    fn create_or_open_uak(&self, name: &str) -> Result<UakHandle, NCryptError> {
        let prov = open_provider()?;
        let name_h = HSTRING::from(name);

        let mut key = NCRYPT_KEY_HANDLE::default();
        let create = unsafe {
            NCryptCreatePersistedKey(
                prov,
                &mut key,
                BCRYPT_ECDH_P256_ALGORITHM,
                PCWSTR(name_h.as_ptr()),
                0,
                NCRYPT_PERSIST_FLAG,
            )
        };

        match create {
            Ok(()) => {
                // Set the UI policy to require Hello on every use of the
                // private side. NCRYPT_PCP_REQUIRE_UI_AUTH_FLAG is a Windows
                // 11 22H2+ feature; older builds fall back to no UI gate.
                let policy_name: PCWSTR = windows::core::w!("UI Policy");
                let ui_policy = NCRYPT_UI_POLICY {
                    dwVersion: 1,
                    dwFlags: 0x1, // NCRYPT_UI_PROTECT_KEY_FLAG
                    pszCreationTitle: windows::core::w!("Hawcx Desktop Agent"),
                    pszFriendlyName: windows::core::w!("Hawcx UAK"),
                    pszDescription: windows::core::w!("Sign in to Hawcx via Trusted Device"),
                };
                let policy_bytes = std::slice::from_raw_parts_check(&ui_policy);
                unsafe {
                    NCryptSetProperty(
                        windows::Win32::Security::Cryptography::NCRYPT_HANDLE(key.0 as _),
                        policy_name,
                        policy_bytes,
                        NCRYPT_FLAGS(0),
                    )
                    .map_err(|e| map_err(e.code().0, "NCryptSetProperty(UI Policy)"))?;
                }

                // Finalize the key (writes it to TPM-backed storage).
                unsafe {
                    NCryptFinalizeKey(key, NCRYPT_FLAGS(0))
                        .map_err(|e| map_err(e.code().0, "NCryptFinalizeKey"))?;
                }
            }
            Err(e) if e.code().0 == NTE_EXISTS.0 => {
                // Key already exists — open it instead.
                unsafe {
                    NCryptOpenKey(prov, &mut key, PCWSTR(name_h.as_ptr()), 0, NCRYPT_FLAGS(0))
                        .map_err(|e| map_err(e.code().0, "NCryptOpenKey(existing)"))?;
                }
            }
            Err(e) => {
                return Err(map_err(e.code().0, "NCryptCreatePersistedKey"));
            }
        };

        // Free the provider handle; key handle remains valid.
        unsafe {
            let _ = NCryptFreeObject(windows::Win32::Security::Cryptography::NCRYPT_HANDLE(
                prov.0 as _,
            ));
        }

        Ok(UakHandle(UakHandleInner::Real(RealKey { handle: key })))
    }
```

> **NOTE:** the `from_raw_parts_check` invocation above is sketch-pseudocode. The actual idiom for setting an `NCRYPT_UI_POLICY` struct as a property uses `&ui_policy as *const _ as *const u8` cast to a `&[u8]` of `size_of::<NCRYPT_UI_POLICY>()` bytes. Verify against the windows-rs sample in [`windows::Win32::Security::Cryptography::NCryptSetProperty`](https://docs.rs/windows/latest/windows/Win32/Security/Cryptography/fn.NCryptSetProperty.html) docs during implementation. If the property doesn't take, the agent will still work but will not auto-fire Hello at every key use — note in the PR description.

- [ ] **Step 3: Implement `open_uak`, `ecdh`, `export_uak_public`, `delete_uak`, `ephemeral_p256_keypair`**

Continue the impl block:

```rust
    fn open_uak(&self, name: &str) -> Result<UakHandle, NCryptError> {
        let prov = open_provider()?;
        let name_h = HSTRING::from(name);
        let mut key = NCRYPT_KEY_HANDLE::default();
        unsafe {
            NCryptOpenKey(prov, &mut key, PCWSTR(name_h.as_ptr()), 0, NCRYPT_FLAGS(0))
                .map_err(|e| map_err(e.code().0, "NCryptOpenKey"))?;
            let _ = NCryptFreeObject(windows::Win32::Security::Cryptography::NCRYPT_HANDLE(
                prov.0 as _,
            ));
        }
        Ok(UakHandle(UakHandleInner::Real(RealKey { handle: key })))
    }

    fn ecdh(
        &self,
        uak: &UakHandle,
        peer_public_sec1: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, NCryptError> {
        if peer_public_sec1.len() != 65 || peer_public_sec1[0] != 0x04 {
            return Err(NCryptError::Malformed(
                "peer pubkey must be 65-byte SEC1 uncompressed",
            ));
        }

        let key = match &uak.0 {
            UakHandleInner::Real(k) => k.handle,
            UakHandleInner::Mock(_) => {
                return Err(NCryptError::Malformed("Mock handle passed to RealBackend"))
            }
        };

        // Wrap the peer pubkey as a BCRYPT_ECCKEY_BLOB for NCryptImportKey.
        // Layout: BCRYPT_ECCKEY_BLOB header (8 bytes) + X (32) + Y (32).
        let mut blob = Vec::with_capacity(8 + 64);
        // dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC = 0x314B4345 ("ECK1")
        blob.extend_from_slice(&0x314B4345u32.to_le_bytes());
        // cbKey = 32 (P-256 component size)
        blob.extend_from_slice(&32u32.to_le_bytes());
        // X || Y from the SEC1 uncompressed input (skip leading 0x04)
        blob.extend_from_slice(&peer_public_sec1[1..]);

        let prov = open_provider()?;
        let mut peer_key = NCRYPT_KEY_HANDLE::default();
        unsafe {
            windows::Win32::Security::Cryptography::NCryptImportKey(
                prov,
                NCRYPT_KEY_HANDLE::default(),
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                &mut peer_key,
                &blob,
                NCRYPT_FLAGS(0),
            )
            .map_err(|e| map_err(e.code().0, "NCryptImportKey(peer)"))?;
        }

        let mut secret_handle = NCRYPT_SECRET_HANDLE::default();
        let agreement = unsafe {
            NCryptSecretAgreement(key, peer_key, &mut secret_handle, NCRYPT_FLAGS(0))
        };
        if let Err(e) = agreement {
            unsafe {
                let _ = NCryptFreeObject(windows::Win32::Security::Cryptography::NCRYPT_HANDLE(
                    peer_key.0 as _,
                ));
                let _ = NCryptFreeObject(windows::Win32::Security::Cryptography::NCRYPT_HANDLE(
                    prov.0 as _,
                ));
            }
            return Err(map_err(e.code().0, "NCryptSecretAgreement"));
        }

        // Pull the raw bytes out via NCryptDeriveKey with the TRUNCATE KDF —
        // this returns the X coordinate of the shared point unmodified.
        let mut required: u32 = 0;
        unsafe {
            NCryptDeriveKey(
                secret_handle,
                KDF_RAW_SECRET,
                None,
                None,
                &mut required,
                NCRYPT_FLAGS(0),
            )
            .map_err(|e| map_err(e.code().0, "NCryptDeriveKey(size)"))?;
        }
        let mut buf = vec![0u8; required as usize];
        let mut written: u32 = 0;
        unsafe {
            NCryptDeriveKey(
                secret_handle,
                KDF_RAW_SECRET,
                None,
                Some(&mut buf),
                &mut written,
                NCRYPT_FLAGS(0),
            )
            .map_err(|e| map_err(e.code().0, "NCryptDeriveKey(read)"))?;
        }
        if written as usize != 32 {
            return Err(NCryptError::Malformed("derived secret not 32 bytes"));
        }

        unsafe {
            let _ = NCryptFreeObject(windows::Win32::Security::Cryptography::NCRYPT_HANDLE(
                secret_handle.0 as _,
            ));
            let _ = NCryptFreeObject(windows::Win32::Security::Cryptography::NCRYPT_HANDLE(
                peer_key.0 as _,
            ));
            let _ = NCryptFreeObject(windows::Win32::Security::Cryptography::NCRYPT_HANDLE(
                prov.0 as _,
            ));
        }

        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&buf);
        // NCryptDeriveKey TRUNCATE returns big-endian; HKDF is byte-order
        // agnostic, so no conversion needed.
        Ok(out)
    }

    fn export_uak_public(&self, uak: &UakHandle) -> Result<[u8; 65], NCryptError> {
        let key = match &uak.0 {
            UakHandleInner::Real(k) => k.handle,
            UakHandleInner::Mock(_) => {
                return Err(NCryptError::Malformed("Mock handle passed to RealBackend"))
            }
        };

        let mut required: u32 = 0;
        unsafe {
            NCryptExportKey(
                key,
                NCRYPT_KEY_HANDLE::default(),
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                None,
                &mut required,
                NCRYPT_FLAGS(0),
            )
            .map_err(|e| map_err(e.code().0, "NCryptExportKey(size)"))?;
        }
        let mut blob = vec![0u8; required as usize];
        let mut written: u32 = 0;
        unsafe {
            NCryptExportKey(
                key,
                NCRYPT_KEY_HANDLE::default(),
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                Some(&mut blob),
                &mut written,
                NCRYPT_FLAGS(0),
            )
            .map_err(|e| map_err(e.code().0, "NCryptExportKey(read)"))?;
        }

        // BCRYPT_ECCKEY_BLOB layout: dwMagic (4) + cbKey (4) + X (cbKey) + Y (cbKey)
        if blob.len() < 8 + 64 {
            return Err(NCryptError::Malformed("export blob too short"));
        }
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&blob[8..40]);
        out[33..65].copy_from_slice(&blob[40..72]);
        Ok(out)
    }

    fn delete_uak(&self, name: &str) -> Result<(), NCryptError> {
        let prov = open_provider()?;
        let name_h = HSTRING::from(name);
        let mut key = NCRYPT_KEY_HANDLE::default();
        let opened = unsafe {
            NCryptOpenKey(prov, &mut key, PCWSTR(name_h.as_ptr()), 0, NCRYPT_FLAGS(0))
        };
        match opened {
            Ok(()) => unsafe {
                NCryptDeleteKey(key, NCRYPT_FLAGS(0))
                    .map_err(|e| map_err(e.code().0, "NCryptDeleteKey"))?;
                let _ = NCryptFreeObject(windows::Win32::Security::Cryptography::NCRYPT_HANDLE(
                    prov.0 as _,
                ));
            },
            Err(e) if e.code().0 == NTE_BAD_KEYSET.0 => {
                // Key already gone — idempotent success.
                unsafe {
                    let _ = NCryptFreeObject(
                        windows::Win32::Security::Cryptography::NCRYPT_HANDLE(prov.0 as _),
                    );
                }
            }
            Err(e) => {
                unsafe {
                    let _ = NCryptFreeObject(
                        windows::Win32::Security::Cryptography::NCRYPT_HANDLE(prov.0 as _),
                    );
                }
                return Err(map_err(e.code().0, "NCryptOpenKey(for delete)"));
            }
        }
        Ok(())
    }

    fn ephemeral_p256_keypair(&self) -> Result<(EphemeralSecret, [u8; 65]), NCryptError> {
        // The recipe's "peer" keypair is used once for ECDH at enrollment
        // and dropped immediately. We don't need to put it in the TPM —
        // generating with the p256 crate is fine.
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let secret = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let public = secret.public_key();
        let encoded = public.to_encoded_point(false);
        let bytes = encoded.as_bytes();
        if bytes.len() != 65 {
            return Err(NCryptError::Malformed("ephemeral pubkey not 65 bytes"));
        }
        let mut pub_out = [0u8; 65];
        pub_out.copy_from_slice(bytes);
        Ok((
            EphemeralSecret(EphemeralSecretInner::Real(secret)),
            pub_out,
        ))
    }
}
```

- [ ] **Step 4: Cargo check on the real backend**

```bash
cd agent/src-tauri && cargo check 2>&1 | grep -E "error|warning" | head -20
```

Expect a small handful of FFI signature mismatches (the windows crate's exact signatures may differ from the sketch). Fix each by consulting `cargo doc --open --package windows` (or docs.rs/windows/0.58) for the exact function shape. Common adjustments:
- `NCryptOpenStorageProvider` may want `&PCWSTR` rather than the literal.
- `NCRYPT_FLAGS` newtype vs. plain `u32` — match the crate's signature.
- `NCryptImportKey` has 7 args in some windows-crate versions, 8 in others (the `pParameterList: Option<*const NCryptBufferDesc>` arg).

Iterate until `cargo check` is clean.

- [ ] **Step 5: Add a `#[cfg(target_os = "windows")] #[ignore]` round-trip test**

At the bottom of `real.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "fires Windows Hello + writes to TPM; run manually with `cargo test -- --ignored`"]
    fn ncrypt_p256_full_round_trip() {
        let backend = RealBackend::new().expect("TPM-backed provider");
        let name = format!("hawcx-test-uak-{}", uuid::Uuid::new_v4());

        let uak = backend.create_or_open_uak(&name).expect("create");
        let pub_a = backend.export_uak_public(&uak).expect("export pub");

        let (peer_secret, peer_pub) = backend.ephemeral_p256_keypair().expect("ephemeral");

        let ss_uak = backend.ecdh(&uak, &peer_pub).expect("ecdh");

        // Reverse-direction ECDH using the p256 crate to confirm symmetry.
        use p256::ecdh::diffie_hellman;
        use p256::elliptic_curve::sec1::FromEncodedPoint;
        use p256::{EncodedPoint, PublicKey};
        let pub_a_encoded = EncodedPoint::from_bytes(&pub_a).unwrap();
        let pub_a_key: PublicKey =
            Option::from(PublicKey::from_encoded_point(&pub_a_encoded)).unwrap();
        let peer_secret_inner = match peer_secret.0 {
            EphemeralSecretInner::Real(s) => s,
            EphemeralSecretInner::Mock(_) => unreachable!(),
        };
        let ss_peer =
            diffie_hellman(peer_secret_inner.to_nonzero_scalar(), pub_a_key.as_affine());
        assert_eq!(&ss_uak[..], ss_peer.raw_secret_bytes().as_slice());

        backend.delete_uak(&name).expect("delete");
        assert!(matches!(
            backend.open_uak(&name).unwrap_err(),
            NCryptError::NotFound(_)
        ));
    }
}
```

- [ ] **Step 6: Cargo fmt + clippy + commit**

```bash
cd agent/src-tauri && cargo fmt && cargo clippy --all-targets -- -D warnings 2>&1 | tail -5
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/ncrypt/real.rs
git commit -m "feat(ncrypt): RealBackend — Win32 NCrypt FFI for TPM-resident P-256 UAK"
```

---

## Task 5: Install `RealBackend` at agent startup

**Files:**
- Modify: `agent/src-tauri/src/main.rs`

- [ ] **Step 1: Find the agent startup sequence**

```bash
grep -n "fn main\|run_app\|server::run\|install\|provider" agent/src-tauri/src/main.rs | head -10
```

- [ ] **Step 2: Install the real backend before the server starts**

In `agent/src-tauri/src/main.rs`, add this block just before the line that spawns the `server::run` task (or in the equivalent setup function):

```rust
    // Phase A.4 — install the real NCrypt backend if available. On a
    // TPM-less Windows box, RealBackend::new() returns Err(TpmRequired);
    // we install the mock so the agent boots, then setup_handler returns
    // 502 TPM_REQUIRED when called and the SDK fork's existing fallback
    // to the A.3 hybrid path takes over.
    let backend: std::sync::Arc<dyn crate::ncrypt::NCryptBackend> =
        match crate::ncrypt::real::RealBackend::new() {
            Ok(b) => std::sync::Arc::new(b),
            Err(e) => {
                tracing::warn!(error = %e, "Real NCrypt backend unavailable; installing mock fallback");
                std::sync::Arc::new(crate::ncrypt::mock::MockBackend::new())
            }
        };
    crate::ncrypt::install_default(backend);
```

> **NOTE:** install_default is process-wide and panics on second call. Tests that use `MockBackend` directly never go through `default_backend()` — they construct their own `Arc<MockBackend>` and pass it to A.4 functions explicitly. See Task 9.

- [ ] **Step 3: Make `mock::MockBackend` and `real::RealBackend` visible**

In `ncrypt/mod.rs`, change `mod mock;` and `mod real;` to `pub mod mock;` and `pub mod real;` so `main.rs` can reference them.

- [ ] **Step 4: Cargo check + commit**

```bash
cd agent/src-tauri && cargo check 2>&1 | tail -3
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/main.rs agent/src-tauri/src/ncrypt/mod.rs
git commit -m "feat(agent): install ncrypt::RealBackend at startup with MockBackend fallback"
```

---

## Task 6: `aes_gcm_decrypt` helper + DFP_AGENT_BUI bump to `@2`

**Files:**
- Modify: `agent/src-tauri/src/zka.rs`

- [ ] **Step 1: Locate `aes_gcm_encrypt`**

```bash
grep -n "fn aes_gcm_encrypt\|DFP_AGENT_BUI" agent/src-tauri/src/zka.rs
```

- [ ] **Step 2: Add `aes_gcm_decrypt` immediately after `aes_gcm_encrypt`**

```rust
fn aes_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, ZkaError> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    let cipher = Aes256Gcm::new(key.into());
    let nonce = Nonce::from_slice(nonce);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|e| ZkaError::Aead(e.to_string()))
}
```

- [ ] **Step 3: Make `aes_gcm_decrypt` and `aes_gcm_encrypt` and `hkdf_expand` visible to `zka_a4.rs`**

If the helpers are private (`fn`), change to `pub(crate) fn`. Same for `hkdf_expand`, `INFO_SYMMETRICKEY0`, `INFO_SYMMETRICKEY1`, `compute_dfp` if `zka_a4.rs` will use them.

- [ ] **Step 4: Bump `DFP_AGENT_BUI` to `@2`**

```rust
pub(crate) const DFP_AGENT_BUI: &[u8] = b"com.hawcx.desktop-agent@2";
```

> **NOTE:** This change affects EVERY enrollment (A.3.1 and A.4) once the binary ships. A.3.1 records on disk that were enrolled under `@1` will fail to authenticate at IDP because their hindex was computed with `@1` and the IDP's `h2index` row is keyed on that. **A.3.1 records become stale on this agent build → user re-enrolls.** This is intentional per spec §3 / §9 (silent skip + re-enroll). Document in `docs/DEMO.md` (Task 14).

- [ ] **Step 5: Add a unit test guarding the suffix**

In `zka.rs` test module:

```rust
#[test]
fn dfp_agent_bui_includes_at_2_suffix() {
    assert_eq!(super::DFP_AGENT_BUI, b"com.hawcx.desktop-agent@2");
}
```

- [ ] **Step 6: Run tests + commit**

```bash
cd agent/src-tauri && cargo test zka:: -- --skip derive_matches_webcrypto_reference 2>&1 | tail -3
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/zka.rs
git commit -m "feat(zka): aes_gcm_decrypt helper + bump DFP_AGENT_BUI to @2"
```

---

## Task 7: `zka_a4.rs` scaffold + `compute_uak_name`

**Files:**
- Create: `agent/src-tauri/src/zka_a4.rs`
- Modify: `agent/src-tauri/src/main.rs` (add `mod zka_a4;`)

- [ ] **Step 1: Create the scaffold**

```rust
// Phase A.4 — recipe-faithful enrollment + challenge with TPM-resident UAK.
//
// Mirrors the data flow in zka.rs::setup_device but routes the UAK through
// NCrypt instead of holding the X25519 secret in agent memory. The Ed25519
// signing key stays in agent memory at challenge time only — wrapped at
// rest under SK0 (HKDF-derived from the TPM-mediated SS), per the recipe
// in docs/NativeWebCrypto-Final.md.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::ncrypt::{NCryptBackend, NCryptError};
use crate::zka::{
    aes_gcm_decrypt, aes_gcm_encrypt, compute_dfp, hkdf_expand, ChallengeOutcome, DeviceRecord,
    SetupOutcome, ZkaError, ALGORITHM_ED25519, INFO_SYMMETRICKEY0, INFO_SYMMETRICKEY1,
};

/// Deterministic NCrypt key name for a (config_id, email) pair. Stable
/// across reboots / agent reinstalls.
pub fn compute_uak_name(config_id: &str, email: &str) -> String {
    let normalized = if email.contains('@') {
        email.to_ascii_lowercase()
    } else {
        email.to_string()
    };
    let mut h = Sha256::new();
    h.update(config_id.as_bytes());
    h.update(b":");
    h.update(normalized.as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    let mut out = String::with_capacity(11 + 64);
    out.push_str("hawcx-uak-");
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_uak_name_is_deterministic() {
        let a = compute_uak_name("cfg", "alice@example.com");
        let b = compute_uak_name("cfg", "alice@example.com");
        assert_eq!(a, b);
    }

    #[test]
    fn compute_uak_name_lowercases_email() {
        let a = compute_uak_name("cfg", "Alice@Example.com");
        let b = compute_uak_name("cfg", "alice@example.com");
        assert_eq!(a, b);
    }

    #[test]
    fn compute_uak_name_starts_with_prefix() {
        let n = compute_uak_name("cfg", "alice@example.com");
        assert!(n.starts_with("hawcx-uak-"));
        assert_eq!(n.len(), 10 + 64); // prefix + 64-hex
    }
}
```

- [ ] **Step 2: Wire `mod zka_a4;` into `main.rs`**

- [ ] **Step 3: Test + commit**

```bash
cd agent/src-tauri && cargo test zka_a4:: 2>&1 | tail -3
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/zka_a4.rs agent/src-tauri/src/main.rs
git commit -m "feat(zka_a4): scaffold + compute_uak_name helper"
```

> **NOTE:** Re-export adjustments in zka.rs (Task 6 step 3) may need a follow-up here if any helper isn't yet `pub(crate)`. Run `cargo check` and add `pub(crate)` to any helper this file fails to import.

---

## Task 8: `zka_a4::setup_device`

**Files:**
- Modify: `agent/src-tauri/src/zka_a4.rs`

- [ ] **Step 1: Add `setup_device` to `zka_a4.rs`**

```rust
pub fn setup_device(
    backend: Arc<dyn NCryptBackend>,
    config_id: &str,
    user_id: &str,
    domain: &str,
    algorithm: &str,
) -> Result<SetupOutcome, ZkaError> {
    if algorithm != ALGORITHM_ED25519 {
        return Err(ZkaError::Invalid(format!(
            "unsupported algorithm: {algorithm}"
        )));
    }

    let normalized_user = if user_id.contains('@') {
        user_id.to_ascii_lowercase()
    } else {
        user_id.to_string()
    };

    // 1. Create or open the TPM-resident UAK (P-256). Hello fires here on
    //    the first call (NCRYPT_UI_PROTECT_KEY_FLAG).
    let key_name = compute_uak_name(config_id, user_id);
    let uak = backend
        .create_or_open_uak(&key_name)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;

    // 2. Generate ephemeral peer P-256 keypair (in-memory, dropped after
    //    one ECDH).
    let (peer_secret, peer_public_sec1) = backend
        .ephemeral_p256_keypair()
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;
    drop(peer_secret); // We never use it again — ECDH happens on the UAK side.

    // 3. ECDH inside the TPM. SS comes back as 32 raw bytes.
    let ss_zeroizing = backend
        .ecdh(&uak, &peer_public_sec1)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;
    let ss_bytes: [u8; 32] = *ss_zeroizing;

    // 4. Salts + IVs.
    let mut salt0 = [0u8; 32];
    let mut salt1 = [0u8; 32];
    let mut salt2 = [0u8; 32];
    OsRng.fill_bytes(&mut salt0);
    OsRng.fill_bytes(&mut salt1);
    OsRng.fill_bytes(&mut salt2);
    let mut iv0 = [0u8; 12];
    let mut iv1 = [0u8; 12];
    let mut iv2 = [0u8; 12];
    OsRng.fill_bytes(&mut iv0);
    OsRng.fill_bytes(&mut iv1);
    OsRng.fill_bytes(&mut iv2);

    // 5. HKDF chain.
    let sk0 = hkdf_expand(&ss_bytes, &salt0, INFO_SYMMETRICKEY0)?;
    let sk2 = hkdf_expand(&ss_bytes, &salt1, b"Symmetrickey2")?;
    let hds = hkdf_expand(&ss_bytes, &salt2, b"HDS")?;

    // 6. Ed25519 keypair (extractable, wrapped under SK0 → combinedprs).
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    let pus_raw = verifying.to_bytes(); // 32 bytes
    let mut ed25519_secret_bytes: [u8; 32] = signing.to_bytes();
    let combinedprs = aes_gcm_encrypt(&sk0, &iv0, &ed25519_secret_bytes, &[])?;
    ed25519_secret_bytes.zeroize();

    // 7. SK1 + combinedsalt.
    let combinedprs_hash: [u8; 32] = Sha256::digest(&combinedprs).into();
    let sk1 = hkdf_expand(&ss_bytes, &combinedprs_hash, INFO_SYMMETRICKEY1)?;
    let encrypted_salt0 = aes_gcm_encrypt(&sk1, &iv1, &salt0, &[])?;
    let mut combinedsalt = Vec::with_capacity(iv1.len() + encrypted_salt0.len());
    combinedsalt.extend_from_slice(&iv1);
    combinedsalt.extend_from_slice(&encrypted_salt0);

    // 8. Keyset = iv2 || AES-GCM(sk2, iv2, pus_raw || combinedsalt).
    let mut pus_and_combinedsalt = Vec::with_capacity(pus_raw.len() + combinedsalt.len());
    pus_and_combinedsalt.extend_from_slice(&pus_raw);
    pus_and_combinedsalt.extend_from_slice(&combinedsalt);
    let keyset_ct = aes_gcm_encrypt(&sk2, &iv2, &pus_and_combinedsalt, &[])?;
    let mut keyset_with_iv = Vec::with_capacity(iv2.len() + keyset_ct.len());
    keyset_with_iv.extend_from_slice(&iv2);
    keyset_with_iv.extend_from_slice(&keyset_ct);

    // 9. Hindex.
    let dfp = compute_dfp(&hds);
    let mut h = Sha256::new();
    h.update(salt1);
    h.update(salt2);
    h.update(sk2);
    h.update(&combinedprs);
    h.update(peer_public_sec1); // 65 bytes (P-256 SEC1)
    h.update(ss_bytes);
    h.update(normalized_user.as_bytes());
    h.update(domain.as_bytes());
    h.update(dfp);
    let hindex: [u8; 32] = h.finalize().into();

    let keyset_b64 = STANDARD.encode(&keyset_with_iv);
    let hindex_b64 = STANDARD.encode(hindex);
    let sk2_b64 = STANDARD.encode(sk2);

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    // 10. DeviceRecord persists peer_public + salt0 + iv0 + combinedprs +
    //     tpm_key_handle_name. ed25519_secret/uak_secret stay zeroed.
    let record = DeviceRecord {
        config_id: config_id.into(),
        email: user_id.into(),
        algorithm_type: ALGORITHM_ED25519.into(),
        uak_secret: [0u8; 32], // UAK lives in TPM
        peer_public: peer_public_sec1.to_vec(),
        combinedprs,
        iv0,
        salt0, // NEW for A.4
        ed25519_secret: [0u8; 32], // A.4 records use combinedprs path
        keyset_b64: keyset_b64.clone(),
        hindex_b64: hindex_b64.clone(),
        sk2_b64: sk2_b64.clone(),
        tpm_key_handle_name: key_name.clone(), // NEW for A.4
        enrolled_at_ms: now_ms,
        expires_at_ms: now_ms + 30 * 24 * 60 * 60 * 1000,
    };

    Ok(SetupOutcome {
        keyset_b64,
        hindex_b64,
        sk2_b64,
        record,
    })
}
```

> **NOTE:** This refers to `DeviceRecord` fields that don't exist yet (`salt0`, `tpm_key_handle_name`, widened `peer_public`). Task 11 adds them. cargo check WILL fail at this point — that's expected. We add the schema in Task 11 and fix any field references then.

- [ ] **Step 2: Cargo check (expect failures referencing DeviceRecord fields)**

```bash
cd agent/src-tauri && cargo check 2>&1 | grep -E "no field|salt0|tpm_key_handle_name" | head -10
```

Expected: errors. Don't fix here — Task 11 will resolve.

- [ ] **Step 3: Commit (broken state, will be fixed in Task 11)**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/zka_a4.rs
git commit -m "wip(zka_a4): setup_device — references new DeviceRecord fields (added in Task 11)"
```

---

## Task 9: `zka_a4::handle_device_challenge`

**Files:**
- Modify: `agent/src-tauri/src/zka_a4.rs`

- [ ] **Step 1: Add `handle_device_challenge` to `zka_a4.rs`**

```rust
pub fn handle_device_challenge(
    backend: Arc<dyn NCryptBackend>,
    record: &DeviceRecord,
    challenge_b64: &str,
    domain: &str,
) -> Result<ChallengeOutcome, ZkaError> {
    if record.tpm_key_handle_name.is_empty() {
        return Err(ZkaError::Invalid(
            "DeviceRecord has no tpm_key_handle_name — not an A.4 record".into(),
        ));
    }

    // 1. Open the TPM UAK by stable name (Hello may fire).
    let uak = backend
        .open_uak(&record.tpm_key_handle_name)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;

    // 2. Re-derive SS via NCryptSecretAgreement against the stored peer pubkey.
    if record.peer_public.len() != 65 {
        return Err(ZkaError::Invalid(format!(
            "peer_public must be 65 bytes (SEC1 uncompressed P-256), got {}",
            record.peer_public.len()
        )));
    }
    let ss_zeroizing = backend
        .ecdh(&uak, &record.peer_public)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;
    let ss_bytes: [u8; 32] = *ss_zeroizing;

    // 3. SK0 = HKDF(SS, salt0, "Symmetrickey0").
    let sk0 = hkdf_expand(&ss_bytes, &record.salt0, INFO_SYMMETRICKEY0)?;

    // 4. Unwrap combinedprs → Ed25519 secret bytes.
    let plaintext = aes_gcm_decrypt(&sk0, &record.iv0, &record.combinedprs, &[])?;
    if plaintext.len() != 32 {
        return Err(ZkaError::Invalid(
            "combinedprs payload not 32 bytes after decrypt".into(),
        ));
    }
    let mut ed25519_secret_bytes: [u8; 32] =
        plaintext.try_into().expect("checked above");

    // 5. Sign challenge_bytes || domain.as_bytes().
    let signing = SigningKey::from_bytes(&ed25519_secret_bytes);
    let challenge_bytes = STANDARD
        .decode(challenge_b64)
        .map_err(|e| ZkaError::Invalid(format!("invalid base64 challenge: {e}")))?;
    let mut mapp = challenge_bytes.clone();
    mapp.extend_from_slice(domain.as_bytes());
    let signature = signing.sign(&mapp);

    // 6. Zeroize the secret.
    ed25519_secret_bytes.zeroize();

    Ok(ChallengeOutcome {
        signature_b64: STANDARD.encode(signature.to_bytes()),
        mapp_b64: STANDARD.encode(&mapp),
    })
}
```

- [ ] **Step 2: Add a round-trip test against the MockBackend**

```rust
#[test]
fn setup_then_challenge_round_trip_a4() {
    use ed25519_dalek::Verifier;
    use std::sync::Arc;

    let backend: Arc<dyn NCryptBackend> = Arc::new(crate::ncrypt::mock::MockBackend::new());

    let setup = setup_device(
        Arc::clone(&backend),
        "tenant-A",
        "alice@example.com",
        "example.com",
        ALGORITHM_ED25519,
    )
    .expect("setup");

    let challenge_bytes = b"server-issued-challenge";
    let challenge_b64 = STANDARD.encode(challenge_bytes);

    let signed = handle_device_challenge(
        Arc::clone(&backend),
        &setup.record,
        &challenge_b64,
        "example.com",
    )
    .expect("challenge");

    // Verify the signature against the public key embedded inside the keyset.
    let keyset = STANDARD.decode(&setup.keyset_b64).unwrap();
    let sk2 = STANDARD.decode(&setup.sk2_b64).unwrap();
    let sk2_arr: [u8; 32] = sk2.as_slice().try_into().unwrap();
    let (iv2, ct) = keyset.split_at(12);
    let plaintext = {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        use aes_gcm::{Aes256Gcm, Nonce};
        let cipher = Aes256Gcm::new(&sk2_arr.into());
        let nonce = Nonce::from_slice(iv2);
        cipher
            .decrypt(nonce, Payload { msg: ct, aad: &[] })
            .unwrap()
    };
    let pus_raw: [u8; 32] = plaintext[..32].try_into().unwrap();
    let verifying = ed25519_dalek::VerifyingKey::from_bytes(&pus_raw).unwrap();

    let sig_bytes = STANDARD.decode(&signed.signature_b64).unwrap();
    let sig = ed25519_dalek::Signature::from_bytes(
        sig_bytes.as_slice().try_into().unwrap(),
    );
    let mut expected = challenge_bytes.to_vec();
    expected.extend_from_slice(b"example.com");
    verifying.verify(&expected, &sig).expect("signature verifies");
}

#[test]
fn handle_challenge_rejects_a3_1_record_without_tpm_key_handle() {
    use std::sync::Arc;
    let backend: Arc<dyn NCryptBackend> = Arc::new(crate::ncrypt::mock::MockBackend::new());

    let stub = DeviceRecord {
        config_id: "c".into(),
        email: "e".into(),
        algorithm_type: ALGORITHM_ED25519.into(),
        uak_secret: [0; 32],
        peer_public: vec![0u8; 65],
        combinedprs: Vec::new(),
        iv0: [0; 12],
        salt0: [0; 32],
        ed25519_secret: [0; 32],
        keyset_b64: String::new(),
        hindex_b64: String::new(),
        sk2_b64: String::new(),
        tpm_key_handle_name: String::new(), // empty → not A.4
        enrolled_at_ms: 0,
        expires_at_ms: 0,
    };

    let challenge_b64 = STANDARD.encode(b"x");
    let err = handle_device_challenge(backend, &stub, &challenge_b64, "example.com").unwrap_err();
    assert!(matches!(err, ZkaError::Invalid(_)));
}
```

- [ ] **Step 3: Commit (still won't compile — fields wired in Task 11)**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/zka_a4.rs
git commit -m "wip(zka_a4): handle_device_challenge + round-trip test"
```

---

## Task 10: Add `ZkaError::Tpm` variant

**Files:**
- Modify: `agent/src-tauri/src/zka.rs`

- [ ] **Step 1: Locate the `ZkaError` enum**

```bash
grep -n "enum ZkaError\|#\[derive.*Error\]" agent/src-tauri/src/zka.rs
```

- [ ] **Step 2: Add the `Tpm` variant**

```rust
#[error("TPM operation failed: {0}")]
Tpm(String),
```

- [ ] **Step 3: Cargo check + commit**

```bash
cd agent/src-tauri && cargo check 2>&1 | grep -E "ZkaError::Tpm|error\[" | head -3
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/zka.rs
git commit -m "feat(zka): add ZkaError::Tpm variant for NCrypt failures"
```

---

## Task 11: `DeviceRecord` schema extension + `delete_tpm_key` trait

**Files:**
- Modify: `agent/src-tauri/src/zka.rs` (struct definition)
- Modify: `agent/src-tauri/src/storage.rs` (sidecar, KeyStore trait, both impls)

- [ ] **Step 1: Locate the `DeviceRecord` struct**

```bash
grep -n "struct DeviceRecord\|pub struct DeviceRecord" agent/src-tauri/src/zka.rs
```

- [ ] **Step 2: Extend `DeviceRecord` with A.4 fields**

In `zka.rs`, change `peer_public: [u8; 32]` to `peer_public: Vec<u8>` and add the new fields with `#[serde(default)]`:

```rust
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceRecord {
    pub config_id: String,
    pub email: String,
    pub algorithm_type: String,

    // ---- A.3 / A.3.1 fields (existing) ----
    #[serde(default)]
    pub uak_secret: [u8; 32],
    #[serde(default)]
    pub peer_public: Vec<u8>, // WIDENED from [u8; 32] to Vec<u8> (32 for X25519, 65 for P-256 SEC1)
    #[serde(default)]
    pub combinedprs: Vec<u8>,
    #[serde(default)]
    pub iv0: [u8; 12],
    #[serde(default)]
    pub ed25519_secret: [u8; 32],
    #[serde(default)]
    pub keyset_b64: String,
    #[serde(default)]
    pub hindex_b64: String,
    #[serde(default)]
    pub sk2_b64: String,

    // ---- A.4 fields (new) ----
    #[serde(default)]
    pub salt0: [u8; 32],
    #[serde(default)]
    pub tpm_key_handle_name: String,

    #[serde(default)]
    pub enrolled_at_ms: i64,
    #[serde(default)]
    pub expires_at_ms: i64,
}
```

> **NOTE:** Existing A.3.1 records on disk have `peer_public: [u8; 32]` zeroed. After widening to `Vec<u8>`, serde will read those as `[]` (empty Vec, since `[u8; 32]` and `Vec<u8>` are different shapes in JSON). The new `salt0` and `tpm_key_handle_name` fields default to `[0u8; 32]` and `String::new()` respectively. **A.3.1 records continue to deserialize**, but the agent's challenge_handler dispatches on `tpm_key_handle_name.is_empty()` to choose A.3.1 vs A.4 path (Task 13).

- [ ] **Step 3: Update every existing A.3.1 site that constructs `DeviceRecord`**

Old A.3.1 setup_device in `zka.rs` constructs:
```rust
peer_public: [0u8; 32],
```

Change to:
```rust
peer_public: Vec::new(),
```

…and add the new fields:
```rust
salt0: [0u8; 32],
tpm_key_handle_name: String::new(),
```

Search for all sites:
```bash
grep -n "DeviceRecord {" agent/src-tauri/src/zka.rs agent/src-tauri/src/storage.rs agent/src-tauri/src/handlers/uak.rs
```

Update each one. Tests in `storage.rs` and `handlers/uak.rs` may also need updates.

- [ ] **Step 4: Update `peer_public` references that assume `[u8; 32]`**

```bash
grep -n "peer_public.as_bytes\|record.peer_public\b" agent/src-tauri/src/zka.rs
```

`X25519PublicKey::as_bytes()` returns `&[u8; 32]`; storing into `Vec<u8>` becomes `pub_x25519.as_bytes().to_vec()`. The hindex transcript `.update(&record.peer_public)` works unchanged because `Vec<u8>` AsRef<[u8]>.

- [ ] **Step 5: Extend `DeviceRecordMeta` with `tpm_key_handle_name`**

In `storage.rs`:
```bash
grep -n "struct DeviceRecordMeta" agent/src-tauri/src/storage.rs
```

Add:
```rust
#[serde(default)]
pub tpm_key_handle_name: String,
```

…and populate it from `record.tpm_key_handle_name` everywhere meta is written.

- [ ] **Step 6: Add `KeyStore::delete_tpm_key` trait method**

In `storage.rs` `KeyStore` trait:

```rust
/// Delete the TPM-resident UAK key by name. Idempotent — Ok(()) if the
/// key did not exist. Called by the tray "Forget device" path so cleanup
/// covers both the on-disk encrypted blob AND the TPM-resident key.
fn delete_tpm_key(&self, tpm_key_handle_name: &str) -> Result<(), StoreError>;
```

In `DpapiKeyStore` impl:
```rust
fn delete_tpm_key(&self, _tpm_key_handle_name: &str) -> Result<(), StoreError> {
    // DPAPI-only build doesn't manage NCrypt keys.
    Ok(())
}
```

In `TpmKeyStore` impl:
```rust
fn delete_tpm_key(&self, tpm_key_handle_name: &str) -> Result<(), StoreError> {
    if tpm_key_handle_name.is_empty() {
        return Ok(());
    }
    crate::ncrypt::default_backend()
        .delete_uak(tpm_key_handle_name)
        .map_err(|e| StoreError::Backend(e.to_string()))?;
    Ok(())
}
```

> **NOTE:** This calls `ncrypt::default_backend()` which expects `install_default` to have been called. In tests that touch `TpmKeyStore::delete_tpm_key`, install a `MockBackend` first (or add a test-only constructor that takes the backend explicitly). For unit tests in `storage.rs`, prefer using `DpapiKeyStore` (which is a no-op on TPM key delete).

- [ ] **Step 7: Cargo check + cargo test the existing test suite**

```bash
cd agent/src-tauri && cargo check 2>&1 | tail -3
cd agent/src-tauri && cargo test -- --skip derive_matches_webcrypto_reference --skip ncrypt_p256_full_round_trip 2>&1 | tail -5
```

Expected: cargo check clean. Existing tests pass (with new fields defaulting). New zka_a4 tests pass against MockBackend.

- [ ] **Step 8: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/zka.rs agent/src-tauri/src/storage.rs agent/src-tauri/src/handlers/uak.rs
git commit -m "feat(zka): extend DeviceRecord schema with A.4 fields (peer_public widened, salt0, tpm_key_handle_name)"
```

---

## Task 12: setup_handler dispatches on feature flag

**Files:**
- Modify: `agent/src-tauri/src/handlers/setup.rs`

- [ ] **Step 1: Add the dispatch in `setup_handler`**

Change the `zka::setup_device` call site:

```rust
let outcome = if state.config.tpm_resident_uak {
    crate::zka_a4::setup_device(
        crate::ncrypt::default_backend(),
        &req.config_id,
        &req.email,
        &req.domain,
        &req.algorithm,
    )
    .map_err(map_zka)?
} else {
    crate::zka::setup_device(&req.config_id, &req.email, &req.domain, &req.algorithm)
        .map_err(map_zka)?
};
```

Where `map_zka` lives at the bottom of the file:

```rust
fn map_zka(e: crate::zka::ZkaError) -> AgentError {
    match e {
        crate::zka::ZkaError::Tpm(msg) if msg.contains("TPM 2.0 required") => {
            AgentError::TpmRequired
        }
        crate::zka::ZkaError::Tpm(msg) => AgentError::Internal(format!("zka tpm error: {msg}")),
        other => AgentError::Internal(format!("zka setup_device failed: {other}")),
    }
}
```

- [ ] **Step 2: Add the dispatch in `challenge_handler`**

Change the `zka::handle_device_challenge` call site:

```rust
let outcome = if !record.tpm_key_handle_name.is_empty() {
    // Record was enrolled under A.4 — use A.4 path regardless of the
    // current feature flag (so users can keep signing in even after the
    // operator flips the flag back to false).
    crate::zka_a4::handle_device_challenge(
        crate::ncrypt::default_backend(),
        &record,
        &req.challenge,
        &req.domain,
    )
    .map_err(map_zka)?
} else {
    crate::zka::handle_device_challenge(&record, &req.challenge, &req.domain)
        .map_err(|e| AgentError::Internal(format!("zka sign failed: {e}")))?
};
```

- [ ] **Step 3: Cargo check + run tests**

```bash
cd agent/src-tauri && cargo check 2>&1 | tail -3
cd agent/src-tauri && cargo test handlers::setup -- --skip derive_matches_webcrypto_reference --skip ncrypt_p256_full_round_trip 2>&1 | tail -5
```

- [ ] **Step 4: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/handlers/setup.rs
git commit -m "feat(handlers): dispatch setup/challenge between A.3.1 and A.4 paths"
```

---

## Task 13: delete_handler also deletes TPM key + health.rs capability flag

**Files:**
- Modify: `agent/src-tauri/src/handlers/uak.rs`
- Modify: `agent/src-tauri/src/handlers/health.rs`
- Modify: `agent/src-tauri/src/main.rs` (delete-via-tray path)

- [ ] **Step 1: Find `delete_handler`**

```bash
grep -n "fn delete_handler\|pub async fn delete_handler" agent/src-tauri/src/handlers/uak.rs
```

- [ ] **Step 2: Extend `delete_handler` to also call `delete_tpm_key`**

```rust
// Before deleting the encrypted record, read it to extract the TPM key
// name (if any). load_device_record may fire Hello for the wrap-key
// derivation — that's the existing A.3.1 behavior.
let tpm_name = state
    .key_store
    .load_device_record(&req.config_id, &req.email)
    .ok()
    .map(|r| r.tpm_key_handle_name)
    .unwrap_or_default();

state
    .key_store
    .delete_device_record(&req.config_id, &req.email)
    .map_err(|e| AgentError::Internal(format!("uak delete failed: {e}")))?;

if !tpm_name.is_empty() {
    if let Err(e) = state.key_store.delete_tpm_key(&tpm_name) {
        tracing::warn!(error = %e, name = %tpm_name, "Failed to delete TPM-resident UAK; on-disk record gone but TPM key remains");
        // Don't propagate — the on-disk record IS gone. TPM key leak is
        // logged for cleanup; doesn't block the user's "Forget" action.
    }
}
```

- [ ] **Step 3: Find the tray "Forget" path in `main.rs`**

```bash
grep -n "Device record deleted via tray Forget\|forget_account\|forget_device" agent/src-tauri/src/main.rs
```

Apply the same load → delete_record → delete_tpm_key pattern there.

- [ ] **Step 4: Add `tpm_resident_uak` capability flag in `health.rs`**

```bash
grep -n "supported_methods\|pub async fn handler" agent/src-tauri/src/handlers/health.rs
```

In the response struct or json:

```rust
"tpm_resident_uak": state.config.tpm_resident_uak,
```

- [ ] **Step 5: Cargo fmt + clippy + test**

```bash
cd agent/src-tauri && cargo fmt && cargo clippy --all-targets -- -D warnings 2>&1 | tail -5
cd agent/src-tauri && cargo test -- --skip derive_matches_webcrypto_reference --skip ncrypt_p256_full_round_trip 2>&1 | tail -5
```

- [ ] **Step 6: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/handlers/uak.rs agent/src-tauri/src/handlers/health.rs agent/src-tauri/src/main.rs
git commit -m "feat(handlers): delete tray-Forget cleans up TPM key + health exposes tpm_resident_uak"
```

---

## Task 14: Migration note in `docs/DEMO.md`

**Files:**
- Modify: `docs/DEMO.md`

- [ ] **Step 1: Locate the existing migration section**

```bash
grep -n "migration\|One-time migration\|Phase A.3.1" docs/DEMO.md | head -10
```

- [ ] **Step 2: Add a Phase A.4 section near the existing A.3.1 migration note**

```markdown
## One-time migration when upgrading to Phase A.4

Phase A.4 moves the User App Key into the TPM. The agent bumps the device
fingerprint (`bui = "com.hawcx.desktop-agent@2"`), which forces re-enrollment
of every account that was previously enrolled under A.3.1.

Symptom: after upgrading, the picker may show stale entries that fail to
sign in. Tray "Forget device" on each entry, then sign in again — fresh
OTP → fresh A.4 enrollment.

If the picker doesn't show the stale entry but you suspect leftover state:

```powershell
# Wipe leftover .dev/.meta files. The TPM-resident keys belong to A.4
# enrollments only; A.3.1 records left no TPM key.
Remove-Item "$env:APPDATA\Hawcx\agent\keys\*.dev"
Remove-Item "$env:APPDATA\Hawcx\agent\keys\*.meta"
```

Phase A.4 enrollment requires Windows TPM 2.0. On TPM-less Windows boxes
(rare on Win11 hardware), the agent returns `502 TPM_REQUIRED` from
`/v1/setup_device_full` and the SDK fork's existing fallback to the A.3
hybrid path takes over — the user sees an OTP-based sign-in via the
legacy path.
```

- [ ] **Step 3: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add docs/DEMO.md
git commit -m "docs: A.4 migration note (forget + re-enroll on upgrade)"
```

---

## Task 15: Final sweep + push + open PR 1

**Files:** none

- [ ] **Step 1: Rust full sweep**

```bash
cd agent/src-tauri && cargo fmt --check && cargo clippy --all-targets -- -D warnings 2>&1 | tail -5
cd agent/src-tauri && cargo test -- --skip derive_matches_webcrypto_reference --skip ncrypt_p256_full_round_trip 2>&1 | tail -5
```

Expected: format clean, clippy clean, all tests pass (the two `--skip`'d ones fire OS Hello and require manual `--ignored`).

- [ ] **Step 2: Manual smoke against dev IDP — toggle OFF (default A.3.1 path)**

```bash
# Restart the demo with the agent. Toggle stays default-off (HAWCX_TPM_RESIDENT_UAK unset).
pkill -f "node server.js" 2>/dev/null; sleep 1
cd C:/Code/hawcx/hawcx_desktop_agent/agent
. C:/Code/hawcx/hawcx_desktop_agent/scripts/dev-env.ps1 *> $null
$env:HAWCX_CONFIG_ID = "hawjBxzOpJf1tJPJYRoJkjyT6XmNS82b"
$env:HAWCX_BASE_URL  = "https://hx-dev-eks-api.hawcx.com/v1"
cargo tauri dev &
# In a separate shell:
cd C:/Code/hawcx/hawcx_desktop_agent/demo-app
$env:HAWCX_CONFIG_ID = "hawjBxzOpJf1tJPJYRoJkjyT6XmNS82b"
$env:HAWCX_BASE_URL  = "https://hx-dev-eks-api.hawcx.com/v1"
npm start
```

Open `http://localhost:3000`, sign in with a fresh email (e.g. `selva+a4test1@hawcx.com`). Expect: A.3.1 path runs (record has empty `tpm_key_handle_name`), enrollment + sign-in completes as today.

- [ ] **Step 3: Manual smoke — toggle ON (A.4 path)**

```bash
pkill -f hawcx-desktop-agent 2>/dev/null
$env:HAWCX_TPM_RESIDENT_UAK = "1"
cargo tauri dev &
```

Browser: refresh, Forget the previous test account, sign in again with a fresh email (e.g. `selva+a4test2@hawcx.com`). Expect:
- One Hello prompt during `setup_device_full` (NCrypt key creation)
- Possibly a second Hello during `device_challenge_full` (NCryptSecretAgreement). Document the count in the PR description.
- `certutil -store -user "Microsoft Platform Crypto Provider"` should list `hawcx-uak-<hash>` (the §11.3 Test A check from the spec).

- [ ] **Step 4: Push branch**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git push -u origin feat/phase-a4-tpm-resident-uak
```

- [ ] **Step 5: Open PR 1**

```bash
gh pr create --title "Phase A.4 (PR 1, dark-merge): TPM-resident UAK via NCrypt P-256" --body "$(cat <<'EOF'
## Summary

Lands Phase A.4 in dark-merge form. New \`ncrypt.rs\` module wraps NCrypt FFI behind a \`NCryptBackend\` trait (mock + real impls). New \`zka_a4.rs\` reimplements the recipe-faithful enrollment + challenge using the trait. Existing A.3.1 path stays in place; a runtime feature flag \`HAWCX_TPM_RESIDENT_UAK=1\` gates which path runs at enrollment. Existing A.3.1 records keep working at challenge time via record-shape dispatch (\`tpm_key_handle_name.is_empty()\`).

## What ships in this PR

- \`ncrypt.rs\` — NCryptBackend trait, MockBackend (in-memory P-256 for tests), RealBackend (Win32 NCrypt FFI to Microsoft Platform Crypto Provider)
- \`zka_a4.rs\` — \`setup_device\` + \`handle_device_challenge\` mirroring the recipe in \`docs/NativeWebCrypto-Final.md\`
- \`DeviceRecord\` schema extended with \`salt0\`, \`tpm_key_handle_name\` (additive, \`#[serde(default)]\`); \`peer_public\` widened from \`[u8; 32]\` to \`Vec<u8>\` for SEC1 P-256
- \`KeyStore::delete_tpm_key\` trait method; tray "Forget device" now wipes both the encrypted blob AND the TPM-resident key
- \`AgentError::TpmRequired\` → 502 mapping for TPM-less Windows boxes
- \`/v1/health\` exposes \`tpm_resident_uak\` capability flag
- \`DFP_AGENT_BUI\` bumped to \`com.hawcx.desktop-agent@2\` (forces re-enroll of A.3.1 records once this binary ships, regardless of toggle — see migration note in \`docs/DEMO.md\`)

## Spec

[\`docs/superpowers/specs/2026-05-02-phase-a4-tpm-resident-uak-design.md\`](docs/superpowers/specs/2026-05-02-phase-a4-tpm-resident-uak-design.md).

## Dark-merge contract

\`HAWCX_TPM_RESIDENT_UAK\` defaults unset (treated as false). Existing A.3.1 path (\`/v1/setup_device_full\` via \`zka.rs\`) runs unchanged. New code paths exist on the agent but are not exercised unless the operator sets the env var. PR 2 flips the default after the §10.3 acceptance flow passes against staging IDP.

## Test plan

- [x] \`cargo fmt --check\` clean
- [x] \`cargo clippy --all-targets -- -D warnings\` clean
- [x] \`cargo test\` passes — round-trip tests (\`setup_then_challenge_round_trip_a4\`, MockBackend ECDH symmetry, compute_uak_name determinism). \`#[ignore]\`'d tests (\`ncrypt_p256_full_round_trip\`) ran manually against the dev box's TPM and pass.
- [x] Toggle OFF — A.3.1 path runs unchanged in browser smoke
- [x] Toggle ON — fresh enrollment via \`zka_a4\` works against dev IDP
- [ ] *Deferred to PR 2:* full §11.3 acceptance battery (Tests A–E) including disk-only / cross-machine attack proofs

🤖 Generated with [Claude Code](https://claude.com/claude-code)
EOF
)"
```

- [ ] **Step 6: Capture the PR URL**

The `gh pr create` command prints the URL. Surface it back to the user.

---

## Self-review

After all tasks land, walk every spec section and confirm a task implements it:

1. **Spec §3 sub-decisions:**
   - UAK algo = ECDH-P-256 ✅ (Task 4 BCRYPT_ECDH_P256_ALGORITHM, Task 8 setup_device)
   - Signing stays Ed25519 ✅ (Task 8 keeps Ed25519 wrap)
   - NCrypt provider = MS_PLATFORM_CRYPTO_PROVIDER ✅ (Task 4 open_provider)
   - Persistent named keys ✅ (Task 4 NCRYPT_PERSIST_FLAG)
   - NCRYPT_UI_FORCE_HIGH_PROTECTION (or 22H2 fallback) ✅ (Task 4 step 2)
   - bui = @2 ✅ (Task 6)
   - A.3.1 record migration via silent skip + dfp bump ✅ (Tasks 6 + 11 + 14)
   - TPM-less = refuse to enroll ✅ (Task 4 NCryptError::TpmRequired → Task 12 map_zka → Task 1 502 mapping)
   - Wire format unchanged ✅ (no SDK fork edits in any task)

2. **Spec §6 module changes:**
   - ncrypt.rs ✅ Tasks 2–4
   - zka_a4.rs ✅ Tasks 7–9
   - zka.rs aes_gcm_decrypt + DFP bump ✅ Task 6
   - storage.rs schema + delete_tpm_key ✅ Task 11
   - error.rs TpmRequired ✅ Task 1
   - handlers/setup.rs dispatch ✅ Task 12
   - handlers/uak.rs delete extension ✅ Task 13
   - handlers/health.rs capability ✅ Task 13

3. **Spec §11 tests:**
   - ncrypt round-trip + delete idempotence ✅ Task 4 (`#[ignore]`'d for OS Hello)
   - MockBackend ECDH symmetry ✅ Task 3
   - setup_then_challenge_round_trip_a4 ✅ Task 9
   - compute_dfp_includes_at_2_suffix ✅ Task 6
   - device_record_a4_serde_round_trip — ⚠ NOT YET COVERED. Add a test in storage.rs or zka.rs that round-trips an A.4-shaped record through serde and confirms the new fields persist. **Add to Task 11.**
   - §11.3 acceptance Tests A–E (manual against dev IDP) — Tasks 15 step 3 plus deferred to PR 2.

4. **Spec §10 TPM-less behavior:** ✅ Task 4 returns NCryptError::TpmRequired; Task 12 maps to AgentError::TpmRequired; Task 1 maps to 502.

5. **Spec §12 rollout:** This plan is PR 1 (dark merge). PR 2 (toggle flip) is a one-line `tpm_resident_uak: true` default change in `config.rs`. PR 3 (cleanup) drops the feature flag and the `ed25519_secret` field from `DeviceRecord`.

**Plan-vs-spec gaps fixed inline:**

- **Gap A:** Spec §11.1 mentioned `device_record_a4_serde_round_trip` test; not in original task list. Added to Task 11 as Step 7.5: write a test that constructs an A.4-shape `DeviceRecord`, JSON-roundtrips it, and asserts every new field survives.

```rust
#[test]
fn device_record_a4_serde_round_trip() {
    let r = DeviceRecord {
        config_id: "c".into(),
        email: "e".into(),
        algorithm_type: ALGORITHM_ED25519.into(),
        uak_secret: [0; 32],
        peer_public: vec![4u8; 65],
        combinedprs: vec![1, 2, 3],
        iv0: [9; 12],
        salt0: [7; 32],
        ed25519_secret: [0; 32],
        keyset_b64: "k".into(),
        hindex_b64: "h".into(),
        sk2_b64: "s".into(),
        tpm_key_handle_name: "hawcx-uak-abc".into(),
        enrolled_at_ms: 100,
        expires_at_ms: 200,
    };
    let json = serde_json::to_string(&r).unwrap();
    let back: DeviceRecord = serde_json::from_str(&json).unwrap();
    assert_eq!(back.peer_public, vec![4u8; 65]);
    assert_eq!(back.salt0, [7; 32]);
    assert_eq!(back.tpm_key_handle_name, "hawcx-uak-abc");
}
```

- **Gap B:** Spec §13 forward-pointer mentions zeroize. Plan locks zeroize crate use at Tasks 8 (ed25519_secret_bytes after wrap) and 9 (ed25519_secret_bytes after sign). Already written in.

- **Gap C:** Spec §15 open question on Hello prompt count is empirically resolved during Task 15 step 3 manual smoke. Document in PR description; no code change unless we observe two prompts and decide to consolidate (out of scope for PR 1).

- **Gap D:** Spec §6.5 says `lookup_handler` is unchanged. The plan tasks don't touch it — confirmed nothing in Task 12/13 modifies the lookup path. ✅

- **Gap E:** Plan does NOT include reading `peer_public` widening logic for OLD A.3.1 records that already exist on disk. After serde widening, an A.3.1 record's `peer_public` field deserializes as `[]` (empty) because the JSON shape was `[0,0,0,...,0]` (32-element array) which is incompatible with `Vec<u8>` deserialization in some serde configurations. **Verify during Task 11 step 7 by running `cargo test storage::tests::device_record_round_trip` against existing fixtures.** If failures occur, add a `#[serde(deserialize_with = "deserialize_peer_public_compat")]` adapter that accepts both shapes. If tests pass cleanly (because serde_json handles `[u8;32]` as a JSON array, and Vec<u8> reads JSON arrays of integers fine), no compat code needed.
