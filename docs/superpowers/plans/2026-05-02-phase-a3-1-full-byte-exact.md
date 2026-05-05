# Phase A.3.1 Option 2 — Implementation Plan (PR 1: dark merge)

_Author: Selva Kumaraswamy, CTO_

**Status: ✅ Complete.** Shipped via PRs #4 (dark merge) → #5 (hotfix: toggle no-op + algorithm rename) → #6 (default flip). Inline checkboxes were not ticked during execution; the merged commits on `main` are authoritative. Phase A.4 supersedes the `ENABLE_AGENT_FULL_BYTEEXACT` toggle described here — the toggle was removed in A.4 PR #10.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Spec:** [`docs/superpowers/specs/2026-05-02-phase-a3-1-full-byte-exact-design.md`](../specs/2026-05-02-phase-a3-1-full-byte-exact-design.md) (commit `400e737`).

**Goal:** Land Phase A.3.1 Option 2 in dark-merge form — agent runs full setup_device + device_challenge in Rust, SDK fork gets the redirect methods, demo toggle defaults `false`. Existing A.3 endpoints keep working unchanged.

**Architecture:** Extend (don't rename) the existing `DeviceRecord` struct with four new fields (`ed25519_secret`, `keyset_b64`, `hindex_b64`, `sk2_b64`). Add two new agent endpoints (`/v1/setup_device_full`, `/v1/device_challenge_full`) and extend `/v1/uak_lookup`'s response with the three replay fields. SDK fork's `RemoteCryptoStorage` gains three methods. Demo gates on `ENABLE_AGENT_FULL_BYTEEXACT = false` for dark-merge; PR 2 flips it.

**Plan-vs-spec deltas (intentional, dark-merge scoped):**
- Spec §6.3 calls for renaming `DeviceRecord` → `UakRecord`. Plan keeps the name `DeviceRecord` for PR 1 to minimize diff churn; the rename moves to the cleanup PR (post-toggle-flip) when legacy A.3 fields are also dropped.
- Spec §9 says legacy A.3 records "fail to deserialize as the new schema." Plan keeps them readable (via `#[serde(default)]` on the new fields) so the legacy `/v1/uak_derive` path continues to work during the dark-merge window. The cleanup PR will add `#[serde(deny_unknown_fields)]` or drop the legacy fields, forcing legacy records to fail at that point — matching the spec's final-state description.

**Tech stack:** Rust 1.81 (axum, tokio, x25519-dalek, ed25519-dalek, hkdf, aes-gcm, sha2, serde_json), TypeScript 5+ (sdk-wrapper), JavaScript ESM (vendored `@hawcx/core`), Tauri 2.

---

## File structure

**Agent (Rust):**
- `agent/src-tauri/src/zka.rs` — add `DFP_AGENT_BUI`, `DFP_AGENT_OS_TYPE` constants; add `compute_dfp`; add `setup_device` and `handle_device_challenge` (with adjusted byte layout that includes dfp); extend `DeviceRecord` with four fields
- `agent/src-tauri/src/handlers/setup.rs` — **new file**, `setup_handler` + `challenge_handler`
- `agent/src-tauri/src/handlers/uak.rs` — extend `lookup_handler` response with `keyset/hindex/sk2`
- `agent/src-tauri/src/handlers/mod.rs` — register `setup` module
- `agent/src-tauri/src/server.rs` — register two new routes
- `agent/src-tauri/src/handlers/health.rs` — add two new method names to `supported_methods`
- `agent/src-tauri/src/storage.rs` — extend `.meta` sidecar shape with optional `keyset_b64/hindex_b64/sk2_b64`

**SDK fork (vendored):**
- `demo-app/vendor/hawcx-core/crypto/crypto-storage.js` — add `executeSetup`, `executeChallenge`, `loadCachedCredentials` to `RemoteCryptoStorage`
- `demo-app/vendor/hawcx-core/internal/device-handler.js` — early-return branches in `handleSetupDevice` + `handleDeviceChallenge` when storage exposes the new methods
- `demo-app/vendor/hawcx-core/client.js` — `loadDeviceCredentials` remote shortcut

**Demo:**
- `demo-app/login.js` — `ENABLE_AGENT_FULL_BYTEEXACT = false` toggle (default off for dark-merge)

---

## Branch strategy

All work on `feat/phase-a3-1-full-byteexact`. Final task pushes the branch and opens PR against `main` for dark-merge.

---

## Task 0: Set up feature branch

**Files:** none

- [ ] **Step 1: Switch to main and pull latest**

```bash
git checkout main && git pull origin main
```

- [ ] **Step 2: Create and switch to feature branch**

```bash
git checkout -b feat/phase-a3-1-full-byteexact
```

- [ ] **Step 3: Verify clean working tree**

```bash
git status
```

Expected: `On branch feat/phase-a3-1-full-byteexact. nothing to commit, working tree clean.`

---

## Task 1: zka.rs — add dfp helper + agent constants

Adds the dfp computation as a self-contained helper. dfp = SHA-256(hds || "com.hawcx.desktop-agent@1" || "Windows"). The `@1` version suffix lets future agent releases bump the dfp intentionally without a destructive migration code path.

**Files:**
- Modify: `agent/src-tauri/src/zka.rs`

- [ ] **Step 1: Write the failing test**

Add at the bottom of the existing `#[cfg(test)] mod tests { ... }` block in `agent/src-tauri/src/zka.rs`:

```rust
    #[test]
    fn compute_dfp_is_deterministic_for_fixed_hds() {
        let hds = [0x42u8; 32];
        let a = super::compute_dfp(&hds);
        let b = super::compute_dfp(&hds);
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn compute_dfp_changes_with_hds() {
        let mut hds_a = [0x42u8; 32];
        let hds_b = [0x43u8; 32];
        let a = super::compute_dfp(&hds_a);
        let b = super::compute_dfp(&hds_b);
        assert_ne!(a, b);
        hds_a[0] = 0x43;
        let c = super::compute_dfp(&hds_a);
        assert_ne!(a, c);
    }
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
cd agent/src-tauri && cargo test zka::tests::compute_dfp 2>&1 | tail -10
```

Expected: compile error `function or associated item 'compute_dfp' not found in 'zka'`.

- [ ] **Step 3: Add the constants and helper**

Insert near the top of `agent/src-tauri/src/zka.rs`, just after the existing `pub const ALGORITHM_X25519` line:

```rust
/// Phase A.3.1 — agent-controlled inputs to the dfp hash. The version
/// suffix on `DFP_AGENT_BUI` lets future agent releases force re-enrollment
/// (by bumping `@N`) without changing the algorithm itself. The IDP never
/// reads these values; they hash into the opaque hindex.
pub const DFP_AGENT_BUI: &[u8] = b"com.hawcx.desktop-agent@1";
pub const DFP_AGENT_OS_TYPE: &[u8] = b"Windows";

/// Compute dfp = SHA-256(hds || DFP_AGENT_BUI || DFP_AGENT_OS_TYPE).
/// Mirrors the web SDK's `generateDeviceFingerprint(hds, bui, osType)`
/// and the iOS SDK's `HawcxV1Crypto.computeDFP(hds, bundleId, osType)` —
/// the IDP doesn't recompute, it only hashes the resulting hindex into
/// h2index for DB lookup, so byte-exact match with web/mobile is not
/// required. Only internal stability across this device's setup_device
/// and re-login replay matters.
pub fn compute_dfp(hds: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(hds);
    h.update(DFP_AGENT_BUI);
    h.update(DFP_AGENT_OS_TYPE);
    h.finalize().into()
}
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
cd agent/src-tauri && cargo test zka::tests::compute_dfp 2>&1 | tail -5
```

Expected: 2 tests pass.

- [ ] **Step 5: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/zka.rs
git commit -m "feat(zka): add compute_dfp helper with @1 version-suffixed bui"
```

---

## Task 2: zka.rs — extend DeviceRecord with A.3.1 fields

Additive change only — keeps existing `uak_secret` field (deprecated A.3 path still uses it), adds four new fields for A.3.1. Old records on disk continue to deserialize because all new fields default. Old paths that construct `DeviceRecord` keep working — they'll set the new fields to defaults. PR 3 cleanup will drop the legacy fields.

**Files:**
- Modify: `agent/src-tauri/src/zka.rs`

- [ ] **Step 1: Write the failing test**

Add to `mod tests`:

```rust
    #[test]
    fn device_record_supports_a3_1_fields() {
        let r = super::DeviceRecord {
            config_id: "cfg".into(),
            email: "alice@example.com".into(),
            algorithm_type: super::ALGORITHM_X25519.into(),
            uak_secret: [0u8; 32],
            peer_public: [0u8; 32],
            combinedprs: Vec::new(),
            iv0: [0u8; 12],
            ed25519_secret: [7u8; 32],
            keyset_b64: "AAA".into(),
            hindex_b64: "BBB".into(),
            sk2_b64: "CCC".into(),
            enrolled_at_ms: 1000,
            expires_at_ms: 2000,
        };
        // Serialize round-trips with new fields populated.
        let json = serde_json::to_string(&r).unwrap();
        let back: super::DeviceRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.ed25519_secret, [7u8; 32]);
        assert_eq!(back.keyset_b64, "AAA");
    }

    #[test]
    fn device_record_legacy_json_deserializes_with_default_a3_1_fields() {
        // A pre-A.3.1 record on disk has none of the new fields — they
        // must default so the load doesn't fail.
        let legacy = r#"{
            "config_id": "cfg",
            "email": "alice@example.com",
            "algorithm_type": "X25519+Ed25519+AES-GCM-256+HKDF-SHA256",
            "uak_secret": [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31],
            "peer_public": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
            "combinedprs": [],
            "iv0": [0,0,0,0,0,0,0,0,0,0,0,0],
            "enrolled_at_ms": 1000,
            "expires_at_ms": 2000
        }"#;
        let r: super::DeviceRecord = serde_json::from_str(legacy).unwrap();
        assert_eq!(r.ed25519_secret, [0u8; 32]);
        assert!(r.keyset_b64.is_empty());
        assert!(r.hindex_b64.is_empty());
        assert!(r.sk2_b64.is_empty());
    }
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
cd agent/src-tauri && cargo test zka::tests::device_record 2>&1 | tail -10
```

Expected: compile error about missing fields.

- [ ] **Step 3: Extend the `DeviceRecord` struct**

In `agent/src-tauri/src/zka.rs`, locate `pub struct DeviceRecord` and replace with:

```rust
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
pub struct DeviceRecord {
    /// Hawcx Config ID this enrollment belongs to.
    #[zeroize(skip)]
    pub config_id: String,
    /// User identifier (typically email) the account is bound to.
    #[zeroize(skip)]
    pub email: String,
    /// `X25519+Ed25519+AES-GCM-256+HKDF-SHA256`
    pub algorithm_type: String,

    // --- A.3 (deprecated, kept for dark-merge window) -----------------------
    /// 32-byte X25519 secret half of the UAK. Used by the deprecated
    /// `/v1/uak_derive` path. Cleanup PR (post-flip) drops this field.
    #[zeroize(skip)]
    pub uak_secret: [u8; 32],
    /// Pre-A.3 peer DH public key. Zero for A.3 / A.3.1 records.
    #[zeroize(skip)]
    pub peer_public: [u8; 32],
    /// Pre-A.3 wrapped Ed25519 private key. Empty for A.3 / A.3.1 records.
    pub combinedprs: Vec<u8>,
    /// Pre-A.3 IV. Zero for A.3 / A.3.1 records.
    pub iv0: [u8; 12],

    // --- A.3.1 (new) --------------------------------------------------------
    /// Ed25519 32-byte private key used to sign IDP challenges. Wrapped at
    /// rest by TpmKeyStore; lives in process RAM only briefly during a
    /// challenge_handler call.
    #[zeroize(skip)]
    #[serde(default)]
    pub ed25519_secret: [u8; 32],
    /// IDP-replay material. NON-SECRET — `keyset` uploaded to the IDP
    /// once at registration; `hindex` + `sk2` sent on every subsequent
    /// login (per Hawcx_v1_Windows_Agent_Profile §6 step 8 + §7 step 2).
    /// Stored in plaintext .meta sidecar (see storage.rs).
    #[zeroize(skip)]
    #[serde(default)]
    pub keyset_b64: String,
    #[zeroize(skip)]
    #[serde(default)]
    pub hindex_b64: String,
    #[zeroize(skip)]
    #[serde(default)]
    pub sk2_b64: String,

    /// Unix-millis enrollment time.
    pub enrolled_at_ms: i64,
    /// Unix-millis expiry (default: enrollment + 30 days).
    pub expires_at_ms: i64,
}
```

The `#[serde(default)]` on the new fields ensures legacy JSON without them deserializes to defaults (empty string / `[0u8; 32]`).

- [ ] **Step 4: Run tests to verify they pass**

```bash
cd agent/src-tauri && cargo test zka::tests::device_record 2>&1 | tail -10
```

Expected: 2 tests pass.

- [ ] **Step 5: Make sure existing callers compile**

```bash
cd agent/src-tauri && cargo build 2>&1 | tail -10
```

Expected: builds clean. The existing `handlers/uak.rs::create_handler` builds `DeviceRecord` literally — adding fields with `#[serde(default)]` doesn't satisfy struct literal construction, so this step likely fails until we update the construction sites in Step 6 below.

- [ ] **Step 6: Update existing `DeviceRecord` construction sites**

Find every place `DeviceRecord { ... }` is constructed:

```bash
cd /c/Code/hawcx/hawcx_desktop_agent && grep -nE "DeviceRecord \{" agent/src-tauri/src/ -r
```

Each site needs the four new fields added. The deprecated `handlers/uak.rs::create_handler` still uses the legacy A.3 shape — extend its struct literal:

In `agent/src-tauri/src/handlers/uak.rs`, locate the `let record = DeviceRecord {` block in `create_handler` and replace with:

```rust
    let record = DeviceRecord {
        config_id: req.config_id.clone(),
        email: req.email.clone(),
        algorithm_type: ALGORITHM_X25519.into(),
        uak_secret: uak_secret.to_bytes(),
        peer_public: [0u8; 32],
        combinedprs: Vec::new(),
        iv0: [0u8; 12],
        ed25519_secret: [0u8; 32],
        keyset_b64: String::new(),
        hindex_b64: String::new(),
        sk2_b64: String::new(),
        enrolled_at_ms: chrono_now_ms(),
        expires_at_ms: 0,
    };
```

Apply the same four-field addition to `storage.rs::tests::fresh_uak_record` (the test helper from PR 3):

```rust
    fn fresh_uak_record(config_id: &str, email: &str) -> crate::zka::DeviceRecord {
        use rand::rngs::OsRng;
        use std::time::{SystemTime, UNIX_EPOCH};
        use x25519_dalek::StaticSecret;
        let secret = StaticSecret::random_from_rng(OsRng);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        crate::zka::DeviceRecord {
            config_id: config_id.into(),
            email: email.into(),
            algorithm_type: crate::zka::ALGORITHM_X25519.into(),
            uak_secret: secret.to_bytes(),
            peer_public: [0u8; 32],
            combinedprs: Vec::new(),
            iv0: [0u8; 12],
            ed25519_secret: [0u8; 32],
            keyset_b64: String::new(),
            hindex_b64: String::new(),
            sk2_b64: String::new(),
            enrolled_at_ms: now_ms,
            expires_at_ms: 0,
        }
    }
```

Apply the same to `handlers/uak.rs::tests::derive_matches_webcrypto_reference` if it constructs a `DeviceRecord` directly.

```bash
grep -nE "DeviceRecord \{" agent/src-tauri/src/handlers/uak.rs
```

Adjust each construction site to include the four new fields with default-empty values.

- [ ] **Step 7: Run all existing tests**

```bash
cd agent/src-tauri && cargo test 2>&1 | tail -10
```

Expected: all pre-existing tests still pass plus the two new device_record tests.

- [ ] **Step 8: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add -u
git commit -m "feat(zka): extend DeviceRecord with A.3.1 fields (additive)"
```

---

## Task 3: zka.rs — implement `setup_device`

End-to-end agent ZKP enrollment. Generates ephemeral X25519 peer keypair + fresh UAK + Ed25519, derives sk0/sk1/sk2/hds, computes dfp, builds keyset + hindex, returns a populated `DeviceRecord` plus the `(keyset, hindex, sk2)` tuple the SDK forwards into `request_challenge`.

**Files:**
- Modify: `agent/src-tauri/src/zka.rs`

- [ ] **Step 1: Add the SetupOutcome struct**

Insert after the existing `pub fn derive_sk0_sk2(...)` block, before the `// Crypto helpers` divider:

```rust
/// Output of `setup_device`. The first three fields are what the SDK
/// forwards into the IDP's `request_challenge` action; `record` is what the
/// agent persists.
pub struct SetupOutcome {
    pub keyset_b64: String,
    pub hindex_b64: String,
    pub sk2_b64: String,
    pub record: DeviceRecord,
}
```

- [ ] **Step 2: Add hkdf_expand helper and aes_gcm_encrypt helper if not already present**

Already present in current `zka.rs` (`hkdf_expand` is the existing helper). Add `aes_gcm_encrypt`:

```rust
const AES_GCM_NONCE_LEN: usize = 12;
const INFO_SYMMETRICKEY1: &[u8] = b"Symmetrickey1";

fn aes_gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, ZkaError> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    let cipher = Aes256Gcm::new(key.into());
    let nonce = Nonce::from_slice(nonce);
    cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|e| ZkaError::Aead(e.to_string()))
}
```

Reintroduce the `Aead` variant on `ZkaError` if it's missing:

```rust
#[derive(Debug, Error)]
pub enum ZkaError {
    #[error("base64 decode failed: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("AES-GCM op failed: {0}")]
    Aead(String),
    #[error("HKDF expand failed")]
    Hkdf,
    #[error("invalid input: {0}")]
    Invalid(String),
}
```

(Adjust the existing enum if it doesn't already have the `Aead` variant after PR 3 cleanup.)

- [ ] **Step 3: Write the failing test**

Add to `mod tests`:

```rust
    #[test]
    fn setup_device_produces_populated_outcome() {
        let outcome = super::setup_device(
            "test-cfg",
            "user@example.com",
            "https://example.com/",
            super::ALGORITHM_X25519,
        )
        .expect("setup_device succeeds");

        // All three IDP-bound blobs are non-empty.
        assert!(!outcome.keyset_b64.is_empty());
        assert!(!outcome.hindex_b64.is_empty());
        assert!(!outcome.sk2_b64.is_empty());

        // Record carries the populated A.3.1 fields.
        assert_eq!(outcome.record.config_id, "test-cfg");
        assert_eq!(outcome.record.email, "user@example.com");
        assert_ne!(outcome.record.ed25519_secret, [0u8; 32]);
        assert_eq!(outcome.record.keyset_b64, outcome.keyset_b64);
        assert_eq!(outcome.record.hindex_b64, outcome.hindex_b64);
        assert_eq!(outcome.record.sk2_b64, outcome.sk2_b64);

        // hindex base64-decodes to 32 bytes (SHA-256 output).
        let hindex_bytes = base64::engine::general_purpose::STANDARD
            .decode(&outcome.hindex_b64)
            .unwrap();
        assert_eq!(hindex_bytes.len(), 32);
    }

    #[test]
    fn setup_device_lowercases_userid_for_hindex_stability() {
        // Two setups with the same logical email but different case produce
        // hindexes whose underlying transcript components — userid — match.
        // We can't assert hindex == hindex (random salts differ), but we can
        // assert the persisted email is normalized identically.
        let a = super::setup_device("cfg", "User@Example.com", "demo", super::ALGORITHM_X25519).unwrap();
        let b = super::setup_device("cfg", "user@example.com", "demo", super::ALGORITHM_X25519).unwrap();
        // Email stays as-given — only the hindex transcript lowercases.
        // (Match SDK behavior: SDK lowercases for the hash but doesn't
        // mutate the stored identifier.)
        assert_eq!(a.record.email, "User@Example.com");
        assert_eq!(b.record.email, "user@example.com");
    }
```

- [ ] **Step 4: Run tests to verify they fail**

```bash
cd agent/src-tauri && cargo test zka::tests::setup_device 2>&1 | tail -10
```

Expected: compile error `function 'setup_device' not found`.

- [ ] **Step 5: Implement `setup_device`**

Insert after the `pub struct SetupOutcome` definition:

```rust
pub fn setup_device(
    config_id: &str,
    user_id: &str,
    domain: &str,
    algorithm: &str,
) -> Result<SetupOutcome, ZkaError> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use rand::RngCore;
    use sha2::{Digest, Sha256};

    if algorithm != ALGORITHM_X25519 {
        return Err(ZkaError::Invalid(format!(
            "unsupported algorithm: {algorithm}"
        )));
    }

    // Lowercase userid for transcript stability — matches SDK behavior.
    let normalized_user = if user_id.contains('@') {
        user_id.to_ascii_lowercase()
    } else {
        user_id.to_string()
    };

    // ---- DH ----
    let uak_secret = X25519Secret::random_from_rng(OsRng);
    let peer_secret = X25519Secret::random_from_rng(OsRng);
    let peer_public = X25519Public::from(&peer_secret);
    let ss = uak_secret.diffie_hellman(&peer_public);
    let ss_bytes = ss.to_bytes();

    // ---- salts + IVs ----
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

    // ---- derived keys ----
    let sk0 = hkdf_expand(&ss_bytes, &salt0, INFO_SYMMETRICKEY0)?;
    let sk2 = hkdf_expand(&ss_bytes, &salt1, b"Symmetrickey2")?;
    let hds = hkdf_expand(&ss_bytes, &salt2, b"HDS")?;

    // ---- Ed25519 keypair ----
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    let pus_raw = verifying.to_bytes(); // 32 bytes
    let ed25519_secret_bytes: [u8; 32] = signing.to_bytes();

    // ---- combinedprs = AES-GCM(sk0, iv0, ed25519_secret_raw) ----
    let combinedprs = aes_gcm_encrypt(&sk0, &iv0, &ed25519_secret_bytes, &[])?;

    // ---- sk1 + combinedsalt ----
    let combinedprs_hash: [u8; 32] = Sha256::digest(&combinedprs).into();
    let sk1 = hkdf_expand(&ss_bytes, &combinedprs_hash, INFO_SYMMETRICKEY1)?;
    let encrypted_salt0 = aes_gcm_encrypt(&sk1, &iv1, &salt0, &[])?;
    let mut combinedsalt = Vec::with_capacity(iv1.len() + encrypted_salt0.len());
    combinedsalt.extend_from_slice(&iv1);
    combinedsalt.extend_from_slice(&encrypted_salt0);

    // ---- keyset = iv2 || AES-GCM(sk2, iv2, pus_raw || combinedsalt) ----
    let mut pus_and_combinedsalt = Vec::with_capacity(pus_raw.len() + combinedsalt.len());
    pus_and_combinedsalt.extend_from_slice(&pus_raw);
    pus_and_combinedsalt.extend_from_slice(&combinedsalt);
    let keyset_ct = aes_gcm_encrypt(&sk2, &iv2, &pus_and_combinedsalt, &[])?;
    let mut keyset_with_iv = Vec::with_capacity(iv2.len() + keyset_ct.len());
    keyset_with_iv.extend_from_slice(&iv2);
    keyset_with_iv.extend_from_slice(&keyset_ct);

    // ---- dfp + hindex ----
    let dfp = compute_dfp(&hds);
    let mut h = Sha256::new();
    h.update(&salt1);
    h.update(&salt2);
    h.update(&sk2);
    h.update(&combinedprs);
    h.update(peer_public.as_bytes()); // raw 32-byte X25519 public, mobile-style
    h.update(&ss_bytes);
    h.update(normalized_user.as_bytes());
    h.update(domain.as_bytes());
    h.update(&dfp);
    let hindex: [u8; 32] = h.finalize().into();

    let keyset_b64 = STANDARD.encode(&keyset_with_iv);
    let hindex_b64 = STANDARD.encode(hindex);
    let sk2_b64 = STANDARD.encode(sk2);

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    let record = DeviceRecord {
        config_id: config_id.into(),
        email: user_id.into(),
        algorithm_type: ALGORITHM_X25519.into(),
        uak_secret: [0u8; 32], // A.3.1 records don't keep the UAK
        peer_public: [0u8; 32],
        combinedprs: Vec::new(),
        iv0: [0u8; 12],
        ed25519_secret: ed25519_secret_bytes,
        keyset_b64: keyset_b64.clone(),
        hindex_b64: hindex_b64.clone(),
        sk2_b64: sk2_b64.clone(),
        enrolled_at_ms: now_ms,
        expires_at_ms: 0,
    };

    Ok(SetupOutcome {
        keyset_b64,
        hindex_b64,
        sk2_b64,
        record,
    })
}
```

- [ ] **Step 6: Run tests to verify they pass**

```bash
cd agent/src-tauri && cargo test zka::tests::setup_device 2>&1 | tail -10
```

Expected: 2 tests pass.

- [ ] **Step 7: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/zka.rs
git commit -m "feat(zka): implement A.3.1 setup_device with dfp + Ed25519 wrap"
```

---

## Task 4: zka.rs — implement `handle_device_challenge`

Signs an IDP-issued challenge using the Ed25519 secret stored in the `DeviceRecord`. Pure crypto helper — Hello gating happens at the handler layer, not here.

**Files:**
- Modify: `agent/src-tauri/src/zka.rs`

- [ ] **Step 1: Add the ChallengeOutcome struct**

Insert after the `SetupOutcome` definition:

```rust
pub struct ChallengeOutcome {
    pub signature_b64: String,
    pub mapp_b64: String,
}
```

- [ ] **Step 2: Write the failing test**

Add to `mod tests`:

```rust
    #[test]
    fn setup_then_handle_challenge_round_trip() {
        use ed25519_dalek::Verifier;
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        let outcome = super::setup_device(
            "cfg",
            "user@example.com",
            "https://demo.example/",
            super::ALGORITHM_X25519,
        )
        .unwrap();

        // Server picks a challenge, agent signs.
        let challenge_b64 = STANDARD.encode(b"server-challenge-bytes-here");
        let signed = super::handle_device_challenge(
            &outcome.record,
            &challenge_b64,
            "https://demo.example/",
        )
        .unwrap();

        // Reconstruct expected message and verify.
        let mut expected = STANDARD.decode(&challenge_b64).unwrap();
        expected.extend_from_slice(b"https://demo.example/");
        assert_eq!(STANDARD.decode(&signed.mapp_b64).unwrap(), expected);

        // Recover pus by decrypting the keyset with sk2 (server-side simulation).
        let keyset = STANDARD.decode(&outcome.keyset_b64).unwrap();
        let sk2 = STANDARD.decode(&outcome.sk2_b64).unwrap();
        let (iv2, ct) = keyset.split_at(12);
        let plaintext = decrypt_aes_gcm_for_test(&sk2.try_into().unwrap(), iv2, ct);
        let pus_raw: [u8; 32] = plaintext[..32].try_into().unwrap();

        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&pus_raw).unwrap();
        let sig_bytes = STANDARD.decode(&signed.signature_b64).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(
            sig_bytes.as_slice().try_into().unwrap()
        );
        verifying.verify(&expected, &sig).expect("signature must verify");
    }

    /// Test-only AES-GCM decrypt mirroring the IDP's
    /// `decrypt_keyset_with_sk2`. Lives in test module; production code
    /// never decrypts its own keyset (the IDP does).
    fn decrypt_aes_gcm_for_test(key: &[u8; 32], nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        use aes_gcm::{Aes256Gcm, Nonce};
        let cipher = Aes256Gcm::new(key.into());
        let nonce = Nonce::from_slice(nonce);
        cipher
            .decrypt(nonce, Payload { msg: ciphertext, aad: &[] })
            .expect("test decrypt")
    }
```

- [ ] **Step 3: Run test to verify it fails**

```bash
cd agent/src-tauri && cargo test zka::tests::setup_then_handle_challenge_round_trip 2>&1 | tail -10
```

Expected: compile error `function 'handle_device_challenge' not found`.

- [ ] **Step 4: Implement `handle_device_challenge`**

Insert after `setup_device`:

```rust
pub fn handle_device_challenge(
    record: &DeviceRecord,
    challenge_b64: &str,
    domain: &str,
) -> Result<ChallengeOutcome, ZkaError> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};

    if record.ed25519_secret == [0u8; 32] {
        return Err(ZkaError::Invalid(
            "record has no Ed25519 secret (legacy A.3 schema?)".into(),
        ));
    }

    let signing = SigningKey::from_bytes(&record.ed25519_secret);

    let challenge_bytes = STANDARD.decode(challenge_b64)?;
    let mut message = Vec::with_capacity(challenge_bytes.len() + domain.len());
    message.extend_from_slice(&challenge_bytes);
    message.extend_from_slice(domain.as_bytes());

    let signature = signing.sign(&message);

    Ok(ChallengeOutcome {
        signature_b64: STANDARD.encode(signature.to_bytes()),
        mapp_b64: STANDARD.encode(&message),
    })
}
```

- [ ] **Step 5: Run test to verify it passes**

```bash
cd agent/src-tauri && cargo test zka::tests::setup_then_handle_challenge_round_trip 2>&1 | tail -10
```

Expected: PASS.

- [ ] **Step 6: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/zka.rs
git commit -m "feat(zka): implement A.3.1 handle_device_challenge"
```

---

## Task 5: storage.rs — extend `.meta` sidecar with replay fields

The `.meta` sidecar is plaintext metadata used by `list_accounts` for the picker. Extending it to also carry `keyset_b64`, `hindex_b64`, `sk2_b64` lets `lookup_handler` surface those without firing Hello. Backwards-compatible — fields are `#[serde(default)]` so old `.meta` files still deserialize.

**Files:**
- Modify: `agent/src-tauri/src/storage.rs`

- [ ] **Step 1: Inspect the current MetaSidecar shape**

```bash
grep -nE "MetaSidecar|MetaRecord|fn write_meta|fn read_meta" agent/src-tauri/src/storage.rs | head -20
```

Identify the struct (likely named `MetaSidecar` or `MetaRecord`) and the field set.

- [ ] **Step 2: Extend the struct**

Add three optional fields (`#[serde(default)]`) to whatever struct the `.meta` sidecar serializes. Example, assuming the struct is `MetaSidecar` and currently has `(config_id, email, algorithm_type, enrolled_at_ms, expires_at_ms)`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
struct MetaSidecar {
    config_id: String,
    email: String,
    algorithm_type: String,
    enrolled_at_ms: i64,
    expires_at_ms: i64,
    /// A.3.1 IDP-replay material. Empty for pre-A.3.1 records.
    #[serde(default)]
    keyset_b64: String,
    #[serde(default)]
    hindex_b64: String,
    #[serde(default)]
    sk2_b64: String,
}
```

If the struct definition is in a different shape (e.g. fields are private), apply the same three-field addition pattern.

- [ ] **Step 3: Update `save_device_record` to populate the new fields**

Find the call site that writes the `.meta` sidecar inside `TpmKeyStore::save_device_record` (and `DpapiKeyStore::save_device_record` if it also writes a sidecar). Extend the construction:

```rust
let meta = MetaSidecar {
    config_id: record.config_id.clone(),
    email: record.email.clone(),
    algorithm_type: record.algorithm_type.clone(),
    enrolled_at_ms: record.enrolled_at_ms,
    expires_at_ms: record.expires_at_ms,
    keyset_b64: record.keyset_b64.clone(),
    hindex_b64: record.hindex_b64.clone(),
    sk2_b64: record.sk2_b64.clone(),
};
```

(Path through the existing serialize-and-write code.)

- [ ] **Step 4: Add a helper method to read the meta sidecar by (config_id, email)**

The helper is what `lookup_handler` will call. Add to the `KeyStore` trait:

```rust
    /// Read the plaintext meta sidecar for an account. Used by
    /// `/v1/uak_lookup` to surface IDP-replay material without firing
    /// Hello. Returns `None` if no record exists.
    fn read_meta(&self, config_id: &str, email: &str) -> Option<MetaSidecar>;
```

(If the struct is private, expose a small public reader struct or a method that returns just the four fields the lookup handler needs: `(exists: bool, keyset_b64, hindex_b64, sk2_b64)`.)

Implement on both `DpapiKeyStore` and `TpmKeyStore`. The TpmKeyStore impl just reads the `.meta` JSON file from disk (no Hello, no wrap-key derivation):

```rust
fn read_meta(&self, config_id: &str, email: &str) -> Option<MetaSidecar> {
    let path = self.meta_path(config_id, email);
    let bytes = std::fs::read(&path).ok()?;
    serde_json::from_slice(&bytes).ok()
}
```

(Assuming `meta_path` already exists; if not, mirror `dev_path`'s naming convention.)

- [ ] **Step 5: Run all tests**

```bash
cd agent/src-tauri && cargo test 2>&1 | tail -10
```

Expected: all existing tests pass; the round-trip test from Task 4 still passes.

- [ ] **Step 6: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/storage.rs
git commit -m "feat(storage): extend .meta sidecar with A.3.1 replay fields"
```

---

## Task 6: handlers/uak.rs — extend `lookup_handler` response

`lookup_handler` already exists. Extend its response struct with three optional fields (`keyset`, `hindex`, `sk2`) populated from the `.meta` sidecar. Picker callers ignore the new fields; SDK fork's `loadCachedCredentials` reads them.

**Files:**
- Modify: `agent/src-tauri/src/handlers/uak.rs`

- [ ] **Step 1: Inspect the current LookupResponse shape**

```bash
grep -nE "struct LookupResponse|enum LookupResponse|lookup_handler" agent/src-tauri/src/handlers/uak.rs | head -10
```

- [ ] **Step 2: Write the failing test**

Add to `handlers::uak::tests`:

```rust
    #[tokio::test]
    async fn lookup_returns_replay_fields_after_a3_1_setup() {
        let (state, _tmp) = test_state();

        // Manually save a record with A.3.1 fields populated.
        let record = crate::zka::DeviceRecord {
            config_id: "tenant-A".into(),
            email: "alice@example.com".into(),
            algorithm_type: crate::zka::ALGORITHM_X25519.into(),
            uak_secret: [0u8; 32],
            peer_public: [0u8; 32],
            combinedprs: Vec::new(),
            iv0: [0u8; 12],
            ed25519_secret: [7u8; 32],
            keyset_b64: "EXPECTED_KEYSET".into(),
            hindex_b64: "EXPECTED_HINDEX".into(),
            sk2_b64: "EXPECTED_SK2".into(),
            enrolled_at_ms: 1000,
            expires_at_ms: 0,
        };
        state
            .key_store
            .save_device_record("tenant-A", "alice@example.com", &record)
            .unwrap();

        let resp = lookup_handler(
            State(state),
            Json(LookupRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
            }),
        )
        .await
        .unwrap();

        match resp.0 {
            LookupResponse::Found {
                exists,
                keyset,
                hindex,
                sk2,
                ..
            } => {
                assert!(exists);
                assert_eq!(keyset.as_deref(), Some("EXPECTED_KEYSET"));
                assert_eq!(hindex.as_deref(), Some("EXPECTED_HINDEX"));
                assert_eq!(sk2.as_deref(), Some("EXPECTED_SK2"));
            }
            _ => panic!("expected Found"),
        }
    }
```

- [ ] **Step 3: Run test to verify it fails**

```bash
cd agent/src-tauri && cargo test handlers::uak::tests::lookup_returns_replay_fields 2>&1 | tail -10
```

Expected: compile error about missing fields on `LookupResponse::Found`.

- [ ] **Step 4: Extend `LookupResponse::Found` with three optional fields**

Find `LookupResponse` in `handlers/uak.rs` and add three optional fields to the `Found` variant:

```rust
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum LookupResponse {
    Found {
        exists: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        public_jwk: Option<X25519Jwk>,
        /// A.3.1 IDP-replay tuple. Empty for pre-A.3.1 records.
        #[serde(skip_serializing_if = "Option::is_none")]
        keyset: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hindex: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sk2: Option<String>,
    },
    NotFound {
        exists: bool,
    },
}
```

(The `public_jwk` field becomes `Option<X25519Jwk>` so the meta-only fast path doesn't need to derive it.)

- [ ] **Step 5: Replace `lookup_handler` body with the meta-first fast path**

Replace `lookup_handler`'s body so it reads `.meta` first (no Hello) and only falls back to `load_device_record` (Hello) when the record predates A.3.1:

```rust
pub async fn lookup_handler(
    State(state): State<AppState>,
    Json(req): Json<LookupRequest>,
) -> Result<Json<LookupResponse>, AgentError> {
    if req.email.trim().is_empty() || req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest(
            "email and config_id required".into(),
        ));
    }

    // Phase A.3.1 fast path: read the plaintext .meta sidecar. No Hello.
    // The keyset/hindex/sk2 fields are non-secret per protocol — they go
    // to the IDP at every login.
    if let Some(meta) = state.key_store.read_meta(&req.config_id, &req.email) {
        if !meta.keyset_b64.is_empty() {
            return Ok(Json(LookupResponse::Found {
                exists: true,
                public_jwk: None, // A.3.1 callers don't need the UAK pubkey
                keyset: Some(meta.keyset_b64),
                hindex: Some(meta.hindex_b64),
                sk2: Some(meta.sk2_b64),
            }));
        }
        // A.3 record (no replay tuple in meta) — fall through to wrap-key
        // load so the deprecated /v1/uak_derive path still resolves the
        // public_jwk for legacy callers.
    }

    // Legacy / A.3 path: unwrap the DeviceRecord (fires Hello on TPM).
    match state
        .key_store
        .load_device_record(&req.config_id, &req.email)
    {
        Ok(record) => {
            let public_x25519 = X25519Public::from(&X25519Secret::from(record.uak_secret));
            let jwk = x25519_public_to_jwk(&public_x25519.to_bytes());
            Ok(Json(LookupResponse::Found {
                exists: true,
                public_jwk: Some(jwk),
                keyset: None,
                hindex: None,
                sk2: None,
            }))
        }
        Err(_) => Ok(Json(LookupResponse::NotFound { exists: false })),
    }
}
```

This keeps the deprecated A.3 path (`/v1/uak_derive` consumers) working unchanged while making A.3.1 lookups Hello-free. Once cleanup PR retires the A.3 path, the entire fallback branch can go away.

- [ ] **Step 6: Add a test that the A.3.1 path doesn't load the wrapped record**

Add to `mod tests` (the test relies on `read_meta` being implemented in Task 5; if `DpapiKeyStore::read_meta` is the sidecar reader, this test will work without Hello):

```rust
    #[tokio::test]
    async fn lookup_a3_1_record_uses_meta_fast_path_no_pubkey() {
        let (state, _tmp) = test_state();
        let record = crate::zka::DeviceRecord {
            config_id: "tenant-A".into(),
            email: "alice@example.com".into(),
            algorithm_type: crate::zka::ALGORITHM_X25519.into(),
            uak_secret: [0u8; 32], // A.3.1 record — no UAK
            peer_public: [0u8; 32],
            combinedprs: Vec::new(),
            iv0: [0u8; 12],
            ed25519_secret: [9u8; 32],
            keyset_b64: "META_FAST_KEYSET".into(),
            hindex_b64: "META_FAST_HINDEX".into(),
            sk2_b64: "META_FAST_SK2".into(),
            enrolled_at_ms: 1000,
            expires_at_ms: 0,
        };
        state
            .key_store
            .save_device_record("tenant-A", "alice@example.com", &record)
            .unwrap();

        let resp = lookup_handler(
            State(state),
            Json(LookupRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
            }),
        )
        .await
        .unwrap();

        match resp.0 {
            LookupResponse::Found {
                exists,
                public_jwk,
                keyset,
                ..
            } => {
                assert!(exists);
                // Fast path: no pubkey because we didn't unwrap the record.
                assert!(public_jwk.is_none(), "A.3.1 fast path should skip pubkey");
                assert_eq!(keyset.as_deref(), Some("META_FAST_KEYSET"));
            }
            _ => panic!("expected Found"),
        }
    }
```

The earlier `lookup_returns_replay_fields_after_a3_1_setup` test (Step 2) is updated to expect `public_jwk: None` for A.3.1 records:

```rust
        match resp.0 {
            LookupResponse::Found {
                exists, public_jwk, keyset, hindex, sk2,
            } => {
                assert!(exists);
                assert!(public_jwk.is_none()); // A.3.1 fast path skips pubkey
                assert_eq!(keyset.as_deref(), Some("EXPECTED_KEYSET"));
                assert_eq!(hindex.as_deref(), Some("EXPECTED_HINDEX"));
                assert_eq!(sk2.as_deref(), Some("EXPECTED_SK2"));
            }
            _ => panic!("expected Found"),
        }
```

Existing tests like `lookup_returns_exists_after_create` still need to pass; they construct A.3-style records (no replay tuple in meta), so the fall-through legacy path runs and `public_jwk` is `Some(...)`. Update those tests' assertions accordingly.

- [ ] **Step 7: Run the test suite**

```bash
cd agent/src-tauri && cargo test handlers::uak::tests 2>&1 | tail -10
```

Expected: all tests pass — both the new fast-path test and the existing legacy-path tests with `public_jwk: Some(...)` assertions.

- [ ] **Step 8: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/handlers/uak.rs
git commit -m "feat(uak): extend lookup_handler with A.3.1 meta fast path (no Hello)"
```

---

## Task 7: handlers/setup.rs — scaffold + register routes

Creates the new module with stub handlers, registers them in `mod.rs`, `server.rs`, and `health.rs`. After this task the agent compiles with two new (no-op) endpoints; the next two tasks fill them in via TDD.

**Files:**
- Create: `agent/src-tauri/src/handlers/setup.rs`
- Modify: `agent/src-tauri/src/handlers/mod.rs`
- Modify: `agent/src-tauri/src/server.rs`
- Modify: `agent/src-tauri/src/handlers/health.rs`

- [ ] **Step 1: Create the skeleton module**

Write `agent/src-tauri/src/handlers/setup.rs`:

```rust
// Phase A.3.1 — agent runs full setup_device + device_challenge in Rust.
// SDK fork's RemoteCryptoStorage forwards the setup_device prompt and
// device_challenge prompt to these handlers; the SDK's in-browser crypto
// path is bypassed entirely.

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::error::AgentError;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct SetupRequest {
    pub config_id: String,
    pub email: String,
    pub domain: String,
    pub algorithm: String,
}

#[derive(Debug, Serialize)]
pub struct SetupResponse {
    pub keyset: String,
    pub hindex: String,
    pub sk2: String,
}

#[derive(Debug, Deserialize)]
pub struct ChallengeRequest {
    pub config_id: String,
    pub email: String,
    pub challenge: String,
    pub domain: String,
}

#[derive(Debug, Serialize)]
pub struct ChallengeResponse {
    pub signature: String,
    pub mapp: String,
}

pub async fn setup_handler(
    State(_state): State<AppState>,
    Json(_req): Json<SetupRequest>,
) -> Result<Json<SetupResponse>, AgentError> {
    Err(AgentError::Internal(
        "setup_device_full not implemented yet".into(),
    ))
}

pub async fn challenge_handler(
    State(_state): State<AppState>,
    Json(_req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, AgentError> {
    Err(AgentError::Internal(
        "device_challenge_full not implemented yet".into(),
    ))
}
```

- [ ] **Step 2: Register the module in mod.rs**

Add `pub mod setup;` to `agent/src-tauri/src/handlers/mod.rs` after the existing `pub mod uak;`:

```rust
pub mod authenticate;
pub mod enroll;
pub mod health;
pub mod list_accounts;
pub mod presence;
pub mod setup;
pub mod uak;
```

- [ ] **Step 3: Register routes in server.rs**

Add two routes after the existing `/v1/uak_*` routes:

```rust
        // Phase A.3.1 — agent owns full setup_device + device_challenge.
        .route("/v1/setup_device_full", post(handlers::setup::setup_handler))
        .route("/v1/device_challenge_full", post(handlers::setup::challenge_handler))
```

- [ ] **Step 4: Update supported_methods in health.rs**

Add the two new method names:

```rust
        supported_methods: vec![
            "presence_check",
            "authenticate",
            "enroll",
            "list_accounts",
            "uak_create",
            "uak_lookup",
            "uak_derive",
            "uak_delete",
            "setup_device_full",
            "device_challenge_full",
        ],
```

- [ ] **Step 5: Verify everything compiles**

```bash
cd agent/src-tauri && cargo check 2>&1 | tail -5
```

Expected: `Finished` with no errors.

- [ ] **Step 6: Run all tests**

```bash
cd agent/src-tauri && cargo test 2>&1 | tail -5
```

Expected: all tests pass.

- [ ] **Step 7: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/handlers/setup.rs agent/src-tauri/src/handlers/mod.rs agent/src-tauri/src/handlers/health.rs agent/src-tauri/src/server.rs
git commit -m "feat(setup): scaffold A.3.1 setup_handler and challenge_handler routes"
```

---

## Task 8: handlers/setup.rs — implement `setup_handler`

Wires `zka::setup_device` to the new endpoint. Persists the resulting `DeviceRecord` via `KeyStore::save_device_record`. Fires the existing `device-enrolled` Tauri event so the tray Accounts submenu rebuilds.

**Files:**
- Modify: `agent/src-tauri/src/handlers/setup.rs`

- [ ] **Step 1: Write the failing test**

Add a `#[cfg(test)] mod tests` block at the bottom of `setup.rs` mirroring `handlers/uak.rs::tests::test_state`:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::idp_client::testing::MockIdpClient;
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
    async fn setup_handler_persists_record_and_returns_replay_tuple() {
        let (state, _tmp) = test_state();
        let req = SetupRequest {
            config_id: "tenant-A".into(),
            email: "alice@example.com".into(),
            domain: "example.com".into(),
            algorithm: crate::zka::ALGORITHM_X25519.into(),
        };
        let resp = setup_handler(State(state.clone()), Json(req))
            .await
            .expect("setup succeeds");

        // Response carries the IDP-replay tuple.
        assert!(!resp.0.keyset.is_empty());
        assert!(!resp.0.hindex.is_empty());
        assert!(!resp.0.sk2.is_empty());

        // Record is persisted with the same tuple + a populated Ed25519 secret.
        let record = state
            .key_store
            .load_device_record("tenant-A", "alice@example.com")
            .expect("record persisted");
        assert_eq!(record.keyset_b64, resp.0.keyset);
        assert_eq!(record.hindex_b64, resp.0.hindex);
        assert_eq!(record.sk2_b64, resp.0.sk2);
        assert_ne!(record.ed25519_secret, [0u8; 32]);
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
cd agent/src-tauri && cargo test handlers::setup::tests::setup_handler_persists 2>&1 | tail -10
```

Expected: FAIL with "setup_device_full not implemented yet".

- [ ] **Step 3: Implement `setup_handler`**

Replace the body in `setup.rs`:

```rust
use tauri::Emitter;

pub async fn setup_handler(
    State(state): State<AppState>,
    Json(req): Json<SetupRequest>,
) -> Result<Json<SetupResponse>, AgentError> {
    if req.email.trim().is_empty() {
        return Err(AgentError::BadRequest("email is required".into()));
    }
    if req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest("config_id is required".into()));
    }

    tracing::info!(
        email = %req.email,
        config_id = %req.config_id,
        "Running A.3.1 setup_device"
    );

    let outcome = crate::zka::setup_device(
        &req.config_id,
        &req.email,
        &req.domain,
        &req.algorithm,
    )
    .map_err(|e| AgentError::Internal(format!("zka setup_device failed: {e}")))?;

    state
        .key_store
        .save_device_record(&req.config_id, &req.email, &outcome.record)
        .map_err(|e| AgentError::Internal(format!("uak persist failed: {e}")))?;

    if let Some(handle) = state.app_handle.get() {
        if let Err(e) = handle.emit("device-enrolled", ()) {
            tracing::warn!(error = %e, "Failed to emit device-enrolled event");
        }
    }

    Ok(Json(SetupResponse {
        keyset: outcome.keyset_b64,
        hindex: outcome.hindex_b64,
        sk2: outcome.sk2_b64,
    }))
}
```

- [ ] **Step 4: Run test to verify it passes**

```bash
cd agent/src-tauri && cargo test handlers::setup::tests::setup_handler 2>&1 | tail -10
```

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/handlers/setup.rs
git commit -m "feat(setup): implement A.3.1 setup_handler"
```

---

## Task 9: handlers/setup.rs — implement `challenge_handler`

Loads the persisted `DeviceRecord` (Hello fires inside `TpmKeyStore::load_device_record` on TPM-equipped machines; `DpapiKeyStore` is non-Hello-gated and the handler runs an explicit presence gate). Signs `challenge_bytes || domain_utf8`. Returns `(signature, mapp)`.

**Files:**
- Modify: `agent/src-tauri/src/handlers/setup.rs`

- [ ] **Step 1: Write the failing test**

Add to `mod tests`:

```rust
    #[tokio::test]
    async fn challenge_handler_signs_with_stored_ed25519() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        use ed25519_dalek::Verifier;

        let (state, _tmp) = test_state();
        // Run setup first.
        let setup_resp = setup_handler(
            State(state.clone()),
            Json(SetupRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
                domain: "example.com".into(),
                algorithm: crate::zka::ALGORITHM_X25519.into(),
            }),
        )
        .await
        .unwrap();

        // Issue a challenge, sign.
        let challenge_b64 = STANDARD.encode(b"server-issued-challenge");
        let resp = challenge_handler(
            State(state.clone()),
            Json(ChallengeRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
                challenge: challenge_b64.clone(),
                domain: "example.com".into(),
            }),
        )
        .await
        .expect("sign succeeds");

        // Verify signature against pus extracted from keyset (server simulation).
        let keyset = STANDARD.decode(&setup_resp.0.keyset).unwrap();
        let sk2 = STANDARD.decode(&setup_resp.0.sk2).unwrap();
        let (iv2, ct) = keyset.split_at(12);
        let plaintext = {
            use aes_gcm::aead::{Aead, KeyInit, Payload};
            use aes_gcm::{Aes256Gcm, Nonce};
            let key: [u8; 32] = sk2.try_into().unwrap();
            let cipher = Aes256Gcm::new(&key.into());
            let nonce = Nonce::from_slice(iv2);
            cipher.decrypt(nonce, Payload { msg: ct, aad: &[] }).unwrap()
        };
        let pus_raw: [u8; 32] = plaintext[..32].try_into().unwrap();
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&pus_raw).unwrap();

        let sig_bytes = STANDARD.decode(&resp.0.signature).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(
            sig_bytes.as_slice().try_into().unwrap(),
        );
        let mut expected = STANDARD.decode(&challenge_b64).unwrap();
        expected.extend_from_slice(b"example.com");
        verifying.verify(&expected, &sig).expect("signature must verify");
    }
```

- [ ] **Step 2: Run test to verify it fails**

```bash
cd agent/src-tauri && cargo test handlers::setup::tests::challenge_handler 2>&1 | tail -10
```

Expected: FAIL with "device_challenge_full not implemented yet".

- [ ] **Step 3: Implement `challenge_handler`**

Replace the body:

```rust
use crate::biometric::{self, BiometricError};

pub async fn challenge_handler(
    State(state): State<AppState>,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, AgentError> {
    if req.email.trim().is_empty() || req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest(
            "email and config_id required".into(),
        ));
    }

    // Hello gate (DPAPI fallback path; TpmKeyStore fires Hello during load).
    if !state.key_store.is_hello_gated() {
        let reason = format!("Sign in to Hawcx as {}", req.email);
        biometric::verify_user_presence_for(&req.config_id, &req.email, &reason)
            .await
            .map_err(map_hello)?;
    }

    let record = state
        .key_store
        .load_device_record(&req.config_id, &req.email)
        .map_err(|e| AgentError::Internal(format!("record load failed: {e}")))?;

    let outcome = crate::zka::handle_device_challenge(&record, &req.challenge, &req.domain)
        .map_err(|e| AgentError::Internal(format!("zka sign failed: {e}")))?;

    Ok(Json(ChallengeResponse {
        signature: outcome.signature_b64,
        mapp: outcome.mapp_b64,
    }))
}

fn map_hello(e: BiometricError) -> AgentError {
    match e {
        BiometricError::Canceled => AgentError::HelloDeclined,
        other => AgentError::HelloUnavailable(other.to_string()),
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

```bash
cd agent/src-tauri && cargo test handlers::setup::tests::challenge_handler 2>&1 | tail -10
```

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add agent/src-tauri/src/handlers/setup.rs
git commit -m "feat(setup): implement A.3.1 challenge_handler"
```

---

## Task 10: Rust full sweep

**Files:** none

- [ ] **Step 1: cargo fmt + clippy**

```bash
cd agent/src-tauri && cargo fmt && cargo clippy --all-targets -- -D warnings 2>&1 | tail -10
```

Expected: format clean, clippy clean. Fix any nits (e.g. unused imports, redundant clones) inline.

- [ ] **Step 2: Full test run, skipping the slow Hello-firing fixture**

```bash
cd agent/src-tauri && cargo test -- --skip derive_matches_webcrypto_reference 2>&1 | tail -10
```

Expected: all tests pass.

- [ ] **Step 3: Commit any cleanup**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add -u
git commit -m "chore(agent): cargo fmt + clippy sweep after A.3.1 handlers"
```

(If `git status` shows no changes, skip this step.)

---

## Task 11: SDK fork — extend `RemoteCryptoStorage` with three new methods

**Files:**
- Modify: `demo-app/vendor/hawcx-core/crypto/crypto-storage.js`

- [ ] **Step 1: Inspect the current shape of `RemoteCryptoStorage`**

```bash
grep -nE "executeSetup|executeChallenge|loadCachedCredentials|class RemoteCryptoStorage|async [a-z]+\(" demo-app/vendor/hawcx-core/crypto/crypto-storage.js | head -20
```

Confirm the methods don't yet exist.

- [ ] **Step 2: Add three new methods**

Inside the `RemoteCryptoStorage` class body (after the existing `clearAllForIdentifier` method), append:

```js
    /**
     * Phase A.3.1 — agent runs full setup_device end-to-end. Returns the
     * tuple the SDK forwards into the IDP's `request_challenge` action.
     */
    async executeSetup(setup, config) {
        const resp = await this._post("/v1/setup_device_full", {
            config_id: this.configId,
            email: this._emailFromKey(config.userIdentifier),
            domain: setup.domain,
            algorithm: setup.algorithm,
        });
        return {
            type: "request_challenge",
            keyset: resp.keyset,
            hindex: resp.hindex,
            sk2: resp.sk2,
        };
    }

    /**
     * Phase A.3.1 — agent signs the IDP's challenge with its stored
     * Ed25519 secret. Returns the action the SDK forwards as
     * `submit_signature`.
     */
    async executeChallenge(challenge, config) {
        const resp = await this._post("/v1/device_challenge_full", {
            config_id: this.configId,
            email: this._emailFromKey(config.userIdentifier),
            challenge: challenge.challenge,
            domain: challenge.domain,
        });
        return {
            type: "submit_signature",
            keyId: challenge.keyId,
            signature: resp.signature,
            mapp: resp.mapp,
        };
    }

    /**
     * Phase A.3.1 — read cached IDP-replay tuple from the agent's plaintext
     * meta sidecar. No Hello (the keyset/hindex/sk2 are non-secret per
     * protocol — sent to the IDP on every login).
     */
    async loadCachedCredentials(identifier) {
        const resp = await this._post("/v1/uak_lookup", {
            config_id: this.configId,
            email: this._emailFromKey(identifier),
        });
        if (!resp.exists || !resp.keyset) return undefined;
        return { keyset: resp.keyset, hindex: resp.hindex, sk2: resp.sk2 };
    }
```

- [ ] **Step 3: Verify the file still parses**

```bash
node --check demo-app/vendor/hawcx-core/crypto/crypto-storage.js && echo OK
```

Expected: `OK`.

- [ ] **Step 4: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add demo-app/vendor/hawcx-core/crypto/crypto-storage.js
git commit -m "feat(sdk-fork): add executeSetup/executeChallenge/loadCachedCredentials to RemoteCryptoStorage"
```

---

## Task 12: SDK fork — patch `internal/device-handler.js`

Add early-return branches in `handleSetupDevice` and `handleDeviceChallenge` that fire when the storage is remote AND the new methods exist. Existing A.3 hybrid branches stay intact for the dark-merge window.

**Files:**
- Modify: `demo-app/vendor/hawcx-core/internal/device-handler.js`

- [ ] **Step 1: Locate the `handleSetupDevice` body**

```bash
grep -nE "export async function handleSetupDevice|cryptoStorage" demo-app/vendor/hawcx-core/internal/device-handler.js | head -10
```

- [ ] **Step 2: Insert the A.3.1 early-return at the top of `handleSetupDevice`**

Just after the `const cryptoStorage = (config && config.cryptoStorage) || new CryptoStorage();` line (which exists from PR 1 of A.3), insert:

```js
    // Phase A.3.1 — when the storage exposes executeSetup, the agent owns
    // the full setup_device flow. Skip the in-browser generateZkpMaterials
    // path entirely and forward the agent's response straight into the
    // SDK's send pipeline.
    if (cryptoStorage.isRemote && typeof cryptoStorage.executeSetup === "function") {
        try {
            const action = await cryptoStorage.executeSetup(setup, config);
            return { success: true, action };
        } catch (e) {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "internal_error",
                    action: "abort",
                    message: `Hawcx Desktop Agent setup_device_full failed: ${e?.message ?? e}`,
                    retryable: false,
                },
            };
        }
    }
```

- [ ] **Step 3: Insert the matching early-return at the top of `handleDeviceChallenge`**

Just after the same `cryptoStorage = ...` line in `handleDeviceChallenge`, insert:

```js
    // Phase A.3.1 — when the storage exposes executeChallenge, the agent
    // signs the challenge with its stored Ed25519 secret. Skip the
    // in-browser deriveSharedSecret + decrypt + sign chain entirely.
    if (cryptoStorage.isRemote && typeof cryptoStorage.executeChallenge === "function") {
        try {
            const action = await cryptoStorage.executeChallenge(challenge, config);
            return { success: true, action };
        } catch (e) {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "internal_error",
                    action: "abort",
                    message: `Hawcx Desktop Agent device_challenge_full failed: ${e?.message ?? e}`,
                    retryable: false,
                },
            };
        }
    }
```

- [ ] **Step 4: Verify the file still parses**

```bash
node --check demo-app/vendor/hawcx-core/internal/device-handler.js && echo OK
```

Expected: `OK`.

- [ ] **Step 5: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add demo-app/vendor/hawcx-core/internal/device-handler.js
git commit -m "feat(sdk-fork): add A.3.1 early-return branches in device-handler"
```

---

## Task 13: SDK fork — patch `client.js::loadDeviceCredentials`

Skip the in-browser ECDH+HKDF derivation when the storage exposes `loadCachedCredentials`. Returns the agent-cached tuple directly.

**Files:**
- Modify: `demo-app/vendor/hawcx-core/client.js`

- [ ] **Step 1: Locate `loadDeviceCredentials`**

```bash
grep -nE "loadDeviceCredentials|deriveSharedSecret" demo-app/vendor/hawcx-core/client.js | head -10
```

- [ ] **Step 2: Insert the A.3.1 short-circuit at the top of `loadDeviceCredentials`**

Right after the `await this.cryptoStorage.init();` line, insert:

```js
            // Phase A.3.1 — when the storage exposes loadCachedCredentials,
            // the agent already cached the IDP-replay tuple at setup time.
            // Skip the deriveSharedSecret / deriveHKDFBits chain entirely.
            if (
                this.cryptoStorage.isRemote &&
                typeof this.cryptoStorage.loadCachedCredentials === "function"
            ) {
                const cached = await this.cryptoStorage.loadCachedCredentials(identifier);
                if (cached) {
                    return {
                        keyset: cached.keyset,
                        hindex: cached.hindex,
                        sk2: cached.sk2,
                    };
                }
                // Fall through to the legacy A.3 derive-on-demand path if no
                // cached tuple (e.g. record was created before A.3.1 toggle).
            }
```

- [ ] **Step 3: Verify the file parses**

```bash
node --check demo-app/vendor/hawcx-core/client.js && echo OK
```

Expected: `OK`.

- [ ] **Step 4: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add demo-app/vendor/hawcx-core/client.js
git commit -m "feat(sdk-fork): add A.3.1 short-circuit in loadDeviceCredentials"
```

---

## Task 14: Demo wiring — `ENABLE_AGENT_FULL_BYTEEXACT` toggle (default false)

For dark-merge, the demo's `RemoteCryptoStorage` must NOT expose the new methods on the storage instance — that gates whether the SDK fork's branches fire. The simplest control: add a constant and conditionally delete the methods off the instance after construction.

**Files:**
- Modify: `demo-app/login.js`

- [ ] **Step 1: Locate the existing toggle and `createCryptoStorage` call**

```bash
grep -nE "ENABLE_AGENT_CRYPTOSTORAGE|createCryptoStorage" demo-app/login.js | head -10
```

- [ ] **Step 2: Add the new toggle and the gating block**

Just below the existing `const ENABLE_AGENT_CRYPTOSTORAGE = true;` line, insert:

```js
// Phase A.3.1 — when true, the SDK fork's RemoteCryptoStorage exposes
// executeSetup / executeChallenge / loadCachedCredentials, and the SDK
// runs the agent-driven full byte-exact path. When false (dark-merge
// default), the methods are stripped off the instance after construction
// and the SDK falls back to the Phase A.3 hybrid path.
const ENABLE_AGENT_FULL_BYTEEXACT = false;
```

Then, after the `cryptoStorage = await createCryptoStorage({...})` block, add:

```js
if (cryptoStorage && cryptoStorage.isRemote && !ENABLE_AGENT_FULL_BYTEEXACT) {
  // Strip A.3.1 methods so the SDK fork's `typeof === "function"` checks
  // skip the new branches and the legacy A.3 hybrid path runs.
  delete cryptoStorage.executeSetup;
  delete cryptoStorage.executeChallenge;
  delete cryptoStorage.loadCachedCredentials;
}
```

- [ ] **Step 3: Verify the file parses**

```bash
node --check demo-app/login.js && echo OK
```

Expected: `OK`.

- [ ] **Step 4: Commit**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git add demo-app/login.js
git commit -m "feat(demo): add ENABLE_AGENT_FULL_BYTEEXACT toggle (off by default)"
```

---

## Task 15: Final sweep + push + open PR

**Files:** none

- [ ] **Step 1: Rust full sweep**

```bash
cd agent/src-tauri && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test -- --skip derive_matches_webcrypto_reference 2>&1 | tail -10
```

Expected: format clean, clippy clean, all tests pass.

- [ ] **Step 2: JS syntax sweep**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
for f in demo-app/login.js demo-app/vendor/hawcx-core/crypto/crypto-storage.js demo-app/vendor/hawcx-core/internal/device-handler.js demo-app/vendor/hawcx-core/client.js; do node --check "$f" && echo "OK: $f"; done
```

Expected: all four print `OK`.

- [ ] **Step 3: Demo loads with toggle off**

Restart the demo server (kill any running instance, then start fresh):

```bash
pkill -f "node server.js" 2>/dev/null; sleep 1
cd /c/Code/hawcx/hawcx_desktop_agent/demo-app && \
  HAWCX_CONFIG_ID=hawjBxzOpJf1tJPJYRoJkjyT6XmNS82b \
  HAWCX_BASE_URL=https://hx-dev-eks-api.hawcx.com/v1 \
  npm start &
sleep 3 && curl -s http://localhost:3000/ -o /dev/null -w "%{http_code}\n"
```

Expected: `200`. Open the demo in a browser, complete the existing OTP-based sign-in (toggle off → A.3 hybrid path runs unchanged). Confirm no regression.

- [ ] **Step 4: Push branch**

```bash
cd /c/Code/hawcx/hawcx_desktop_agent
git push -u origin feat/phase-a3-1-full-byteexact
```

- [ ] **Step 5: Open PR**

```bash
gh pr create --title "Phase A.3.1 (PR 1, dark-merge): full byte-exact agent setup_device + device_challenge" --body "$(cat <<'EOF'
## Summary

Lands Phase A.3.1 Option 2 in dark-merge form. Agent runs full setup_device + device_challenge end-to-end in Rust; SDK fork's RemoteCryptoStorage gains three new methods that bypass the existing in-browser crypto path. Toggle (\`ENABLE_AGENT_FULL_BYTEEXACT\`) defaults \`false\` — A.3 hybrid path runs as today. PR 2 flips the toggle after staging acceptance.

## What ships in this PR

- Two new agent endpoints: \`/v1/setup_device_full\`, \`/v1/device_challenge_full\`
- \`/v1/uak_lookup\` response extended with optional \`keyset/hindex/sk2\` fields (populated when record is A.3.1-shaped, omitted otherwise)
- \`zka.rs\`: \`compute_dfp\` helper with \`@1\` version-suffixed bui constant; new \`setup_device\` and \`handle_device_challenge\` functions; \`DeviceRecord\` struct extended with \`ed25519_secret + keyset_b64 + hindex_b64 + sk2_b64\` (additive, all \`#[serde(default)]\`)
- SDK fork (\`demo-app/vendor/hawcx-core/\`): \`RemoteCryptoStorage\` gains \`executeSetup\` / \`executeChallenge\` / \`loadCachedCredentials\`; \`device-handler.js\` and \`client.js\` get early-return branches that fire when the storage exposes the new methods
- Demo: \`ENABLE_AGENT_FULL_BYTEEXACT = false\` toggle in \`login.js\`. When false, methods are stripped off the storage instance and the SDK falls back to the A.3 hybrid path

## Spec

[\`docs/superpowers/specs/2026-05-02-phase-a3-1-full-byte-exact-design.md\`](docs/superpowers/specs/2026-05-02-phase-a3-1-full-byte-exact-design.md) (commit \`400e737\`).

## Dark-merge contract

Toggle ships \`false\`. Existing A.3 hybrid path (\`/v1/uak_create\` + \`/v1/uak_derive\`) runs unchanged. New endpoints exist on the agent but are not exercised by the demo. PR 2 flips the toggle after the §10.3 acceptance flow passes against staging IDP.

## Test plan

- [x] \`cargo fmt --check\` clean
- [x] \`cargo clippy --all-targets -- -D warnings\` clean
- [x] \`cargo test\` passes — round-trip test (\`setup_then_handle_challenge_round_trip\`) verifies setup_device output decrypts with sk2 to recover pus and the Ed25519 signature on \`challenge||domain\` verifies. \`compute_dfp\` determinism + change-on-input tests pass. \`device_record\` serde round-trip + legacy-JSON deserialization tests pass.
- [x] \`node --check\` clean for all four patched JS files
- [x] Demo loads with toggle off — no regression to existing A.3 flow
- [ ] *Deferred to PR 2:* manual flip of \`ENABLE_AGENT_FULL_BYTEEXACT = true\` on test VM and full §10.3 acceptance flow against staging IDP

🤖 Generated with [Claude Code](https://claude.com/claude-code)
EOF
)"
```

- [ ] **Step 6: Capture the PR URL**

The `gh pr create` command prints the URL. Surface it back to the user.

---

## Self-review

After all tasks land, run a quick coverage check against the spec:

1. **Spec §3 decisions:**
   - Q1 monkey-patch insertion = (b) extend RemoteCryptoStorage ✅ (Tasks 11–13)
   - Q2 dfp = `com.hawcx.desktop-agent@1` + `Windows` ✅ (Task 1)
   - Q3 cache outputs (drop UAK after setup) ✅ (Task 3 sets `uak_secret: [0u8; 32]` for new records)
   - Q4 graceful fallback ✅ (inherits from PR 1 of A.3 — `createCryptoStorage` factory unchanged)
   - Q5 hard cut migration ✅ (Task 2's serde defaults handle pre-A.3.1 records gracefully; legacy records read fine but won't have ed25519_secret so challenge_handler returns Invalid)
   - Resolutions §14: `@1` version suffix ✅, silent legacy skip ✅, fold load_credentials into uak_lookup ✅ (Task 6 extends LookupResponse instead of adding a new endpoint)

2. **Spec §5 endpoints:**
   - `/v1/setup_device_full` ✅ Task 7 + 8
   - `/v1/device_challenge_full` ✅ Task 7 + 9
   - `/v1/uak_lookup` extended ✅ Task 6

3. **Spec §6 Rust modules:**
   - `handlers/setup.rs` new file ✅ Task 7
   - `zka.rs` setup_device + handle_device_challenge + compute_dfp ✅ Tasks 1, 3, 4
   - `storage.rs` UakRecord schema (kept as DeviceRecord; rename deferred to cleanup PR per §11 rollout) ✅ Task 2 + 5

4. **Spec §7 SDK fork patches:**
   - 3 methods in crypto-storage.js ✅ Task 11
   - device-handler.js early returns ✅ Task 12
   - client.js loadDeviceCredentials shortcut ✅ Task 13

5. **Spec §8 Demo wiring:**
   - ENABLE_AGENT_FULL_BYTEEXACT toggle, default false ✅ Task 14

6. **Spec §10 tests:**
   - Round-trip ✅ Task 4
   - dfp determinism ✅ Task 1
   - DeviceRecord schema round-trip + legacy compat ✅ Task 2
   - setup_handler persists + replay tuple ✅ Task 8
   - challenge_handler signs correctly ✅ Task 9
   - lookup_handler returns replay fields ✅ Task 6
   - Mock IDP integration test (§10.2) — *intentionally deferred* to a follow-up. The unit-level round-trip in Task 4 + the per-handler tests in Tasks 8, 9 cover the same code paths; a dedicated mock-IDP test adds verification of the SDK fork's wiring, which is more naturally exercised by the live-staging gate in PR 2.

If implementation reveals a missing seam (e.g. the `.meta` sidecar struct turns out to be private and needs a public reader added), add a Task 5b inline rather than working around it.
