# Phase A.4 — TPM-resident UAK via NCrypt (P-256 ECDH)

**Status:** approved
**Author:** Selva Kumaraswamy, CTO
**Drafted via:** brainstormed with Claude on 2026-05-02
**Replaces:** the in-memory X25519 UAK lifecycle in `zka.rs::setup_device` (introduced in Phase A.3.1, currently on `main` after PR #4/#5/#6).

---

## 1. Goal

Move the User App Key (UAK) — the ECDH private key the recipe binds the device credential to — from agent userland into the Windows TPM. The UAK private bytes must never appear in any agent process memory. ECDH is performed inside the TPM via `NCryptSecretAgreement`; the agent only ever sees the resulting shared secret.

This makes the on-disk `DeviceRecord` insufficient on its own to authenticate against the IDP — an attacker who copies the file off the disk still cannot recompute the ECDH shared secret without physical access to the TPM that minted the key.

## 2. Non-goals

- **Algorithm change on the wire.** The IDP at [`hx_auth/app/auth/methods/zkp_device.py:212`](C:/Code/hawcx/hx_auth/app/auth/methods/zkp_device.py) calls `verify_ed25519_signature` directly with no algorithm dispatch. The wire `algorithm: "Ed25519"` (signing) is unchanged. Only the *internal* UAK ECDH algorithm changes from X25519 to P-256.
- **SDK or IDP coordination.** Zero changes to `@hawcx/core` or `hx_auth`. Same agent-upstream-invariant principle that A.3.1 established.
- **Roaming the TPM key.** TPM keys are device-bound by design; switching desktops means re-enroll. Out of scope.
- **Replacing the existing `tpm.rs` Hello-gated wrap layer for `combinedprs`.** The signing key (Ed25519) stays extractable per the recipe, wrapped under SK0. We can fold the AES wrap into NCrypt later; A.4 keeps it as-is.
- **TPM-less production fallback.** POC refuses to enroll on TPM-less Windows; production-grade software-KSP fallback is deferred (see §10).

## 3. Sub-decisions (locked during scoping)

| Q | Decision |
|---|---|
| **UAK algorithm** | **ECDH-P-256.** Microsoft's `MS_PLATFORM_KEY_STORAGE_PROVIDER` (TPM-bound) does not support 25519 curves on any current Windows TPM 2.0 chip. P-256 is the only TPM-mandated ECDH curve. |
| **Signing algorithm** | **Ed25519, unchanged.** Required by the IDP. The recipe makes the signing key extractable and wraps it under SK0 → no TPM involvement for signing. |
| **NCrypt provider** | `MS_PLATFORM_KEY_STORAGE_PROVIDER` (`"Microsoft Platform Crypto Provider"`). |
| **Key persistence** | Persistent (`NCRYPT_PERSIST_FLAG`). One named key per `(config_id, email)`, name = `hawcx-uak-<sha256(config_id+email).hex>` (lowercase hex, 64 chars). Survives agent restart, Windows reboot, agent reinstall. |
| **Key use ACL** | `NCRYPT_UI_FORCE_HIGH_PROTECTION` flag set at key creation. The OS prompts for Hello on every operation that touches the private side (effectively every login). The existing presence cache in `biometric.rs` does NOT cover this prompt — it's enforced by the OS at the NCrypt layer. UX consequence: one Hello prompt per login, fired by the OS not the agent. |
| **Architectural model** | **TPM-bound at challenge time.** The cached `(keyset, hindex, sk2)` IDP-replay tuple from A.3.1 is preserved — `/v1/uak_lookup` remains a no-Hello fast path. The TPM UAK is only invoked when signing the IDP's challenge: `NCryptSecretAgreement` re-derives SS at that step, which derives SK0 to unwrap `combinedprs` (the recipe-faithful AES-GCM-wrapped Ed25519 secret) before the signature is produced. Without TPM access, an attacker with the on-disk `.dev` + `.meta` files can pass the lookup step but cannot pass the challenge step. |
| **`dfp` BUI suffix** | Bump `bui = "com.hawcx.desktop-agent@2"`. The ECDH algorithm change makes A.3.1 records (X25519-derived SS) and A.4 records (P-256-derived SS) cryptographically incompatible — `hindex` would diverge for the same `(email, config_id)`. The `@2` suffix uses the version-rotation mechanism A.3.1 already established to force re-enrollment. |
| **A.3.1 record migration** | **Silent skip on load.** Schema mismatch (no `tpm_key_handle_name` field) surfaces as `Err(StoreError::Format)` from `load_device_record`. Picker filters it out; sign-in falls through to fresh enrollment. Same UX as A.3 → A.3.1. |
| **TPM-less Windows POC behavior** | **Refuse to enroll.** Agent returns `502 TPM_REQUIRED` from `/v1/setup_device_full` when NCrypt platform-provider key creation fails with `NTE_NOT_SUPPORTED`. SDK fork's existing fallback to A.3 hybrid path takes over (still wired post-A.3.1). |
| **Wire format** | Zero changes. `algorithm: "Ed25519"`, `algorithm_type: "Ed25519"` on `DeviceRecord`. The IDP's `(keyset, hindex, sk2)` view is identical to A.3.1; only how the agent generates them changes. |

## 4. Architecture

### 4.1 What's in the TPM vs in agent memory

```
TPM (NCrypt platform provider, persistent named key per account):
  - UAK_PRIV (P-256, NCRYPT_TPM_LOADED_KEY, NCRYPT_UI_FORCE_HIGH_PROTECTION)

Agent userland — recomputed at each challenge, never persisted in plaintext:
  - SS = NCryptSecretAgreement(UAK_PRIV, peer_public)  ← raw 32 bytes
  - SK0 = HKDF(SS, salt0, "Symmetrickey0")
  - Ed25519 secret = AES-GCM-decrypt(combinedprs, sk0, iv0)

Agent on-disk (DeviceRecord, AES-GCM-wrapped under tpm.rs Hello-gated AES key):
  - peer_public_b64        (P-256 uncompressed pubkey, 65 bytes)
  - salt0                  (random 32 bytes)
  - iv0                    (random 12 bytes)
  - combinedprs_b64        (Ed25519 secret wrapped with SK0)
  - tpm_key_handle_name    (deterministic NCrypt key name for the UAK)
  - algorithm_type: "Ed25519"
  - enrolled_at_ms, expires_at_ms
  - DROPPED from A.3.1:    ed25519_secret (now lives wrapped inside combinedprs)
                           uak_secret     (now in TPM, never in DeviceRecord)

Agent on-disk (.meta plaintext sidecar — unchanged from A.3.1):
  - email, config_id, algorithm_type, enrolled/expires
  - keyset_b64, hindex_b64, sk2_b64    (cached IDP-replay tuple — STAYS)

Salts/IVs that exist only inside enrollment scope (not stored, not needed
at challenge time): salt1, salt2, iv1, iv2. They live embedded in the
already-cached keyset blob — the IDP returns combinedsalt at challenge
time if the SDK ever needs salt0 mid-flow, but our agent doesn't because
salt0 is on disk.
```

### 4.2 Data flow

**Enrollment (`/v1/setup_device_full`):**
```
NCryptCreatePersistedKey(P-256, persistent, named, NCRYPT_UI_FORCE_HIGH_PROTECTION)
  → UAK in TPM (Hello fires once for OS-level prompt confirmation)
Generate ephemeral peer P-256 keypair in agent memory
NCryptSecretAgreement(UAK, peer_public_sec1) + NCryptDeriveKey(NCRYPT_KDF_RAW_SECRET)
  → 32-byte SS bytes
Recipe HKDF chain → SK0/SK1/SK2/HDS
Generate Ed25519 keypair in agent memory; wrap secret with SK0+iv0 → combinedprs
Compute keyset, hindex per recipe (uses peer_public_sec1 in transcript)
Drop ephemeral peer secret + Ed25519 secret from memory
Persist DeviceRecord {peer_public, salt0, iv0, combinedprs, tpm_key_handle_name, ...}
Cache (keyset_b64, hindex_b64, sk2_b64) in .meta
Respond with the same triple in-band
```

**Lookup (`/v1/uak_lookup`):**
```
Read .meta → return cached (keyset, hindex, sk2)  ← unchanged from A.3.1
NO Hello, NO TPM access on this path.
```

**Challenge (`/v1/device_challenge_full`):**
```
Existing tpm.rs Hello gate fires (KeyCredentialManager wrap-key derivation)
Load DeviceRecord (decrypted by tpm.rs AES envelope)
Open TPM UAK by name  ← NCrypt prompt may fire (see §15 — empirically TBD)
NCryptSecretAgreement(UAK, peer_public) → SS
HKDF(SS, salt0, "Symmetrickey0") → SK0
AES-GCM-decrypt(combinedprs, sk0, iv0) → ed25519_secret_bytes
Sign challenge_bytes || domain.utf8() with Ed25519
Drop SS, SK0, ed25519_secret from memory
Respond with {signature, mapp}
```

The SDK never observes that the storage shape changed. The wire-format response of every endpoint is byte-identical to A.3.1.

## 5. Endpoint disposition

| Endpoint | A.4 status | Notes |
|---|---|---|
| `/v1/setup_device_full` | KEEP, internals change | Now creates a persistent NCrypt P-256 key. Wraps Ed25519 secret in `combinedprs`. Returns same shape. |
| `/v1/device_challenge_full` | KEEP, internals change | Opens TPM UAK + NCryptSecretAgreement → SS → SK0 → unwraps `combinedprs` → signs. |
| `/v1/uak_lookup` | KEEP, **unchanged** | Reads cached `(keyset, hindex, sk2)` from `.meta`. No Hello, no TPM access. |
| `/v1/uak_create`, `/v1/uak_derive` | DEPRECATED in A.3.1 PR 3 cleanup; not touched here. | |
| `/v1/uak_delete` | KEEP, extended | Now also calls `NCryptDeleteKey(tpm_key_handle_name)`. |
| `/v1/list_accounts` | KEEP, unchanged | Reads `.meta` sidecars. |
| `/v1/health` | KEEP, supported_methods extended | Add `"tpm_resident_uak"` capability flag (so demo telemetry can show whether A.4 is active). |

## 6. Rust module changes

Estimated patch surface: **~600 LOC across 4 files + 1 new module.**

### 6.1 New: `agent/src-tauri/src/ncrypt.rs` (~250 LOC)

Self-contained NCrypt P-256 wrapper. Public surface:

```rust
pub struct UakHandle { /* opaque, holds NCRYPT_KEY_HANDLE */ }

#[derive(Debug, Error)]
pub enum NCryptError {
    #[error("Microsoft Platform Crypto Provider unavailable on this device — TPM_REQUIRED")]
    TpmRequired,
    #[error("NCrypt operation failed: 0x{0:08X}")]
    Hresult(i32),
    #[error("Hello declined or device locked out")]
    UserDeclined,
    #[error("malformed key material")]
    Malformed,
}

/// Open the platform provider once at startup. Returns Err(TpmRequired) on
/// boxes without a TPM 2.0 chip.
pub fn open_platform_provider() -> Result<NCryptProvider, NCryptError>;

/// Create a new persistent P-256 ECDH key bound to the TPM. Sets
/// NCRYPT_UI_FORCE_HIGH_PROTECTION so the OS prompts on every use of the
/// private side. Idempotent: returns existing key if name already exists.
pub fn create_persistent_uak(
    provider: &NCryptProvider,
    name: &str,
) -> Result<UakHandle, NCryptError>;

/// Open an existing persistent key by name. Errors with NCryptError::Hresult
/// (NTE_BAD_KEYSET = 0x80090016) if the key was deleted out from under us.
pub fn open_persistent_uak(
    provider: &NCryptProvider,
    name: &str,
) -> Result<UakHandle, NCryptError>;

/// Run ECDH against the TPM-resident UAK. peer_public is the uncompressed
/// SEC1 P-256 point (0x04 || x || y, 65 bytes total). Returns the raw 32-byte
/// shared secret extracted via NCRYPT_KDF_RAW_SECRET. Hello fires here.
pub fn ecdh_p256(
    uak: &UakHandle,
    peer_public_sec1: &[u8],
) -> Result<[u8; 32], NCryptError>;

/// Export the UAK's public side as uncompressed SEC1 (65 bytes). Public-only,
/// no Hello required.
pub fn export_uak_public(uak: &UakHandle) -> Result<[u8; 65], NCryptError>;

/// Permanently delete the persistent key. Idempotent.
pub fn delete_persistent_uak(
    provider: &NCryptProvider,
    name: &str,
) -> Result<(), NCryptError>;

/// Generate an ephemeral P-256 keypair in agent memory (NOT in TPM). Used
/// for the per-enrollment "peer" keypair that seeds the recipe's hindex
/// transcript. Returns (private_seed_for_one_diffie_hellman, public_sec1).
/// The private side is dropped immediately after the single ECDH call.
pub fn ephemeral_p256_keypair() -> Result<(p256::SecretKey, [u8; 65]), NCryptError>;
```

Naming convention: `hawcx-uak-` prefix + 64-char lowercase hex SHA-256 of `(config_id || ":" || email)`. Stable across reboots; lets the agent re-open the key by name.

### 6.2 `agent/src-tauri/src/zka.rs` rewrite (~150 LOC delta)

`setup_device` and `handle_device_challenge` are restructured around the NCrypt-resident UAK. Add a sibling `aes_gcm_decrypt` helper alongside the existing `aes_gcm_encrypt` (used by `handle_device_challenge` to recover `ed25519_secret` from `combinedprs`).

```rust
pub struct SetupOutcome {
    pub keyset_b64: String,
    pub hindex_b64: String,
    pub sk2_b64: String,
    pub record: DeviceRecord,
    pub tpm_key_handle_name: String,  // NEW
}

pub fn setup_device(
    config_id: &str,
    user_id: &str,
    domain: &str,
    algorithm: &str,
) -> Result<SetupOutcome, ZkaError> {
    // ... validation unchanged ...

    let provider = ncrypt::open_platform_provider()
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;

    let key_name = compute_uak_name(config_id, user_id);
    let uak = ncrypt::create_persistent_uak(&provider, &key_name)?;

    // Ephemeral peer keypair (in-memory, dropped after one ECDH).
    let (peer_secret, peer_public_sec1) = ncrypt::ephemeral_p256_keypair()?;
    let peer_public_for_tpm = peer_public_sec1; // 65 bytes uncompressed

    // ECDH inside the TPM. Hello fires (first time the user sees it).
    let ss_bytes = ncrypt::ecdh_p256(&uak, &peer_public_for_tpm)?;
    drop(peer_secret);

    // ... rest of recipe unchanged: salts, IVs, HKDF, Ed25519 keypair,
    //     combinedprs, combinedsalt, keyset, hindex ...
    // hindex transcript binds peer_public_sec1 (65 bytes) instead of the
    // X25519 32-byte form. dfp uses bui = "com.hawcx.desktop-agent@2".
}

pub fn handle_device_challenge(
    record: &DeviceRecord,
    challenge_b64: &str,
    domain: &str,
) -> Result<ChallengeOutcome, ZkaError> {
    // Open the TPM UAK by stable name. NCRYPT_UI_FORCE_HIGH_PROTECTION
    // means the OS prompts for Hello here.
    let provider = ncrypt::open_platform_provider()?;
    let uak = ncrypt::open_persistent_uak(&provider, &record.tpm_key_handle_name)?;

    // Re-derive SS via NCryptSecretAgreement against the stored peer pubkey.
    let ss_bytes = ncrypt::ecdh_p256(&uak, &record.peer_public)?;

    // SK0 = HKDF(SS, salt0, "Symmetrickey0")
    let sk0 = hkdf_expand(&ss_bytes, &record.salt0, INFO_SYMMETRICKEY0)?;

    // Unwrap combinedprs with SK0 + iv0 → Ed25519 secret bytes.
    let ed25519_secret_bytes: [u8; 32] = aes_gcm_decrypt(
        &sk0,
        &record.iv0,
        &record.combinedprs,
        &[],
    )?
    .try_into()
    .map_err(|_| ZkaError::Invalid("combinedprs payload not 32 bytes".into()))?;

    // Sign challenge_bytes || domain.as_bytes() with Ed25519.
    let signing = SigningKey::from_bytes(&ed25519_secret_bytes);
    let challenge_bytes = STANDARD.decode(challenge_b64)?;
    let mut mapp = challenge_bytes.clone();
    mapp.extend_from_slice(domain.as_bytes());
    let signature = signing.sign(&mapp);

    // ed25519_secret_bytes drops at scope exit; explicit zeroize would be
    // safer (zeroize crate is already a transitive dep) — defer to PR 1.

    Ok(ChallengeOutcome {
        signature_b64: STANDARD.encode(signature.to_bytes()),
        mapp_b64: STANDARD.encode(&mapp),
    })
}
```

Notes:
- `compute_dfp` constant `DFP_AGENT_BUI` flips from `b"com.hawcx.desktop-agent@1"` to `b"com.hawcx.desktop-agent@2"`.
- `ALGORITHM_ED25519` constant unchanged.
- `peer_public` field on `DeviceRecord` widens from `[u8; 32]` to `Vec<u8>` (65 bytes for P-256 SEC1 uncompressed) — schema-versioned via `#[serde(default)]` for forward compat (won't matter since A.3.1 records get hard-cut).

### 6.3 `agent/src-tauri/src/storage.rs` schema changes (~60 LOC)

`DeviceRecord` (the encrypted payload):
- ADD: `peer_public: Vec<u8>` (65 bytes, P-256 SEC1 uncompressed) — widens from A.3.1's `[u8; 32]` placeholder
- ADD: `salt0: [u8; 32]`
- ADD: `iv0: [u8; 12]` — was already in the struct from earlier phases but zeroed in A.3.1; now populated
- ADD: `combinedprs: Vec<u8>` — was already in the struct but empty in A.3.1; now populated with the AES-GCM-wrapped Ed25519 secret
- ADD: `tpm_key_handle_name: String`
- DROP: `ed25519_secret: [u8; 32]` — moves into `combinedprs`
- DROP: `uak_secret: [u8; 32]` — UAK lives in TPM
- KEEP: everything else

`DeviceRecordMeta` (plaintext `.meta` sidecar):
- ADD: `tpm_key_handle_name: String` (mirror; lets `list_accounts` and `delete_handler` see the TPM key name without unwrapping)
- KEEP: `keyset_b64, hindex_b64, sk2_b64` — the cached IDP-replay tuple stays. `lookup_handler` is unchanged.

`KeyStore::read_replay_tuple` (added in A.3.1) is **kept** — `lookup_handler` still uses it as a no-Hello fast path.

`TpmKeyStore::list_accounts` is unchanged.

`TpmKeyStore::delete_device_record` is extended to call `ncrypt::delete_persistent_uak(name)` so tray "Forget device" wipes both the encrypted `.dev` blob AND the TPM-resident key.

### 6.4 `agent/src-tauri/src/handlers/setup.rs` adjustments (~20 LOC)

`setup_handler` unchanged in shape; the new TPM-related work is hidden inside `zka::setup_device`. Maps `ZkaError::Tpm(NCryptError::TpmRequired)` to `AgentError::TpmRequired` → HTTP 502 with code `TPM_REQUIRED`.

`challenge_handler` unchanged in shape; the TPM open + ECDH happens inside `zka::handle_device_challenge`. Maps `ZkaError::Tpm` errors the same way.

### 6.5 `agent/src-tauri/src/handlers/uak.rs` adjustments (~10 LOC)

`lookup_handler` is **unchanged** — still reads the cached `(keyset, hindex, sk2)` from `.meta`.

`delete_handler` is extended: after deleting the encrypted `.dev` and `.meta` files, also calls `key_store.delete_tpm_key(name)` (a new `KeyStore` trait method that wraps `ncrypt::delete_persistent_uak`).

### 6.6 `agent/src-tauri/src/error.rs` (~10 LOC)

Add `AgentError::TpmRequired` variant → HTTP 502 with body `{"error":"TPM_REQUIRED","message":"This device does not have a TPM 2.0; Hawcx Desktop Agent requires it for Phase A.4 enrollment."}`.

## 7. SDK fork changes

**None.** The wire format is byte-identical to A.3.1. `RemoteCryptoStorage.executeSetup`, `executeChallenge`, `loadCachedCredentials` keep their current signatures and request/response shapes.

## 8. Demo wiring

**None.** `ENABLE_AGENT_FULL_BYTEEXACT` stays `true`. The demo's only interaction with A.4 is observing one extra Hello prompt at login (NCrypt's `NCRYPT_UI_FORCE_HIGH_PROTECTION`).

## 9. Migration

Mirrors the A.3 → A.3.1 cut, by design.

| Step | Behavior |
|---|---|
| User upgrades to A.4 | Existing A.3.1 records have schema (no `tpm_key_handle_name`). |
| User reopens demo | `list_accounts` filters out records that fail to deserialize. Picker shows "no accounts". |
| User clicks "Sign in" | Demo runs full enrollment → fresh OTP → A.4 enrollment fires `setup_device_full` → fresh TPM key minted → fresh `DeviceRecord`. |
| User wants to clean up | Tray "Forget device" on the (now-stale) A.3.1 record is a no-op since `list_accounts` doesn't surface it. The on-disk `.dev` and `.meta` files become orphaned. Cleanup is a `del %APPDATA%\Hawcx\agent\keys\*.dev *.meta` documented in `docs/DEMO.md`. |

The `dfp` BUI bump to `@2` is the canonical mechanism for this; A.3.1 already established the version-suffix pattern for exactly this case.

## 10. TPM-less Windows behavior

**POC:** refuse to enroll. `ncrypt::open_platform_provider()` returns `Err(NCryptError::TpmRequired)` → handler maps to `AgentError::TpmRequired` → HTTP 502. The demo's `createCryptoStorage` factory observes the failure on `executeSetup` and the SDK fork's existing fallback wiring kicks in (the A.3 hybrid path that was preserved through PR 3 cleanup). The user sees an OTP-based enrollment with the legacy hybrid path; everything else still works.

**Production (deferred, not in this spec):** add a runtime check at agent startup. If `MS_PLATFORM_KEY_STORAGE_PROVIDER` is unavailable, fall back to `MS_KEY_STORAGE_PROVIDER` (software KSP) with a `tpm_resident: false` flag exposed in `/v1/health` and a tray icon badge. Same recipe; weaker security guarantee. This is a follow-up phase; out of scope here.

## 11. Test plan

### 11.1 Unit tests (Rust)

In `agent/src-tauri/src/ncrypt.rs`:
- `open_platform_provider_succeeds_on_tpm_box` — sanity check.
- `create_then_open_persistent_uak_round_trip` — name → handle → name idempotence.
- `ecdh_p256_produces_32_byte_secret` — feed a known peer pubkey, verify SS shape.
- `delete_persistent_uak_then_open_returns_bad_keyset` — confirm delete actually deletes.

These tests are `#[ignore]` because they fire OS-level Hello on every NCrypt operation. Run manually with `cargo test -- --ignored`.

In `agent/src-tauri/src/zka.rs`:
- `setup_then_challenge_round_trip_a4` — full A.4 flow with the mock NCrypt backend (see §11.2). Verifies the recipe: setup outputs round-trip back to the IDP-side checks (h2index match, keyset decrypts with sk2, signature verifies).
- `compute_dfp_includes_at_2_suffix` — guard against accidental version revert.
- `device_record_a4_serde_round_trip` — schema check; legacy A.3.1 records fail with `Err(StoreError::Format)`.

### 11.2 Mock NCrypt for fast tests

Add an `NCryptBackend` trait in `ncrypt.rs` with a `MockBackend` impl (used in `#[cfg(test)]` builds) that performs P-256 ECDH using the `p256` crate in agent memory. Lets us run `cargo test` cleanly without firing OS Hello prompts.

### 11.3 Acceptance gate (manual, against dev IDP)

- Test A: TPM-bound enrollment. Fresh email, complete OTP. **Expect:** one Hello during `setup_device_full` (NCrypt key creation; `NCRYPT_UI_FORCE_HIGH_PROTECTION`). Check `Get-TpmEndorsementKeyInfo` and `certutil -store My` to verify a new key with name `hawcx-uak-<hash>` exists in the platform provider.
- Test B: Sign-in re-derives. Same email, fresh tab. **Expect:** one Hello during `uak_lookup` (NCrypt SecretAgreement). Sign-in completes. Verify in agent log that `handle_login_redrive` ran and produced a `keyset` byte-identical to what was sent at enrollment.
- Test C: Disk-only attack. Stop the agent. Copy `%APPDATA%\Hawcx\agent\keys\*.dev` to a different Windows user account on the same machine. Try to authenticate from there. **Expect:** failure — the second user can decrypt the wrap (DPAPI is per-Windows-user) but cannot open the TPM-resident UAK because the NCrypt key was created under user 1's profile.
- Test D: Cross-machine attack. Copy the `.dev` file to a different machine. Try to authenticate. **Expect:** failure — TPM key doesn't exist on the second machine; `open_persistent_uak` returns `NTE_BAD_KEYSET`.
- Test E: TPM-less Windows. Run on a Windows VM without TPM passthrough. **Expect:** `502 TPM_REQUIRED`. Demo falls back to A.3 hybrid path. Sign-in still completes via OTP.

## 12. Rollout (PR cadence)

Mirrors A.3.1's three-PR cadence so each step is independently bisectable:

- **PR 1 (dark merge):** Land `ncrypt.rs`, the rewritten `zka.rs::setup_device`/`handle_login_redrive`/`handle_device_challenge`, the `DeviceRecord` schema extension, and the `ALGORITHM_ED25519`-unchanged + `bui = "@2"` flip — all behind a runtime feature flag `HAWCX_TPM_RESIDENT_UAK=1`. Default off; old A.3.1 path runs.
- **PR 2 (toggle flip):** After §11.3 acceptance against dev IDP, default the flag to on. Same shape as A.3.1 PR #6.
- **PR 3 (cleanup):** Remove the legacy `read_replay_tuple` `KeyStore` method and the `.meta`-cached `keyset/hindex/sk2` fields. Drop the feature flag.

## 13. Forward-pointers

- **Phase A.5 (out of scope):** Roaming. Either Microsoft Web Authentication for cross-device key roaming, or a server-side encrypted backup of the wrapped DeviceRecord that can be restored to a new device with a recovery code. Both add an order of magnitude of complexity.
- **TPM-less software KSP fallback (out of scope):** Production-grade fallback for boxes without TPM 2.0. Same code path with `MS_KEY_STORAGE_PROVIDER`; weaker security; deserves its own design doc.
- **Folding `combinedprs` into NCrypt:** The Ed25519 signing key is currently extractable (per recipe) and AES-GCM-wrapped under SK0. Could be moved into NCrypt as a non-extractable signing key. Recipe-incompatible (the recipe explicitly calls for the extractable form so the SDK can sign), so any change here would need IDP coordination — same trade-off A.4 explicitly avoids.

## 14. Acceptance gate

PR 2 (toggle flip) lands when **all five §11.3 tests pass on the dev box against `hx-dev-eks-api.hawcx.com`**, with agent logs and TPM key inventory captured as evidence in the PR description.

## 15. Open questions

- **Does the OS-level Hello cache cover NCrypt's `NCRYPT_UI_FORCE_HIGH_PROTECTION`?** **Resolved: yes.** Confirmed empirically against the dev IDP after PR #7 + PR #8 landed (commits da3e52e, 06a2625): a sign-in fires Hello exactly once. The same Hello session covers both the `tpm.rs` wrap-key derivation (KeyCredentialManager) and `NCryptSecretAgreement` on the persistent UAK as long as they happen back-to-back within the OS cache window (~10s on Win11 22H2/23H2). The agent's pre-A.4 demo path used to fire two prompts; PR #8 dropped the redundant `presence.gate` so the wrap-key Hello is now the single load-bearing prompt and NCrypt rides the same session. No A.5 fold of `tpm.rs` into NCrypt is needed for UX reasons — it stays on the forward-pointer list as a code-simplification item only.
- **Should `aes_gcm_decrypt` accept the wrapped Ed25519 secret as a `Zeroizing<Vec<u8>>`?** **Resolved: yes, adopted in PR #7.** `zka_a4.rs` zeroizes the unwrapped Ed25519 seed after signing in `handle_device_challenge`.
