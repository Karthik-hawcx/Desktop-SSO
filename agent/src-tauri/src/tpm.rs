// Phase A.6 — Hello-gated wrap/unwrap via Windows `KeyCredentialManager`.
//
// What this gives us that DPAPI doesn't: the wrapping key is bound to a
// per-account `KeyCredential` that the OS will not release without a fresh
// Windows Hello verification. So the signing data the wrap/unwrap depends on
// can ONLY be produced after the enrolled human passes Hello on this machine.
//
// How it works:
//   1. Enrollment: create a Hello-bound RSA-2048 KeyCredential named
//      "Hawcx:<sha256(config_id+email)>". The private key lives in the TPM
//      (or Microsoft Software Provider when no TPM is present), gated on
//      Hello.
//   2. Wrap: ask the credential to sign a fixed canonical message. The OS
//      fires Hello, returns a deterministic RSA-PKCS1v1.5 signature. We
//      HKDF that signature into a 32-byte AES-256 key, AES-GCM-encrypt the
//      payload, and store {iv | ciphertext} on disk.
//   3. Unwrap: same canonical signature → same AES key → AES-GCM-decrypt.
//      Hello fires again — every unwrap requires presence.
//
// Determinism: Windows Hello credentials sign with RS256 (RSA-PKCS1v1.5
// SHA-256), which IS deterministic — same input + same key → same signature.
// That's what makes signature-as-KDF-input safe here.
//
// Non-goals for this revision:
//   - Roaming. KeyCredentials are device-local — by design.
//   - Sharing with the SDK. This is the agent's own wrapping; the SDK still
//     has its own IndexedDB-side credential.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use once_cell::sync::Lazy;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use windows::core::HSTRING;
use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Storage::Streams::{DataReader, DataWriter, IBuffer, InMemoryRandomAccessStream};

/// In-memory cache of the AES-256 wrapping key derived from each credential's
/// signature. Saves the second/third Hello prompt during a single login: once
/// `setup_device` has paid the prompt to derive sk, both the persist write
/// AND the immediately-following `device_challenge` reuse the cached key.
///
/// Bounded TTL (5 minutes) so a long-idle agent re-prompts. Cache is flushed
/// on agent restart automatically (in-memory only). This is a noticeable UX
/// win for the typical login (1 Hello vs. 3) without weakening the gate —
/// the credential itself is still TPM-bound and the cache only persists
/// within a single Windows-user session.
type WrapKeyCache = HashMap<String, (Instant, [u8; 32])>;
static WRAP_KEY_CACHE: Lazy<Mutex<WrapKeyCache>> = Lazy::new(|| Mutex::new(HashMap::new()));
const WRAP_KEY_TTL: Duration = Duration::from_secs(300);

/// Cap on `WRAP_KEY_CACHE` entries so a misbehaving caller can't grow
/// the map without bound — each entry holds a 32-byte AES key derived
/// from a Hello signature, so growth has both a memory cost and a
/// secret-residence cost. 64 is generously above the practical
/// account count and keeps the eviction sweep O(64) per insert.
const WRAP_KEY_CACHE_MAX_ENTRIES: usize = 64;

#[derive(Debug, Error)]
pub enum TpmError {
    #[error("Windows Hello unavailable on this device — KeyCredentialManager.IsSupportedAsync returned false")]
    NotSupported,
    #[error("user cancelled the Hello prompt")]
    UserCanceled,
    #[error("Hello credential not found for {0}")]
    NotFound(String),
    #[error("Hello security device is locked out")]
    SecurityDeviceLocked,
    #[error("KeyCredentialManager returned status {0:?}")]
    Unexpected(KeyCredentialStatus),
    #[error("WinRT call failed: {0}")]
    WinRt(#[from] windows::core::Error),
    #[error("AES-GCM op failed: {0}")]
    Aead(String),
    #[error("HKDF expand failed")]
    Hkdf,
    #[error("ciphertext shorter than nonce")]
    Corrupt,
}

const NONCE_LEN: usize = 12;
const HKDF_INFO_AES: &[u8] = b"hawcx-tpm-wrap-aes256-v1";

/// Stable canonical message that the credential signs to derive the AES wrap
/// key. Must NOT vary per call — determinism is the whole point.
const CANONICAL_SIGN_MESSAGE: &[u8] = b"hawcx-desktop-agent: wrap-key-derivation v1";

/// Build a stable credential name from `(config_id, email)`. Same shape as
/// the file-naming hash used in DpapiKeyStore so debugging maps 1:1.
pub fn credential_name(config_id: &str, email: &str) -> String {
    let mut h = Sha256::new();
    h.update(email.as_bytes());
    h.update(b"|");
    h.update(config_id.as_bytes());
    let digest = h.finalize();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("Hawcx:{hex}")
}

pub fn is_supported_blocking() -> Result<bool, TpmError> {
    let op = KeyCredentialManager::IsSupportedAsync()?;
    Ok(op.get()?)
}

/// Encrypt `plaintext` under a fresh-or-existing Hello credential named for
/// `(config_id, email)`. Fires Hello during signing.
#[allow(dead_code)] // async variant — keystore uses the sync helpers below
pub async fn wrap(config_id: &str, email: &str, plaintext: &[u8]) -> Result<Vec<u8>, TpmError> {
    let name = credential_name(config_id, email);
    let plaintext = plaintext.to_vec();
    tokio::task::spawn_blocking(move || wrap_blocking(&name, &plaintext))
        .await
        .map_err(|_| TpmError::Unexpected(KeyCredentialStatus::UnknownError))?
}

/// Decrypt `ciphertext` previously produced by `wrap`. Fires Hello.
#[allow(dead_code)]
pub async fn unwrap(config_id: &str, email: &str, ciphertext: &[u8]) -> Result<Vec<u8>, TpmError> {
    let name = credential_name(config_id, email);
    let ciphertext = ciphertext.to_vec();
    tokio::task::spawn_blocking(move || unwrap_blocking(&name, &ciphertext))
        .await
        .map_err(|_| TpmError::Unexpected(KeyCredentialStatus::UnknownError))?
}

/// Sync wrappers used by `TpmKeyStore`. Same semantics as `wrap`/`unwrap` but
/// callable directly from sync code (the keystore methods are sync). Hello
/// fires synchronously; the calling tokio worker is parked for the prompt
/// duration. Acceptable for the agent's request load.
pub fn wrap_blocking_for_storage(
    config_id: &str,
    email: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, TpmError> {
    wrap_blocking(&credential_name(config_id, email), plaintext)
}

pub fn unwrap_blocking_for_storage(
    config_id: &str,
    email: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>, TpmError> {
    unwrap_blocking(&credential_name(config_id, email), ciphertext)
}

fn wrap_blocking(name: &str, plaintext: &[u8]) -> Result<Vec<u8>, TpmError> {
    if !is_supported_blocking()? {
        return Err(TpmError::NotSupported);
    }
    let aes_key = match cache_get(name) {
        Some(k) => k,
        None => {
            let credential = create_or_open_credential(name)?;
            let k = sign_and_derive_key(&credential)?;
            cache_put(name, k);
            k
        }
    };

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = Aes256Gcm::new((&aes_key).into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &[],
            },
        )
        .map_err(|e| TpmError::Aead(e.to_string()))?;

    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn unwrap_blocking(name: &str, ciphertext: &[u8]) -> Result<Vec<u8>, TpmError> {
    if ciphertext.len() < NONCE_LEN + 16 {
        return Err(TpmError::Corrupt);
    }
    let aes_key = match cache_get(name) {
        Some(k) => k,
        None => {
            let credential = open_existing_credential(name)?;
            let k = sign_and_derive_key(&credential)?;
            cache_put(name, k);
            k
        }
    };

    let (nonce_bytes, ct) = ciphertext.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new((&aes_key).into());
    cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload { msg: ct, aad: &[] },
        )
        .map_err(|e| TpmError::Aead(e.to_string()))
}

fn create_or_open_credential(name: &str) -> Result<KeyCredential, TpmError> {
    let hname: HSTRING = name.into();

    // Try open first; create with FailIfExists semantics if missing.
    let open = KeyCredentialManager::OpenAsync(&hname)?.get()?;
    if open.Status()? == KeyCredentialStatus::Success {
        return Ok(open.Credential()?);
    }

    let create = KeyCredentialManager::RequestCreateAsync(
        &hname,
        KeyCredentialCreationOption::FailIfExists,
    )?
    .get()?;
    map_status(create.Status()?)?;
    Ok(create.Credential()?)
}

fn open_existing_credential(name: &str) -> Result<KeyCredential, TpmError> {
    let hname: HSTRING = name.into();
    let open = KeyCredentialManager::OpenAsync(&hname)?.get()?;
    let status = open.Status()?;
    if status == KeyCredentialStatus::NotFound {
        return Err(TpmError::NotFound(name.into()));
    }
    map_status(status)?;
    Ok(open.Credential()?)
}

fn sign_and_derive_key(credential: &KeyCredential) -> Result<[u8; 32], TpmError> {
    let buf = bytes_to_buffer(CANONICAL_SIGN_MESSAGE)?;
    let result = credential.RequestSignAsync(&buf)?.get()?;
    map_status(result.Status()?)?;

    let signature_buf: IBuffer = result.Result()?;
    let signature_bytes = buffer_to_bytes(&signature_buf)?;

    // Defense in depth: the signature itself is high-entropy and unique to
    // (credential, message). Run it through HKDF with no salt (the public
    // key is already implicit in the credential identity) and an explicit
    // info string so a future use of the same signature for a different
    // purpose can't collide.
    let hk = Hkdf::<Sha256>::new(None, &signature_bytes);
    let mut out = [0u8; 32];
    hk.expand(HKDF_INFO_AES, &mut out)
        .map_err(|_| TpmError::Hkdf)?;
    Ok(out)
}

/// Wipe the in-memory wrap-key cache. The next wrap/unwrap will re-prompt
/// Hello unconditionally. Surfaced from the tray menu's "Lock now" action.
///
/// Zeroizes each entry's AES key bytes IN PLACE inside the HashMap's
/// bucket, then clears the map. `HashMap::clear()` alone would just
/// deallocate the buckets, leaving the secret bytes resident in
/// whatever heap region the allocator hands back to the next caller.
///
/// **Why in-place, not after-remove:** `[u8; 32]` is `Copy`, so
/// `HashMap::remove`/`drain` does a `memcpy` of the value out — the
/// source slot in the bucket is left untouched. A subsequent
/// `.zeroize()` on the moved-out local copy zeros the stack only;
/// the original bytes remain resident in the bucket allocation. The
/// `values_mut()` path mutates the entry in its own bucket slot, so
/// the heap memory is wiped before `clear()` (or the next bucket
/// reallocation) releases it. PR #47 review fix.
pub fn clear_wrap_cache() -> usize {
    use zeroize::Zeroize;
    if let Ok(mut cache) = WRAP_KEY_CACHE.lock() {
        let n = cache.len();
        for entry in cache.values_mut() {
            entry.1.zeroize();
        }
        cache.clear();
        n
    } else {
        0
    }
}

fn cache_get(name: &str) -> Option<[u8; 32]> {
    use zeroize::Zeroize;
    let mut cache = WRAP_KEY_CACHE.lock().ok()?;
    let entry = cache.get(name)?;
    if entry.0.elapsed() <= WRAP_KEY_TTL {
        Some(entry.1)
    } else {
        // Stale entry — PR #47 review fix: zeroize IN PLACE inside
        // the bucket before remove, so the source slot is wiped
        // before the value moves out. A naive `cache.remove(...);
        // bytes.zeroize();` would only zero the moved-out local copy
        // and leave the original bytes resident in the bucket.
        if let Some(entry) = cache.get_mut(name) {
            entry.1.zeroize();
        }
        cache.remove(name);
        None
    }
}

fn cache_put(name: &str, key: [u8; 32]) {
    use zeroize::Zeroize;
    if let Ok(mut cache) = WRAP_KEY_CACHE.lock() {
        // Refresh path: replacing the same key in-place — no cap
        // logic needed, just zeroize the previous bytes via the
        // already-in-bucket `&mut` reference.
        if let Some(prev) = cache.get_mut(name) {
            prev.0 = Instant::now();
            prev.1.zeroize();
            prev.1 = key;
            return;
        }
        if cache.len() >= WRAP_KEY_CACHE_MAX_ENTRIES {
            // Opportunistic sweep of TTL-expired entries before
            // resorting to oldest-first eviction. PR #47 review fix:
            // zeroize IN PLACE before remove (see `cache_get`).
            let now = Instant::now();
            let stale_keys: Vec<String> = cache
                .iter()
                .filter(|(_, (when, _))| now.duration_since(*when) > WRAP_KEY_TTL)
                .map(|(k, _)| k.clone())
                .collect();
            for k in stale_keys {
                if let Some(entry) = cache.get_mut(&k) {
                    entry.1.zeroize();
                }
                cache.remove(&k);
            }
        }
        if cache.len() >= WRAP_KEY_CACHE_MAX_ENTRIES {
            // Still at cap → evict the single oldest by Instant. PR
            // #47 review fix: zeroize IN PLACE before remove.
            let oldest_key = cache
                .iter()
                .min_by_key(|(_, (when, _))| *when)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest_key {
                if let Some(entry) = cache.get_mut(&k) {
                    entry.1.zeroize();
                }
                cache.remove(&k);
            }
        }
        cache.insert(name.to_string(), (Instant::now(), key));
    }
}

fn map_status(status: KeyCredentialStatus) -> Result<(), TpmError> {
    match status {
        KeyCredentialStatus::Success => Ok(()),
        KeyCredentialStatus::UserCanceled => Err(TpmError::UserCanceled),
        KeyCredentialStatus::NotFound => Err(TpmError::NotFound(String::new())),
        KeyCredentialStatus::SecurityDeviceLocked => Err(TpmError::SecurityDeviceLocked),
        other => Err(TpmError::Unexpected(other)),
    }
}

fn bytes_to_buffer(bytes: &[u8]) -> Result<IBuffer, TpmError> {
    let stream = InMemoryRandomAccessStream::new()?;
    let writer = DataWriter::CreateDataWriter(&stream)?;
    writer.WriteBytes(bytes)?;
    Ok(writer.DetachBuffer()?)
}

fn buffer_to_bytes(buffer: &IBuffer) -> Result<Vec<u8>, TpmError> {
    let len = buffer.Length()?;
    let reader = DataReader::FromBuffer(buffer)?;
    let mut out = vec![0u8; len as usize];
    reader.ReadBytes(&mut out)?;
    Ok(out)
}

// Note on tests: a real round-trip can't run in CI — it needs an interactive
// Hello prompt. The full integration is exercised by enrolling once via
// `/v1/sdk_setup_device` and signing in via the picker (Hello prompts both
// times). Unit tests cover only the deterministic helpers below.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_names_are_email_and_config_distinct() {
        let a = credential_name("cfg-A", "alice@example.com");
        let b = credential_name("cfg-B", "alice@example.com");
        let c = credential_name("cfg-A", "bob@example.com");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("Hawcx:"));
    }

    #[test]
    fn credential_name_is_stable() {
        let a = credential_name("cfg", "u@example.com");
        let b = credential_name("cfg", "u@example.com");
        assert_eq!(a, b);
    }

    /// Lock for serializing tests that mutate the global
    /// `WRAP_KEY_CACHE`. Rust's default test harness runs tests
    /// concurrently within a binary; without this lock, a concurrent
    /// test invoking `clear_wrap_cache` could interleave with our
    /// seed/check cycle and the size assertions would flake.
    static WRAP_KEY_CACHE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// IVV resource-leak finding: pre-fix, `WRAP_KEY_CACHE` was an
    /// unbounded `HashMap<String, (Instant, [u8; 32])>`. Each entry
    /// is a 32-byte AES key held under Hello-derivation TTL (5 min);
    /// a misbehaving caller forging unique credential names could
    /// balloon the map AND leave AES key material resident across
    /// rotations. Bounded via `WRAP_KEY_CACHE_MAX_ENTRIES = 64`; on
    /// eviction the key bytes are zeroized before drop.
    #[test]
    fn wrap_key_cache_caps_at_max_entries_evicting_oldest_on_insert() {
        let _guard = WRAP_KEY_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        clear_wrap_cache();

        for i in 0..WRAP_KEY_CACHE_MAX_ENTRIES {
            cache_put(&format!("Hawcx:test-{i:064x}"), [i as u8; 32]);
        }
        assert_eq!(
            WRAP_KEY_CACHE.lock().unwrap().len(),
            WRAP_KEY_CACHE_MAX_ENTRIES,
            "after seeding {WRAP_KEY_CACHE_MAX_ENTRIES} entries the cache should be at cap"
        );

        // One more insert must evict, not grow past cap.
        cache_put("Hawcx:trigger-eviction", [0xFE; 32]);
        let after_size = WRAP_KEY_CACHE.lock().unwrap().len();
        assert_eq!(
            after_size, WRAP_KEY_CACHE_MAX_ENTRIES,
            "cache exceeded cap: got {after_size}, want {WRAP_KEY_CACHE_MAX_ENTRIES}"
        );

        // First-seeded entry should be gone.
        let evicted_key = format!("Hawcx:test-{:064x}", 0);
        assert!(
            !WRAP_KEY_CACHE.lock().unwrap().contains_key(&evicted_key),
            "expected the oldest entry to have been evicted on overflow"
        );

        clear_wrap_cache();
    }
}
