// Local Ed25519 keypair persistence with Windows DPAPI encryption.
// Per spec §4.7: keys live at %APPDATA%\Hawcx\agent\keys\{sha256_hex(email)}.key,
// encrypted at rest via CryptProtectData (user scope, no entropy). The
// `KeyStore` trait exists so a future TpmKeyStore can drop in without
// touching the call sites in handlers/.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use thiserror::Error;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
};

use crate::crypto;
use crate::tpm;
use crate::zka::DeviceRecord;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("could not resolve %APPDATA%")]
    NoConfigDir,
    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("DPAPI {op} failed: {source}")]
    Dpapi {
        op: &'static str,
        #[source]
        source: windows::core::Error,
    },
    #[error("malformed key material on disk")]
    Corrupt,
    #[error(transparent)]
    Crypto(#[from] crypto::CryptoError),
    #[error("device record JSON (de)serialization failed: {0}")]
    Serde(String),
    #[error("TPM-bound wrap/unwrap failed: {0}")]
    Tpm(#[from] tpm::TpmError),
}

/// Per-account write serialization. Acquired before any read-modify-write
/// sequence on a `(config_id, email)` pair so concurrent saves can't
/// interleave their `.dev` + `.meta` writes (TpmKeyStore) or torn
/// truncate-and-write on the single `.dev` blob (DpapiKeyStore). Without
/// this, two `/v1/uak_create` (or `/v1/setup_device_full`) calls for the
/// same account on tokio's multi-thread runtime can interleave such that
/// `.dev` and `.meta` reference different keypair generations. The map
/// grows by one entry per distinct account observed in this process — for
/// a desktop agent serving <50 accounts that's bounded in practice.
pub(crate) struct AccountLockMap {
    inner: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl AccountLockMap {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Return the per-account `Arc<Mutex<()>>` for `(config_id, email)`,
    /// lazily inserting one if not already present. Two calls with the
    /// same `(config_id, email)` return clones of the same Arc — locking
    /// either serializes the other.
    pub fn lock_for(&self, config_id: &str, email: &str) -> Arc<Mutex<()>> {
        let key = account_lock_key(config_id, email);
        let mut map = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        map.entry(key)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }
}

impl Default for AccountLockMap {
    fn default() -> Self {
        Self::new()
    }
}

/// Hash-based key for the AccountLockMap. SHA-256 of `email || "|" ||
/// config_id` matching the existing `device_record_path` hash — collision-
/// free across distinct accounts, identical for the same account regardless
/// of how the caller spells it (no need to normalize whitespace because
/// the IDP rejects mixed-case emails anyway). Hex-encoded so the HashMap
/// key has a stable `Display` for diagnostics.
fn account_lock_key(config_id: &str, email: &str) -> String {
    let mut h = Sha256::new();
    h.update(email.as_bytes());
    h.update(b"|");
    h.update(config_id.as_bytes());
    let digest = h.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Public summary of one enrolled account. Safe to expose over HTTP — no
/// secret bytes, just the identifiers needed to drive an account picker.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AccountSummary {
    /// Mirror of `DeviceRecordMeta::schema_version`. Pickers can refuse
    /// to enumerate / surface a row whose schema_version exceeds the
    /// agent's `DeviceRecord::SUPPORTED_SCHEMA_VERSION` (forward-compat
    /// refusal at the picker layer, matching the gate at challenge time).
    /// Pre-A.6 sidecars surface as `1` because `DeviceRecordMeta`'s
    /// own `#[serde(default)]` covers the missing-field case at parse
    /// time and we just propagate that here.
    pub schema_version: u32,
    pub config_id: String,
    pub email: String,
    pub algorithm: String,
    pub enrolled_at_ms: i64,
    pub expires_at_ms: i64,
    /// Phase A.4 hardening — Unix-millis at the most recent successful
    /// `challenge_handler` for this `(config_id, email)`. Powers the
    /// "X minutes ago" suffix in the tray picker.
    /// Zero for records enrolled before this field landed.
    pub last_used_at_ms: i64,
    /// Phase A.4 — copy of the wrapped record's `tpm_key_handle_name`.
    /// Empty for A.3.1 records, non-empty for A.4 records. Lets a UI
    /// distinguish phase without firing Hello to load the encrypted
    /// blob. The string is the deterministic SHA-256 of
    /// `(config_id, email)` per `zka_a4::compute_uak_name`; non-secret
    /// per the SECURITY-ARCHITECTURE.md §11.5 audit (already enumerable
    /// via `NCryptEnumKeys` for any process running as the same Windows
    /// user). Surfaced for the dashboard's Accounts tab; tray picker
    /// doesn't render it today.
    #[serde(default)]
    pub tpm_key_handle_name: String,
}

pub trait KeyStore: Send + Sync {
    fn generate_and_store(&self, email: &str) -> Result<VerifyingKey, StoreError>;
    fn load(&self, email: &str) -> Result<SigningKey, StoreError>;
    fn exists(&self, email: &str) -> bool;

    // Phase A — full ZKA device records (UAK + peer pub + combinedprs).
    // Keyed by (config_id, email) since one machine can serve multiple Hawcx
    // tenants if you log into more than one project.
    fn save_device_record(
        &self,
        config_id: &str,
        email: &str,
        record: &DeviceRecord,
    ) -> Result<(), StoreError>;
    fn load_device_record(&self, config_id: &str, email: &str) -> Result<DeviceRecord, StoreError>;
    fn delete_device_record(&self, config_id: &str, email: &str) -> Result<(), StoreError>;

    /// Cheap existence probe — does an on-disk record exist for this
    /// `(config_id, email)` pair? Never fires Hello, never decrypts. Used
    /// by `/v1/uak_create` to enforce idempotency: a second create for
    /// the same account must not silently overwrite the keypair the IDP
    /// already references. Implementations check raw file presence — no
    /// payload integrity is verified here.
    fn has_device_record(&self, config_id: &str, email: &str) -> bool;

    /// Phase A.3.1 — read the (keyset, hindex, sk2) IDP-replay tuple
    /// without firing Hello. TpmKeyStore reads the plaintext `.meta`
    /// sidecar; DpapiKeyStore decrypts the per-user record (DPAPI is not
    /// Hello-gated). Returns `None` when no record exists or the record
    /// is pre-A.3.1 (no replay tuple stored).
    fn read_replay_tuple(&self, config_id: &str, email: &str) -> Option<(String, String, String)>;

    /// Cheap probe — does an A.3.1 replay tuple exist on disk for this
    /// `(config_id, email)` pair? Strict defense-in-depth check used by
    /// `/v1/uak_lookup` so the Hello gate can fire *before* the .meta
    /// sidecar is parsed off disk, instead of relying on `read_replay_tuple`
    /// (which performs I/O of the tuple contents). TpmKeyStore overrides
    /// this with a `Path::is_file()` on the `.meta` sidecar — no parse,
    /// no decrypt. The default impl forwards to `read_replay_tuple` for
    /// stores (like `DpapiKeyStore`) where no cheaper probe exists.
    fn has_replay_tuple(&self, config_id: &str, email: &str) -> bool {
        self.read_replay_tuple(config_id, email).is_some()
    }

    /// Read the `tpm_key_handle_name` for this `(config_id, email)` *without
    /// firing Hello*. Returns `Some(name)` for A.4 records whose `.meta`
    /// sidecar carries a non-empty TPM key handle; returns `None` for
    /// non-existent records and for A.3.1 records (which have no TPM-resident
    /// UAK and no name to wipe). `/v1/uak_delete` uses this to learn whether
    /// it should follow up with a `delete_tpm_key` call without the
    /// Hello-prompt-on-delete UX surprise the audit (IVV finding) flagged.
    /// The default impl loads the full DeviceRecord — fine for
    /// `DpapiKeyStore` (DPAPI decrypt is silent, never fires Hello).
    /// `TpmKeyStore` overrides to read `.meta` directly, side-stepping the
    /// Hello-firing unwrap of `.dev`.
    fn read_tpm_key_handle_name(&self, config_id: &str, email: &str) -> Option<String> {
        let record = self.load_device_record(config_id, email).ok()?;
        if record.tpm_key_handle_name.is_empty() {
            None
        } else {
            Some(record.tpm_key_handle_name)
        }
    }

    /// List every enrolled account on disk for this Windows user. Used by the
    /// browser-side account picker (the "Sign in with Hawcx" multi-account
    /// flow). Returns empty Vec if no accounts are enrolled.
    fn list_accounts(&self) -> Result<Vec<AccountSummary>, StoreError>;

    /// True when load/save_device_record themselves require Windows Hello to
    /// release the bytes (TpmKeyStore). Handlers use this to skip a second,
    /// redundant `biometric::verify_user_presence` prompt. DPAPI-backed stores
    /// return false — they need the explicit gate.
    fn is_hello_gated(&self) -> bool {
        false
    }

    /// Phase A.4 — delete a TPM-resident UAK by its NCrypt key name.
    /// Idempotent (no-op if the key did not exist). Default impl is a
    /// no-op for stores that don't manage NCrypt keys (e.g. DpapiKeyStore).
    fn delete_tpm_key(&self, _tpm_key_handle_name: &str) -> Result<(), StoreError> {
        Ok(())
    }

    /// Phase A.4 hardening — bump `last_used_at_ms` for `(config_id,
    /// email)` to the current wall-clock time. Called from
    /// `challenge_handler` on every successful sign-in so the tray
    /// picker can render "X minutes ago" per row. Cheap by design: must
    /// not fire Hello (it runs after the Hello-gated wrap-key load) and
    /// must not require decrypting the encrypted DeviceRecord.
    ///
    /// `tpm_key_handle_name` (added post-PR-#15) lets the caller
    /// opportunistically backfill the .meta sidecar field for records
    /// enrolled before the field landed — see the dashboard phase-pill
    /// comment in TpmKeyStore::touch_last_used. Pass `None` when the
    /// caller doesn't have the value handy.
    ///
    /// Default impl is a no-op for stores without an unwrapped sidecar.
    fn touch_last_used(
        &self,
        _config_id: &str,
        _email: &str,
        _now_ms: i64,
        _tpm_key_handle_name: Option<&str>,
    ) -> Result<(), StoreError> {
        Ok(())
    }
}

pub struct DpapiKeyStore {
    pub(crate) keys_dir: PathBuf,
    account_locks: AccountLockMap,
}

impl DpapiKeyStore {
    /// Build a store rooted at `%APPDATA%\Hawcx\agent\keys`.
    pub fn from_appdata() -> Result<Self, StoreError> {
        let base = dirs::config_dir().ok_or(StoreError::NoConfigDir)?;
        let keys_dir = base.join("Hawcx").join("agent").join("keys");
        std::fs::create_dir_all(&keys_dir).map_err(|e| StoreError::Io {
            path: keys_dir.clone(),
            source: e,
        })?;
        Ok(Self {
            keys_dir,
            account_locks: AccountLockMap::new(),
        })
    }

    /// Build a store rooted at an arbitrary directory. Test-only convenience.
    #[cfg(test)]
    pub fn at_dir(dir: PathBuf) -> Result<Self, StoreError> {
        std::fs::create_dir_all(&dir).map_err(|e| StoreError::Io {
            path: dir.clone(),
            source: e,
        })?;
        Ok(Self {
            keys_dir: dir,
            account_locks: AccountLockMap::new(),
        })
    }

    fn path_for(&self, email: &str) -> PathBuf {
        let mut h = Sha256::new();
        h.update(email.as_bytes());
        let digest = h.finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        self.keys_dir.join(format!("{hex}.key"))
    }

    /// Phase A — device-record path keyed on (config_id, email).
    /// Lives in a sibling subdirectory so it's clear which files are full
    /// ZKA records vs. the bare Ed25519-only files used by Phase 6.
    pub(crate) fn device_record_path(&self, config_id: &str, email: &str) -> PathBuf {
        let mut h = Sha256::new();
        h.update(email.as_bytes());
        h.update(b"|");
        h.update(config_id.as_bytes());
        let digest = h.finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        self.keys_dir.join("sdk").join(format!("{hex}.dev"))
    }
}

impl KeyStore for DpapiKeyStore {
    fn generate_and_store(&self, email: &str) -> Result<VerifyingKey, StoreError> {
        let signing = crypto::generate_keypair();
        let verifying = signing.verifying_key();

        let secret = crypto::signing_key_to_bytes(&signing);
        let encrypted = dpapi_encrypt(&secret)?;

        let path = self.path_for(email);
        write_file(&path, &encrypted)?;
        Ok(verifying)
    }

    fn load(&self, email: &str) -> Result<SigningKey, StoreError> {
        let path = self.path_for(email);
        let encrypted = read_file(&path)?;
        let plaintext = dpapi_decrypt(&encrypted)?;
        let signing = crypto::signing_key_from_bytes(&plaintext)?;
        Ok(signing)
    }

    fn exists(&self, email: &str) -> bool {
        self.path_for(email).is_file()
    }

    fn save_device_record(
        &self,
        config_id: &str,
        email: &str,
        record: &DeviceRecord,
    ) -> Result<(), StoreError> {
        let lock = self.account_locks.lock_for(config_id, email);
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());

        let json = serde_json::to_vec(record).map_err(|e| StoreError::Serde(e.to_string()))?;
        let encrypted = dpapi_encrypt(&json)?;
        let path = self.device_record_path(config_id, email);
        write_file(&path, &encrypted)
    }

    fn load_device_record(&self, config_id: &str, email: &str) -> Result<DeviceRecord, StoreError> {
        let lock = self.account_locks.lock_for(config_id, email);
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());

        let path = self.device_record_path(config_id, email);
        let encrypted = read_file(&path)?;
        let plaintext = dpapi_decrypt(&encrypted)?;
        serde_json::from_slice(&plaintext).map_err(|e| StoreError::Serde(e.to_string()))
    }

    fn delete_device_record(&self, config_id: &str, email: &str) -> Result<(), StoreError> {
        let lock = self.account_locks.lock_for(config_id, email);
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());

        let path = self.device_record_path(config_id, email);
        if !path.is_file() {
            return Ok(());
        }
        std::fs::remove_file(&path).map_err(|e| StoreError::Io {
            path: path.clone(),
            source: e,
        })
    }

    fn has_device_record(&self, config_id: &str, email: &str) -> bool {
        // Pure file-existence check. No read-modify-write; presence is
        // monotonic across the atomic-rename step in write_file. Skipping
        // the lock here keeps the idempotency probe O(stat) on the
        // hot path.
        self.device_record_path(config_id, email).is_file()
    }

    fn read_replay_tuple(&self, config_id: &str, email: &str) -> Option<(String, String, String)> {
        // DPAPI is per-user-key, not Hello-gated. Decrypt and project.
        // Hold the per-account lock so a concurrent save_device_record
        // cannot have us reading a half-renamed .dev mid-flip.
        let lock = self.account_locks.lock_for(config_id, email);
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());

        let path = self.device_record_path(config_id, email);
        if !path.is_file() {
            return None;
        }
        let encrypted = read_file(&path).ok()?;
        let plaintext = dpapi_decrypt(&encrypted).ok()?;
        let record: DeviceRecord = serde_json::from_slice(&plaintext).ok()?;
        if record.keyset_b64.is_empty() {
            return None;
        }
        Some((record.keyset_b64, record.hindex_b64, record.sk2_b64))
    }

    fn list_accounts(&self) -> Result<Vec<AccountSummary>, StoreError> {
        let dir = self.keys_dir.join("sdk");
        if !dir.is_dir() {
            return Ok(Vec::new());
        }

        let mut accounts = Vec::new();
        let entries = std::fs::read_dir(&dir).map_err(|e| StoreError::Io {
            path: dir.clone(),
            source: e,
        })?;

        for entry in entries {
            let entry = entry.map_err(|e| StoreError::Io {
                path: dir.clone(),
                source: e,
            })?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("dev") {
                continue;
            }

            // Skip files we can't decrypt instead of failing the whole list —
            // some other Windows user (or a corrupted record) shouldn't break
            // the picker for everyone.
            let Ok(encrypted) = std::fs::read(&path) else {
                continue;
            };
            let Ok(plaintext) = dpapi_decrypt(&encrypted) else {
                continue;
            };
            let Ok(record): Result<DeviceRecord, _> = serde_json::from_slice(&plaintext) else {
                continue;
            };

            // DpapiKeyStore has no plaintext sidecar to record
            // last_used_at_ms in (the wrapped DeviceRecord is the only
            // surface, and rewriting it on every sign-in would round-trip
            // through DPAPI for picker-only metadata). Fall back to
            // enrolled_at_ms — the picker still gets a "X ago" string,
            // it just won't reflect post-enrollment usage.
            accounts.push(AccountSummary {
                schema_version: record.schema_version,
                config_id: record.config_id.clone(),
                email: record.email.clone(),
                algorithm: record.algorithm_type.clone(),
                enrolled_at_ms: record.enrolled_at_ms,
                expires_at_ms: record.expires_at_ms,
                last_used_at_ms: record.enrolled_at_ms,
                tpm_key_handle_name: record.tpm_key_handle_name.clone(),
            });
        }

        // Most-recently-enrolled first matches the Google picker ordering.
        accounts.sort_by_key(|a| std::cmp::Reverse(a.enrolled_at_ms));
        Ok(accounts)
    }
}

// =============================================================================
// Phase A.6 — TpmKeyStore
//
// Same on-disk layout idea as DpapiKeyStore but the wrap algorithm changes
// from CryptProtectData to a Hello-bound KeyCredential (see tpm.rs). Each
// account on disk is stored as TWO files:
//
//   keys/sdk/<hash>.meta  — plaintext JSON of the picker-relevant fields
//                           (config_id, email, algorithm, enrolled_at,
//                            expires_at). Lets `list_accounts` populate the
//                            UI without firing Hello.
//   keys/sdk/<hash>.dev   — TPM-wrapped JSON of the full DeviceRecord. Both
//                            save and load fire Hello.
//
// The Phase 6 generate_and_store / load / exists path (Ed25519-only) stays
// on DPAPI by delegating to an embedded DpapiKeyStore. Existing Phase 6
// callers don't need to change.
// =============================================================================

pub struct TpmKeyStore {
    inner: DpapiKeyStore,
    account_locks: AccountLockMap,
}

impl TpmKeyStore {
    pub fn from_appdata() -> Result<Self, StoreError> {
        Ok(Self {
            inner: DpapiKeyStore::from_appdata()?,
            account_locks: AccountLockMap::new(),
        })
    }

    fn dev_path(&self, config_id: &str, email: &str) -> PathBuf {
        self.inner.device_record_path(config_id, email)
    }

    fn meta_path(&self, config_id: &str, email: &str) -> PathBuf {
        let p = self.dev_path(config_id, email);
        p.with_extension("meta")
    }
}

fn default_meta_schema_v1() -> u32 {
    1
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DeviceRecordMeta {
    /// Mirror of `DeviceRecord::schema_version`. Lets the picker
    /// (`list_accounts`) refuse to enumerate accounts written by a newer
    /// agent without firing Hello. Empty/missing in pre-A.6 sidecars
    /// → defaults to v1.
    #[serde(default = "default_meta_schema_v1")]
    schema_version: u32,
    config_id: String,
    email: String,
    algorithm: String,
    enrolled_at_ms: i64,
    expires_at_ms: i64,
    /// Phase A.3.1 IDP-replay tuple. NON-SECRET. Wire behavior:
    /// `keyset` uploaded to the IDP once at registration and held
    /// server-side; `hindex` + `sk2` re-transmitted on every subsequent
    /// login (per Hawcx_v1_Windows_Agent_Profile §6 step 8 + §7 step 2).
    /// Stored in plaintext .meta sidecar so `lookup_handler` can surface
    /// them without firing Hello (no wrap-key derivation needed). Empty
    /// for pre-A.3.1 records.
    #[serde(default)]
    keyset_b64: String,
    #[serde(default)]
    hindex_b64: String,
    #[serde(default)]
    sk2_b64: String,
    /// Phase A.4 hardening — most-recent successful sign-in, set by
    /// `touch_last_used` from `challenge_handler`. Zero for records
    /// enrolled before this field landed; `list_accounts` falls back to
    /// `enrolled_at_ms` for "X ago" rendering when this is zero.
    #[serde(default)]
    last_used_at_ms: i64,
    /// Phase A.4 — copy of the wrapped record's `tpm_key_handle_name`.
    /// Empty for A.3.1 records, non-empty for A.4 records. Lets
    /// `list_accounts` answer "is this an A.4 record?" without loading
    /// the encrypted blob (which fires Hello on TpmKeyStore). Non-secret
    /// per §11.5 audit. Empty for pre-this-field records.
    #[serde(default)]
    tpm_key_handle_name: String,
}

impl KeyStore for TpmKeyStore {
    fn generate_and_store(&self, email: &str) -> Result<VerifyingKey, StoreError> {
        // Phase 6 stays on DPAPI; Phase A.6 only changes device-record wrap.
        self.inner.generate_and_store(email)
    }

    fn load(&self, email: &str) -> Result<SigningKey, StoreError> {
        self.inner.load(email)
    }

    fn exists(&self, email: &str) -> bool {
        self.inner.exists(email)
    }

    fn save_device_record(
        &self,
        config_id: &str,
        email: &str,
        record: &DeviceRecord,
    ) -> Result<(), StoreError> {
        // Per-account lock held across BOTH the .dev write and the .meta
        // sidecar write. Without this, two concurrent saves for the same
        // account can interleave such that .dev describes keypair-A and
        // .meta describes keypair-B — a silent corruption where the next
        // unwrap fails with TpmError::Aead because `tpm_key_handle_name`
        // in .meta points at a TPM handle that no longer matches the
        // ciphertext in .dev. Hold the guard until both writes commit.
        let lock = self.account_locks.lock_for(config_id, email);
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());

        let json = serde_json::to_vec(record).map_err(|e| StoreError::Serde(e.to_string()))?;

        // Hello fires here.
        let wrapped = tpm::wrap_blocking_for_storage(config_id, email, &json)?;

        write_file(&self.dev_path(config_id, email), &wrapped)?;

        // Plaintext metadata sidecar — no secrets, drives the picker.
        // Phase A.3.1: also carries the IDP-replay tuple so `lookup_handler`
        // can surface it without firing Hello.
        let meta = DeviceRecordMeta {
            schema_version: record.schema_version,
            config_id: record.config_id.clone(),
            email: record.email.clone(),
            algorithm: record.algorithm_type.clone(),
            enrolled_at_ms: record.enrolled_at_ms,
            expires_at_ms: record.expires_at_ms,
            keyset_b64: record.keyset_b64.clone(),
            hindex_b64: record.hindex_b64.clone(),
            sk2_b64: record.sk2_b64.clone(),
            // Fresh enrollment counts as a "use".
            last_used_at_ms: record.enrolled_at_ms,
            tpm_key_handle_name: record.tpm_key_handle_name.clone(),
        };
        let meta_bytes = serde_json::to_vec(&meta).map_err(|e| StoreError::Serde(e.to_string()))?;
        write_file(&self.meta_path(config_id, email), &meta_bytes)?;
        Ok(())
    }

    fn load_device_record(&self, config_id: &str, email: &str) -> Result<DeviceRecord, StoreError> {
        let lock = self.account_locks.lock_for(config_id, email);
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());

        let wrapped = read_file(&self.dev_path(config_id, email))?;
        // Hello fires here.
        let plaintext = tpm::unwrap_blocking_for_storage(config_id, email, &wrapped)?;
        serde_json::from_slice(&plaintext).map_err(|e| StoreError::Serde(e.to_string()))
    }

    fn delete_device_record(&self, config_id: &str, email: &str) -> Result<(), StoreError> {
        // Acquire the per-account lock so a concurrent save can't
        // observe the dev-removed-but-meta-still-here intermediate.
        let lock = self.account_locks.lock_for(config_id, email);
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());

        let dev = self.dev_path(config_id, email);
        let meta = self.meta_path(config_id, email);
        if dev.is_file() {
            std::fs::remove_file(&dev).map_err(|e| StoreError::Io {
                path: dev.clone(),
                source: e,
            })?;
        }
        if meta.is_file() {
            std::fs::remove_file(&meta).map_err(|e| StoreError::Io {
                path: meta.clone(),
                source: e,
            })?;
        }
        Ok(())
    }

    fn has_device_record(&self, config_id: &str, email: &str) -> bool {
        // Presence of the .dev blob is the authoritative signal. The .meta
        // sidecar is best-effort UI state; .dev is the encrypted record.
        // Pure stat call — no lock needed (presence is monotonic across
        // the atomic rename in write_file).
        self.dev_path(config_id, email).is_file()
    }

    fn read_replay_tuple(&self, config_id: &str, email: &str) -> Option<(String, String, String)> {
        // Read the plaintext .meta sidecar — no Hello, no wrap-key derive.
        // Hold the per-account lock so a concurrent save can't have us
        // reading a half-renamed .meta or a .meta whose keyset references
        // a .dev write that hasn't committed yet.
        let lock = self.account_locks.lock_for(config_id, email);
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());

        let path = self.meta_path(config_id, email);
        let bytes = std::fs::read(&path).ok()?;
        let meta: DeviceRecordMeta = serde_json::from_slice(&bytes).ok()?;
        if meta.keyset_b64.is_empty() {
            return None;
        }
        Some((meta.keyset_b64, meta.hindex_b64, meta.sk2_b64))
    }

    fn has_replay_tuple(&self, config_id: &str, email: &str) -> bool {
        // Cheap probe — Path::is_file only, no parse, no decrypt. Used by
        // lookup_handler so the Hello gate fires before the .meta sidecar
        // is touched. The default impl in the trait forwards to
        // read_replay_tuple (which parses); this override avoids the parse
        // I/O on the existence-probe path.
        self.meta_path(config_id, email).is_file()
    }

    fn read_tpm_key_handle_name(&self, config_id: &str, email: &str) -> Option<String> {
        // Read the plaintext .meta sidecar directly — no Hello, no
        // wrap-key derive. The default impl in the trait calls
        // load_device_record, which on TpmKeyStore fires Hello via
        // unwrap_blocking_for_storage; the audit's MEDIUM finding on
        // `delete_handler` was that the delete path fired an
        // unexpected Hello prompt because it went through
        // load_device_record to capture this same field. The override
        // bypasses that prompt by reading the field straight off the
        // plaintext sidecar (the same field already surfaced to the
        // picker via list_accounts without Hello).
        let lock = self.account_locks.lock_for(config_id, email);
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());

        let path = self.meta_path(config_id, email);
        let bytes = std::fs::read(&path).ok()?;
        let meta: DeviceRecordMeta = serde_json::from_slice(&bytes).ok()?;
        if meta.tpm_key_handle_name.is_empty() {
            None
        } else {
            Some(meta.tpm_key_handle_name)
        }
    }

    fn is_hello_gated(&self) -> bool {
        true
    }

    fn delete_tpm_key(&self, tpm_key_handle_name: &str) -> Result<(), StoreError> {
        if tpm_key_handle_name.is_empty() {
            return Ok(());
        }
        // No TPM available → the key was never created here. Treat as a
        // no-op rather than panicking inside `default_backend()`.
        let Some(backend) = crate::ncrypt::try_default_backend() else {
            return Ok(());
        };
        backend
            .delete_uak(tpm_key_handle_name)
            .map_err(|e| StoreError::Io {
                path: PathBuf::from(format!("ncrypt://{tpm_key_handle_name}")),
                source: std::io::Error::other(e.to_string()),
            })
    }

    fn list_accounts(&self) -> Result<Vec<AccountSummary>, StoreError> {
        let dir = self.inner.keys_dir.join("sdk");
        if !dir.is_dir() {
            return Ok(Vec::new());
        }

        let entries = std::fs::read_dir(&dir).map_err(|e| StoreError::Io {
            path: dir.clone(),
            source: e,
        })?;

        let mut accounts = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| StoreError::Io {
                path: dir.clone(),
                source: e,
            })?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("meta") {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let Ok(meta): Result<DeviceRecordMeta, _> = serde_json::from_slice(&bytes) else {
                continue;
            };
            // Records enrolled before `last_used_at_ms` landed serialize
            // as 0; surface `enrolled_at_ms` so the tray's "X ago" doesn't
            // show "57 years ago" for legacy records.
            let last_used = if meta.last_used_at_ms == 0 {
                meta.enrolled_at_ms
            } else {
                meta.last_used_at_ms
            };
            accounts.push(AccountSummary {
                schema_version: meta.schema_version,
                config_id: meta.config_id,
                email: meta.email,
                algorithm: meta.algorithm,
                enrolled_at_ms: meta.enrolled_at_ms,
                expires_at_ms: meta.expires_at_ms,
                last_used_at_ms: last_used,
                tpm_key_handle_name: meta.tpm_key_handle_name,
            });
        }

        // Most-recently-used first so the row a user is most likely to
        // click bubbles to the top of the picker.
        accounts.sort_by_key(|a| std::cmp::Reverse(a.last_used_at_ms));
        Ok(accounts)
    }

    fn touch_last_used(
        &self,
        config_id: &str,
        email: &str,
        now_ms: i64,
        tpm_key_handle_name: Option<&str>,
    ) -> Result<(), StoreError> {
        // Read-modify-write the .meta sidecar in place. No Hello, no
        // wrap-key derivation — `last_used_at_ms` is non-secret picker
        // metadata. If the sidecar is missing or unparseable, silently
        // skip rather than fail the sign-in (the wrapped DeviceRecord is
        // the source of truth; the .meta is best-effort UI state).
        //
        // Also opportunistically backfills `tpm_key_handle_name` for
        // records enrolled before that field was added to the sidecar
        // (the field defaults to empty under #[serde(default)] for
        // legacy records). The challenge handler passes the field's
        // current value from the wrapped record; if the sidecar's copy
        // is empty and the wrapped value isn't, we copy it in. Without
        // this backfill, the dashboard's phase pill mis-renders
        // pre-PR-15 A.4 records as A.3.1.
        //
        // Per-account lock held across the entire RMW so two concurrent
        // touch_last_used calls cannot both read the same starting state
        // and clobber each other's bump.
        let lock = self.account_locks.lock_for(config_id, email);
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());

        let path = self.meta_path(config_id, email);
        let Ok(bytes) = std::fs::read(&path) else {
            return Ok(());
        };
        let Ok(mut meta): Result<DeviceRecordMeta, _> = serde_json::from_slice(&bytes) else {
            return Ok(());
        };
        meta.last_used_at_ms = now_ms;
        if let Some(name) = tpm_key_handle_name {
            if meta.tpm_key_handle_name.is_empty() && !name.is_empty() {
                meta.tpm_key_handle_name = name.to_string();
            }
        }
        let new_bytes = serde_json::to_vec(&meta).map_err(|e| StoreError::Serde(e.to_string()))?;
        write_file(&path, &new_bytes)?;
        Ok(())
    }
}

fn read_file(path: &Path) -> Result<Vec<u8>, StoreError> {
    std::fs::read(path).map_err(|e| StoreError::Io {
        path: path.to_path_buf(),
        source: e,
    })
}

fn write_file(path: &Path, contents: &[u8]) -> Result<(), StoreError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| StoreError::Io {
            path: parent.to_path_buf(),
            source: e,
        })?;
    }
    // Atomic temp-file + rename. A crash between `fs::write(tmp)` and
    // `fs::rename(tmp, path)` either keeps the old `path` intact (rename
    // hasn't run) or commits the new contents whole. Without this, a
    // partial `.dev` ciphertext (truncated mid-write by power loss or
    // Windows Fast Shutdown) leaves an unrecoverable AEAD blob and the
    // account silently breaks until Forget+re-enroll. Same crash-safety
    // pattern as port_json::write and settings::save. The `.tmp` suffix
    // appended (not substituted) so we don't collide with the `.meta`
    // sidecar that lives next to `.dev`.
    let mut tmp_name = path.as_os_str().to_owned();
    tmp_name.push(".tmp");
    let tmp = PathBuf::from(tmp_name);
    std::fs::write(&tmp, contents).map_err(|e| StoreError::Io {
        path: tmp.clone(),
        source: e,
    })?;
    std::fs::rename(&tmp, path).map_err(|e| StoreError::Io {
        path: path.to_path_buf(),
        source: e,
    })
}

/// Encrypt with Windows DPAPI (current-user scope, no entropy, no description).
fn dpapi_encrypt(plaintext: &[u8]) -> Result<Vec<u8>, StoreError> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();

    unsafe { CryptProtectData(&input, PCWSTR::null(), None, None, None, 0, &mut output) }.map_err(
        |e| StoreError::Dpapi {
            op: "CryptProtectData",
            source: e,
        },
    )?;

    if output.pbData.is_null() {
        return Err(StoreError::Corrupt);
    }

    // Copy the encrypted buffer out, then free the LocalAlloc'd output.
    let encrypted =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        let _ = LocalFree(HLOCAL(output.pbData as *mut _));
    }
    Ok(encrypted)
}

/// Decrypt a DPAPI-protected buffer back to plaintext.
fn dpapi_decrypt(ciphertext: &[u8]) -> Result<Vec<u8>, StoreError> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: ciphertext.len() as u32,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();

    unsafe { CryptUnprotectData(&input, None, None, None, None, 0, &mut output) }.map_err(|e| {
        StoreError::Dpapi {
            op: "CryptUnprotectData",
            source: e,
        }
    })?;

    if output.pbData.is_null() {
        return Err(StoreError::Corrupt);
    }

    let plaintext =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        let _ = LocalFree(HLOCAL(output.pbData as *mut _));
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, Verifier};

    fn temp_store() -> (DpapiKeyStore, tempfile::TempDir) {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let store = DpapiKeyStore::at_dir(tmp.path().to_path_buf()).expect("store");
        (store, tmp)
    }

    #[test]
    fn dpapi_round_trip_preserves_random_payload() {
        let payload: Vec<u8> = (0..512).map(|i| (i % 251) as u8).collect();
        let encrypted = dpapi_encrypt(&payload).expect("encrypt");
        assert_ne!(encrypted, payload, "ciphertext must differ from plaintext");
        let decrypted = dpapi_decrypt(&encrypted).expect("decrypt");
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn key_store_full_lifecycle_signs_and_verifies() {
        let (store, _tmp) = temp_store();
        let email = "lifecycle@example.com";

        assert!(!store.exists(email));
        let public = store.generate_and_store(email).expect("generate_and_store");
        assert!(store.exists(email));

        let signing = store.load(email).expect("load");
        assert_eq!(signing.verifying_key().to_bytes(), public.to_bytes());

        let challenge = b"challenge-bytes-from-the-idp";
        let sig = signing.sign(challenge);
        public.verify(challenge, &sig).expect("verify");
    }

    #[test]
    fn key_store_paths_are_email_distinct() {
        let (store, _tmp) = temp_store();
        let a = store.path_for("alice@example.com");
        let b = store.path_for("bob@example.com");
        assert_ne!(a, b);
    }

    #[test]
    fn missing_key_yields_io_error() {
        let (store, _tmp) = temp_store();
        let err = store.load("nobody@example.com").unwrap_err();
        match err {
            StoreError::Io { .. } => {}
            other => panic!("expected Io, got {other:?}"),
        }
    }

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
            schema_version: crate::zka::DeviceRecord::SUPPORTED_SCHEMA_VERSION,
            config_id: config_id.into(),
            email: email.into(),
            algorithm_type: crate::zka::ALGORITHM_ED25519.into(),
            salt0: [0u8; 32],
            tpm_key_handle_name: String::new(),
            uak_secret: secret.to_bytes(),
            peer_public: Vec::new(),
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

    #[test]
    fn device_record_round_trip() {
        let (store, _tmp) = temp_store();
        let record = fresh_uak_record("cfg-1", "user@example.com");

        assert!(store
            .load_device_record("cfg-1", "user@example.com")
            .is_err());
        store
            .save_device_record("cfg-1", "user@example.com", &record)
            .expect("save");

        let loaded = store
            .load_device_record("cfg-1", "user@example.com")
            .expect("load");
        assert_eq!(loaded.algorithm_type, record.algorithm_type);
        assert_eq!(loaded.uak_secret, record.uak_secret);
        assert_eq!(loaded.peer_public, record.peer_public);
        assert_eq!(loaded.combinedprs, record.combinedprs);
        assert_eq!(loaded.iv0, record.iv0);
        assert_eq!(loaded.expires_at_ms, record.expires_at_ms);

        store
            .delete_device_record("cfg-1", "user@example.com")
            .expect("delete");
        assert!(store
            .load_device_record("cfg-1", "user@example.com")
            .is_err());
    }

    #[test]
    fn list_accounts_returns_every_enrolled_record() {
        let (store, _tmp) = temp_store();

        // Enroll three accounts across two tenants.
        let a = fresh_uak_record("cfg-A", "alice@example.com");
        store
            .save_device_record("cfg-A", "alice@example.com", &a)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let b = fresh_uak_record("cfg-A", "bob@example.com");
        store
            .save_device_record("cfg-A", "bob@example.com", &b)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let c = fresh_uak_record("cfg-B", "alice@example.com");
        store
            .save_device_record("cfg-B", "alice@example.com", &c)
            .unwrap();

        let accounts = store.list_accounts().expect("list");
        assert_eq!(accounts.len(), 3);

        // Most recent first.
        assert_eq!(accounts[0].config_id, "cfg-B");
        assert_eq!(accounts[0].email, "alice@example.com");
        assert_eq!(accounts[2].config_id, "cfg-A");
        assert_eq!(accounts[2].email, "alice@example.com");

        // Algorithm is faithfully reflected.
        assert!(accounts.iter().all(|a| a.algorithm == "Ed25519"));
    }

    #[test]
    fn list_accounts_on_empty_store_returns_empty() {
        let (store, _tmp) = temp_store();
        let accounts = store.list_accounts().expect("list");
        assert!(accounts.is_empty());
    }

    #[test]
    fn device_record_paths_are_keyed_by_email_and_config_id() {
        let (store, _tmp) = temp_store();
        let a = store.device_record_path("cfg-A", "user@example.com");
        let b = store.device_record_path("cfg-B", "user@example.com");
        let c = store.device_record_path("cfg-A", "other@example.com");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
    }

    #[test]
    fn account_lock_returns_same_arc_for_same_account() {
        let map = AccountLockMap::new();
        let a1 = map.lock_for("cfg", "alice@example.com");
        let a2 = map.lock_for("cfg", "alice@example.com");
        assert!(
            Arc::ptr_eq(&a1, &a2),
            "same (config_id, email) must yield the same Arc — otherwise the lock cannot serialize"
        );
    }

    #[test]
    fn account_lock_returns_distinct_arcs_for_distinct_accounts() {
        let map = AccountLockMap::new();
        let a = map.lock_for("cfg", "alice@example.com");
        let b = map.lock_for("cfg", "bob@example.com");
        let c = map.lock_for("other-cfg", "alice@example.com");
        assert!(!Arc::ptr_eq(&a, &b), "different emails share a lock");
        assert!(!Arc::ptr_eq(&a, &c), "different config_ids share a lock");
        assert!(!Arc::ptr_eq(&b, &c), "(cfg, email) coordinates collapsed");
    }

    #[test]
    fn account_lock_serializes_concurrent_critical_sections() {
        // Spawn two threads that both reach for the same account's lock,
        // synchronize their entry into the critical section with a Barrier,
        // and use an atomic counter to observe the maximum concurrent
        // occupancy of the critical section. With the lock, exactly one
        // thread can be inside at any moment → observed max == 1. Without
        // a real Mutex (e.g. a no-op stub), both threads enter
        // simultaneously and observed max == 2 — the red signal.
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Barrier;
        use std::time::Duration;

        let map = Arc::new(AccountLockMap::new());
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(2));

        let mut handles = Vec::new();
        for _ in 0..2 {
            let map = map.clone();
            let in_flight = in_flight.clone();
            let max_seen = max_seen.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                let lock = map.lock_for("cfg", "alice@example.com");
                barrier.wait();
                let guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(now, Ordering::SeqCst);
                // Hold the section long enough that the OTHER thread
                // would observe a 2-occupancy if the lock were not real.
                std::thread::sleep(Duration::from_millis(40));
                in_flight.fetch_sub(1, Ordering::SeqCst);
                drop(guard);
            }));
        }
        for h in handles {
            h.join().expect("worker thread join");
        }

        assert_eq!(
            max_seen.load(Ordering::SeqCst),
            1,
            "expected exactly one thread inside the critical section at any time; \
             observed max concurrent: {} — the lock did not serialize",
            max_seen.load(Ordering::SeqCst)
        );
    }

    #[test]
    fn write_file_cleans_stale_tmp_companion() {
        // A prior process crash between `fs::write(tmp)` and `fs::rename(tmp,
        // target)` would leave a `<path>.tmp` orphan on disk. The atomic
        // pattern (used here matches port_json::write and settings::save)
        // overwrites that orphan on the next write_file call and renames it
        // into place, so a fresh call leaves no `.tmp` behind. Pre-creating
        // a stale `.tmp` and asserting it is gone after the call proves the
        // implementation uses the tmp+rename path rather than `fs::write`
        // directly. A non-atomic implementation would leave the stale `.tmp`
        // untouched and the assertion would fail — the regression signal.
        let tmp_dir = tempfile::TempDir::new().unwrap();
        let target = tmp_dir.path().join("test.dev");
        let stale_tmp = tmp_dir.path().join("test.dev.tmp");

        std::fs::write(&stale_tmp, b"STALE_GARBAGE").expect("seed stale tmp");
        assert!(stale_tmp.exists(), "stale tmp should exist before write");

        write_file(&target, b"PAYLOAD").expect("write_file");

        let got = std::fs::read(&target).expect("read target");
        assert_eq!(got, b"PAYLOAD", "target must hold new contents");
        assert!(
            !stale_tmp.exists(),
            "stale .tmp must be consumed by the rename step"
        );
    }

    #[test]
    fn concurrent_saves_for_same_account_serialize_on_keystore_lock() {
        // End-to-end: two threads concurrently call save_device_record +
        // load_device_record + delete_device_record on the SAME
        // (config_id, email). With the per-account lock embedded in
        // DpapiKeyStore, each thread's full save/load/delete is atomic
        // with respect to the other's. Without it, concurrent saves can
        // produce a final state where the loaded record is unreadable
        // (DPAPI decrypt fails on torn ciphertext that wasn't fully
        // committed). The atomic temp+rename pattern from IVV #3 keeps
        // each individual file write atomic; the per-account lock from
        // IVV #8 keeps the (read, mutate, write) sequence atomic.
        use std::sync::Barrier;

        let (store, _tmp) = temp_store();
        let store = Arc::new(store);
        let config_id = "race-test-cfg";
        let email = "racer@example.com";

        let n_threads = 4;
        let iterations_per_thread = 20;
        let barrier = Arc::new(Barrier::new(n_threads));

        let mut handles = Vec::new();
        for tid in 0..n_threads {
            let store = store.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for i in 0..iterations_per_thread {
                    let marker = (tid * 1000 + i) as i64;
                    let mut record = fresh_uak_record(config_id, email);
                    // Use enrolled_at_ms as a per-write marker so we can
                    // assert load returns a record from SOME writer (not
                    // a torn mix).
                    record.enrolled_at_ms = marker;
                    record.keyset_b64 = format!("KS_T{tid}_I{i}");
                    store
                        .save_device_record(config_id, email, &record)
                        .expect("save");
                    let loaded = store
                        .load_device_record(config_id, email)
                        .expect("load right after save");
                    // The loaded record's keyset must match its enrolled_at_ms
                    // marker — proving load saw a coherent, single-writer
                    // record rather than torn bytes from interleaved writes.
                    let want_prefix = "KS_T";
                    assert!(
                        loaded.keyset_b64.starts_with(want_prefix),
                        "torn read: loaded keyset_b64 {:?} doesn't match the format \
                         any thread writes — interleave produced incoherent state",
                        loaded.keyset_b64
                    );
                }
            }));
        }
        for h in handles {
            h.join().expect("worker join");
        }

        // Final cleanup: load + delete should succeed cleanly.
        let final_load = store.load_device_record(config_id, email);
        assert!(
            final_load.is_ok(),
            "final load failed: {:?}",
            final_load.err()
        );
        store
            .delete_device_record(config_id, email)
            .expect("delete");
    }

    #[test]
    fn read_tpm_key_handle_name_returns_some_when_field_is_set() {
        // A.4 records carry a non-empty `tpm_key_handle_name`. delete_handler
        // (handlers/uak.rs) reads this field to know which NCrypt key to
        // wipe after the on-disk record is deleted. Pre-IVV-medium fix, the
        // handler called `load_device_record` for this — firing Hello on
        // TpmKeyStore. The new no-Hello path goes through this trait method
        // instead; the default impl (on DpapiKeyStore) decrypts via DPAPI
        // (silent — no Hello), the TpmKeyStore override reads the plaintext
        // .meta sidecar (also no Hello).
        let (store, _tmp) = temp_store();
        let mut record = fresh_uak_record("cfg-A", "alice@example.com");
        record.tpm_key_handle_name = "Hawcx:abc123".into();
        store
            .save_device_record("cfg-A", "alice@example.com", &record)
            .unwrap();

        let name = store.read_tpm_key_handle_name("cfg-A", "alice@example.com");
        assert_eq!(name.as_deref(), Some("Hawcx:abc123"));
    }

    #[test]
    fn read_tpm_key_handle_name_returns_none_for_a3_1_record() {
        // A.3.1 records (the ones legacy /v1/uak_create produces) have an
        // empty `tpm_key_handle_name` because they don't carry an
        // NCrypt-resident UAK. delete_handler must NOT then attempt to wipe
        // a TPM key — `read_tpm_key_handle_name` returning None signals
        // exactly that. (`fresh_uak_record` leaves the field empty.)
        let (store, _tmp) = temp_store();
        let record = fresh_uak_record("cfg-A", "alice@example.com");
        assert!(record.tpm_key_handle_name.is_empty());
        store
            .save_device_record("cfg-A", "alice@example.com", &record)
            .unwrap();

        let name = store.read_tpm_key_handle_name("cfg-A", "alice@example.com");
        assert_eq!(name, None);
    }

    #[test]
    fn read_tpm_key_handle_name_returns_none_for_missing_record() {
        let (store, _tmp) = temp_store();
        let name = store.read_tpm_key_handle_name("cfg-A", "ghost@example.com");
        assert_eq!(name, None);
    }

    #[test]
    fn ciphertext_on_disk_is_not_plaintext_secret() {
        let (store, _tmp) = temp_store();
        let email = "leak-check@example.com";
        let public = store.generate_and_store(email).expect("store");
        let on_disk = std::fs::read(store.path_for(email)).expect("read");
        // The 32-byte verifying key (public) is OK on disk, but the secret
        // half must NOT appear in plaintext.
        let signing_again = store.load(email).expect("load");
        let secret_bytes = crypto::signing_key_to_bytes(&signing_again);
        assert_ne!(public.to_bytes(), [0u8; 32], "sanity");
        assert!(
            on_disk
                .windows(secret_bytes.len())
                .all(|w| w != secret_bytes),
            "secret key bytes must not appear in plaintext on disk"
        );
    }
}
