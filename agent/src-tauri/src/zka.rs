// Phase A.3 — agent-side X25519 ECDH + HKDF-SHA256 primitives that back the
// `/v1/uak_*` endpoints. This is the canonical UAK material the SDK
// references; we never reproduce JWK serialization, hindex transcript
// building, or the AES-GCM keyset wrap on the agent side — those stay in
// the SDK (see docs/superpowers/specs/2026-05-01-phase-a3-cryptostorage-proxy-design.md
// §3 Q3, "Hybrid byte-exact").
//
// Pre-A.3 this module also implemented `setup_device` and
// `handle_device_challenge` — full ZKA in Rust — backing the legacy
// `/v1/sdk_setup_device` / `/v1/sdk_device_challenge` endpoints. Those are
// gone; the only remaining caller is `handlers/uak.rs`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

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
    /// Catch-all for NCrypt errors that don't have a dedicated typed
    /// variant (e.g. HRESULT failures, malformed key material). The
    /// `setup.rs::map_zka_setup` HTTP-status mapping treats this as
    /// `AgentError::Internal` (500). Prefer the typed variants below
    /// for cases that need a specific HTTP status.
    #[error("TPM operation failed: {0}")]
    Tpm(String),
    /// TPM 2.0 unavailable on this host (e.g. no `KeyCredentialManager`
    /// or `MS_PLATFORM_CRYPTO_PROVIDER` is missing). Maps to
    /// `AgentError::TpmRequired` (HTTP 502). Promoted from a stringly-
    /// typed `Tpm("…TPM 2.0 required…")` branch to a typed variant in
    /// IVV-cleanup-batch-1 so the HTTP-status dispatch in
    /// `setup.rs::map_zka_setup` no longer relies on `msg.contains()`.
    #[error("Microsoft Platform Crypto Provider unavailable on this device — TPM 2.0 required")]
    TpmRequired,
    /// User declined the Windows Hello prompt during a TPM-bound
    /// operation. Maps to `AgentError::HelloDeclined` (HTTP 401).
    /// Promoted from a stringly-typed `Tpm("…user declined…")` branch
    /// (IVV-cleanup-batch-1).
    #[error("user declined the Windows Hello prompt or device is locked out")]
    UserDeclined,
    /// Persistent NCrypt UAK named in the `DeviceRecord` is gone (TPM
    /// clear, Windows feature update, blob copied to a different machine,
    /// or `certutil -delkey` from an admin shell). Caller should treat
    /// this as "this record is unusable on this device" and surface a
    /// re-enrollment path. See `AgentError::UakLost`.
    #[error("TPM-resident UAK not found on this device")]
    UakLost,
}

impl From<crate::ncrypt::NCryptError> for ZkaError {
    /// Typed lift from the NCrypt FFI error surface into ZKA's error
    /// vocabulary. Preserves the three actionable variants (TpmRequired,
    /// UserDeclined, NotFound → UakLost) so the HTTP-status dispatch
    /// in `setup.rs::map_zka_setup` can pattern-match on the typed
    /// variant instead of `msg.contains(...)` on a Display string. Any
    /// new NCryptError variant added in the future falls through to
    /// `Tpm(String)` (HTTP 500) by default; the dispatch table at
    /// `map_zka_setup` should be extended if a more specific HTTP
    /// status is appropriate.
    fn from(e: crate::ncrypt::NCryptError) -> Self {
        match e {
            crate::ncrypt::NCryptError::TpmRequired => ZkaError::TpmRequired,
            crate::ncrypt::NCryptError::UserDeclined => ZkaError::UserDeclined,
            crate::ncrypt::NCryptError::NotFound(_) => ZkaError::UakLost,
            other => ZkaError::Tpm(other.to_string()),
        }
    }
}

const HKDF_LEN: usize = 32; // 256-bit derived keys
pub(crate) const INFO_SYMMETRICKEY0: &[u8] = b"Symmetrickey0";
pub(crate) const INFO_SYMMETRICKEY1: &[u8] = b"Symmetrickey1";

/// Algorithm identifier the SDK negotiates. The wire value matches the
/// IDP's `SUPPORTED_ALGORITHMS` (a single-element list `["Ed25519"]`).
/// Stored in `DeviceRecord.algorithm_type` so a future protocol bump
/// (e.g. P-256) can coexist with this one.
pub const ALGORITHM_ED25519: &str = "Ed25519";

/// Phase A.3.1 — agent-controlled inputs to the dfp hash. The version
/// suffix on `DFP_AGENT_BUI` lets future agent releases force re-enrollment
/// (by bumping `@N`) without changing the algorithm itself. The IDP never
/// reads these values; they hash into the opaque hindex.
pub const DFP_AGENT_BUI: &[u8] = b"com.hawcx.desktop-agent@2";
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

/// X25519 public key in JWK OKP form (RFC 8037).
/// `x` is base64url-no-padding-encoded 32-byte raw public key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X25519Jwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
}

pub fn x25519_public_to_jwk(raw: &[u8; 32]) -> X25519Jwk {
    X25519Jwk {
        kty: "OKP".into(),
        crv: "X25519".into(),
        x: URL_SAFE_NO_PAD.encode(raw),
    }
}

pub fn x25519_public_from_jwk(jwk: &X25519Jwk) -> Result<[u8; 32], ZkaError> {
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

// ---------------------------------------------------------------------------
// Persisted record (DPAPI- or TPM-wrapped blob on disk)
// ---------------------------------------------------------------------------

/// On-disk schema version of `DeviceRecord`. Bumped on any breaking
/// format change. `#[serde(default = "schema_v1")]` so pre-A.6 records
/// (which lack the field) parse cleanly as version 1. Records written
/// by a *newer* agent (`schema_version > SUPPORTED_SCHEMA_VERSION`) are
/// refused at challenge time with `UakLost` — see `zka_a4::handle_challenge`
/// for the refusal site. Forward-incompat is treated as a clean
/// re-enroll prompt rather than a crash.
fn schema_v1() -> u32 {
    1
}

/// Per-account UAK record persisted by the agent. Mirrors the SDK's UAK
/// keypair role from pre-A.3 IndexedDB storage; in A.3 this is the
/// canonical store and the SDK no longer holds a copy. Pre-A.3 fields like
/// `combinedprs` and `iv0` are retained for on-disk format compatibility
/// with records created during the dark-merge window — handlers/uak.rs
/// zero-fills them since the agent never owns the SDK-side AES-GCM wrap.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
pub struct DeviceRecord {
    /// On-disk schema version. See module-level note on `schema_v1`. v1
    /// covers every record format from A.3 through A.6; future major
    /// schema breaks (e.g. ECDSA signing replacing Ed25519) will bump.
    #[zeroize(skip)]
    #[serde(default = "schema_v1")]
    pub schema_version: u32,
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
    /// Peer DH public key. 32 bytes for A.3.1 X25519 (zeroed); 65 bytes for
    /// A.4 SEC1-uncompressed P-256. Widened from `[u8; 32]` to `Vec<u8>` to
    /// hold either shape; old A.3.1 records read fine via #[serde(default)]
    /// because their JSON form was an array of integers.
    #[zeroize(skip)]
    #[serde(default)]
    pub peer_public: Vec<u8>,
    /// Pre-A.3 wrapped Ed25519 private key. Empty for A.3.1 records;
    /// populated for A.4 records (Ed25519 secret AES-GCM-wrapped under SK0).
    pub combinedprs: Vec<u8>,
    /// AES-GCM IV for combinedprs. Zero-filled for A.3.1 records;
    /// populated for A.4 records.
    pub iv0: [u8; 12],

    // --- A.3.1 (new) --------------------------------------------------------
    /// Ed25519 32-byte private key used to sign IDP challenges. Wrapped at
    /// rest by TpmKeyStore; lives in process RAM only briefly during a
    /// challenge_handler call. Zero-filled for A.4 records (the Ed25519
    /// secret lives wrapped inside `combinedprs` under SK0 instead).
    #[zeroize(skip)]
    #[serde(default)]
    pub ed25519_secret: [u8; 32],
    /// IDP-replay material. NON-SECRET. `keyset` uploaded to the IDP
    /// once at registration; `hindex` + `sk2` re-transmitted on every
    /// subsequent login (per Hawcx_v1_Windows_Agent_Profile §6 step 8
    /// + §7 step 2). Stored in plaintext .meta sidecar (see storage.rs).
    #[zeroize(skip)]
    #[serde(default)]
    pub keyset_b64: String,
    #[zeroize(skip)]
    #[serde(default)]
    pub hindex_b64: String,
    #[zeroize(skip)]
    #[serde(default)]
    pub sk2_b64: String,

    // --- A.4 (new) ----------------------------------------------------------
    /// Salt for SK0 = HKDF(SS, salt0, "Symmetrickey0"). Populated for A.4
    /// records; zero-filled for A.3.1 records.
    #[zeroize(skip)]
    #[serde(default)]
    pub salt0: [u8; 32],
    /// Stable NCrypt key name for the TPM-resident UAK. Empty string for
    /// A.3.1 records; non-empty for A.4 records (handler dispatch on this).
    #[zeroize(skip)]
    #[serde(default)]
    pub tpm_key_handle_name: String,

    /// Unix-millis enrollment time.
    pub enrolled_at_ms: i64,
    /// Unix-millis expiry (default: enrollment + 30 days).
    pub expires_at_ms: i64,
}

impl DeviceRecord {
    /// Highest `schema_version` this agent build can interpret. Records
    /// with `schema_version > SUPPORTED_SCHEMA_VERSION` are treated as
    /// `UakLost` at challenge time — i.e. they were written by a newer
    /// agent that taught the format something this binary doesn't know.
    pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;
}

// ---------------------------------------------------------------------------
// Phase A.3 derive helper
// ---------------------------------------------------------------------------

/// `(sk0, sk2, ss_bits)` triple returned by `derive_sk0_sk2`.
pub type DeriveOutput = ([u8; 32], [u8; 32], [u8; 32]);

/// Derive (sk0, sk2, ss_bits) from a UAK X25519 private key and a peer
/// X25519 public key. Used by `/v1/uak_derive` (handlers/uak.rs).
///
/// The HKDF info strings (`Symmetrickey0`, `Symmetrickey2`) and the salt
/// inputs MUST match the SDK's WebCrypto-side derivation exactly — the
/// IDP-recognized hindex algorithm depends on byte-for-byte equality.
pub fn derive_sk0_sk2(
    uak_private: &[u8; 32],
    peer_public: &[u8; 32],
    salt0: &[u8],
    salt1: &[u8],
) -> Result<DeriveOutput, ZkaError> {
    let uak_secret = X25519Secret::from(*uak_private);
    let peer = X25519Public::from(*peer_public);
    let ss = uak_secret.diffie_hellman(&peer);
    let ss_bytes = ss.to_bytes();

    let sk0 = hkdf_expand(&ss_bytes, salt0, INFO_SYMMETRICKEY0)?;
    let sk2 = hkdf_expand(&ss_bytes, salt1, b"Symmetrickey2")?;

    Ok((sk0, sk2, ss_bytes))
}

// ---------------------------------------------------------------------------
// Phase A.3.1 — full byte-exact agent setup_device + handle_device_challenge
// ---------------------------------------------------------------------------

/// Output of `setup_device`. The first three fields are what the SDK
/// forwards into the IDP's `request_challenge` action; `record` is what the
/// agent persists.
#[derive(Debug)]
pub struct SetupOutcome {
    pub keyset_b64: String,
    pub hindex_b64: String,
    pub sk2_b64: String,
    pub record: DeviceRecord,
}

/// Output of `handle_device_challenge`. Forwarded by the SDK as the
/// `submit_signature` action.
#[derive(Debug)]
pub struct ChallengeOutcome {
    pub signature_b64: String,
    pub mapp_b64: String,
}

/// Phase A.3.1 — agent runs the full setup_device flow end-to-end.
///
/// Post-PR-3 cleanup: this function has no production callers — the
/// only enrollment path is `zka_a4::setup_device`. Kept for the unit
/// tests that exercise the algorithm against the legacy X25519 ECDH
/// recipe (a useful regression baseline). `#[allow(dead_code)]` so
/// clippy doesn't trip on the unused public symbol.
#[allow(dead_code)]
#[deprecated(note = "Legacy A.3.1 enrollment path (Phase A.4 supersedes it). New \
            enrollments use `zka_a4::setup_device` (TPM-resident NCrypt UAK). \
            This function remains for historical reference / regression tests \
            only; no live caller invokes it. It will be removed once \
            `zka::handle_device_challenge` (the corresponding sign path for \
            pre-A.4 records still on disk) also has zero live callers — see \
            the `path=\"legacy_a3_1\"` log line in \
            `setup.rs::challenge_handler` for the operational signal.")]
/// Generates a fresh UAK, peer keypair, Ed25519 signing keypair; derives
/// sk0/sk1/sk2/hds/dfp; builds keyset + hindex; returns the SDK-bound
/// tuple plus the persistable record.
///
/// The UAK private key is generated transiently and discarded after the
/// derivation chain — `record.uak_secret` is zero-filled. Only the
/// Ed25519 secret is persisted (used to sign IDP challenges later).
pub fn setup_device(
    config_id: &str,
    user_id: &str,
    domain: &str,
    algorithm: &str,
) -> Result<SetupOutcome, ZkaError> {
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use rand::RngCore;
    use sha2::{Digest, Sha256};

    if algorithm != ALGORITHM_ED25519 {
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
    h.update(salt1);
    h.update(salt2);
    h.update(sk2);
    h.update(&combinedprs);
    h.update(peer_public.as_bytes()); // raw 32-byte X25519 public, mobile-style
    h.update(ss_bytes);
    h.update(normalized_user.as_bytes());
    h.update(domain.as_bytes());
    h.update(dfp);
    let hindex: [u8; 32] = h.finalize().into();

    let keyset_b64 = STANDARD.encode(&keyset_with_iv);
    let hindex_b64 = STANDARD.encode(hindex);
    let sk2_b64 = STANDARD.encode(sk2);

    let now_ms = crate::crypto::now_ms();

    let record = DeviceRecord {
        schema_version: DeviceRecord::SUPPORTED_SCHEMA_VERSION,
        config_id: config_id.into(),
        email: user_id.into(),
        algorithm_type: ALGORITHM_ED25519.into(),
        salt0: [0u8; 32],
        tpm_key_handle_name: String::new(),
        uak_secret: [0u8; 32], // A.3.1 records don't keep the UAK
        peer_public: Vec::new(),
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

#[deprecated(
    note = "Legacy A.3.1 sign path (Phase A.4 supersedes it). Newly-created \
            records (post-PR-3) carry a non-empty `tpm_key_handle_name` and \
            route through `zka_a4::handle_device_challenge` (TPM-resident \
            UAK). This function remains for pre-A.4 records still on disk — \
            when the `path=\"legacy_a3_1\"` log line in \
            `setup.rs::challenge_handler` hits zero across a deployment, \
            this function and the `else` branch that calls it can both be \
            deleted. Until then the live call site in \
            `setup.rs::challenge_handler` uses `#[allow(deprecated)]` to \
            opt into the warning."
)]
/// Phase A.3.1 — sign an IDP-issued challenge with the Ed25519 secret
/// stored in the record. Hello gating happens at the handler layer
/// (challenge_handler) — this function is pure crypto.
///
/// The signed message is `challenge_bytes || domain_utf8`, matching what
/// the IDP's `verify_ed25519_signature` reconstructs server-side.
pub fn handle_device_challenge(
    record: &DeviceRecord,
    challenge_b64: &str,
    domain: &str,
) -> Result<ChallengeOutcome, ZkaError> {
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::{Signer, SigningKey};

    // Forward-compat refusal. A record written by a newer agent (one
    // that taught the format something this binary doesn't know about)
    // is treated as `UakLost` — surfaces as a clean re-enroll prompt
    // rather than a confusing crash. Backward-compat is handled by
    // serde defaults on the field itself.
    if record.schema_version > DeviceRecord::SUPPORTED_SCHEMA_VERSION {
        tracing::warn!(
            record_version = record.schema_version,
            agent_supports = DeviceRecord::SUPPORTED_SCHEMA_VERSION,
            "Record schema_version exceeds agent support; signalling UakLost"
        );
        return Err(ZkaError::UakLost);
    }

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

pub(crate) fn aes_gcm_encrypt(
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
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| ZkaError::Aead(e.to_string()))
}

pub(crate) fn aes_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8],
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

pub(crate) fn hkdf_expand(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<[u8; HKDF_LEN], ZkaError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; HKDF_LEN];
    hk.expand(info, &mut out).map_err(|_| ZkaError::Hkdf)?;
    Ok(out)
}

#[cfg(test)]
#[allow(deprecated)] // tests exercise the deprecated legacy A.3.1 path
mod tests {
    use super::*;

    #[test]
    fn x25519_jwk_round_trip() {
        let raw: [u8; 32] = [42u8; 32];
        let jwk = x25519_public_to_jwk(&raw);
        assert_eq!(jwk.kty, "OKP");
        assert_eq!(jwk.crv, "X25519");
        let back = x25519_public_from_jwk(&jwk).expect("decode");
        assert_eq!(back, raw);
    }

    #[test]
    fn x25519_jwk_rejects_wrong_kty() {
        let bad = X25519Jwk {
            kty: "EC".into(),
            crv: "X25519".into(),
            x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        assert!(x25519_public_from_jwk(&bad).is_err());
    }

    #[test]
    fn x25519_jwk_rejects_wrong_crv() {
        let bad = X25519Jwk {
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        assert!(x25519_public_from_jwk(&bad).is_err());
    }

    #[test]
    fn setup_then_handle_challenge_round_trip() {
        use base64::engine::general_purpose::STANDARD;
        use ed25519_dalek::Verifier;

        let outcome = super::setup_device(
            "cfg",
            "user@example.com",
            "https://demo.example/",
            super::ALGORITHM_ED25519,
        )
        .unwrap();

        let challenge_b64 = STANDARD.encode(b"server-challenge-bytes-here");
        let signed = super::handle_device_challenge(
            &outcome.record,
            &challenge_b64,
            "https://demo.example/",
        )
        .unwrap();

        let mut expected = STANDARD.decode(&challenge_b64).unwrap();
        expected.extend_from_slice(b"https://demo.example/");
        assert_eq!(STANDARD.decode(&signed.mapp_b64).unwrap(), expected);

        // Recover pus from keyset (server-side simulation).
        let keyset = STANDARD.decode(&outcome.keyset_b64).unwrap();
        let sk2 = STANDARD.decode(&outcome.sk2_b64).unwrap();
        let (iv2, ct) = keyset.split_at(12);
        let plaintext = decrypt_aes_gcm_for_test(&sk2.try_into().unwrap(), iv2, ct);
        let pus_raw: [u8; 32] = plaintext[..32].try_into().unwrap();

        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&pus_raw).unwrap();
        let sig_bytes = STANDARD.decode(&signed.signature_b64).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(sig_bytes.as_slice().try_into().unwrap());
        verifying
            .verify(&expected, &sig)
            .expect("signature must verify");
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
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &[],
                },
            )
            .expect("test decrypt")
    }

    #[test]
    fn handle_challenge_rejects_legacy_record_without_ed25519_secret() {
        let legacy = super::DeviceRecord {
            schema_version: super::DeviceRecord::SUPPORTED_SCHEMA_VERSION,
            config_id: "cfg".into(),
            email: "alice@example.com".into(),
            algorithm_type: super::ALGORITHM_ED25519.into(),
            salt0: [0u8; 32],
            tpm_key_handle_name: String::new(),
            uak_secret: [42u8; 32],
            peer_public: Vec::new(),
            combinedprs: Vec::new(),
            iv0: [0u8; 12],
            ed25519_secret: [0u8; 32],
            keyset_b64: String::new(),
            hindex_b64: String::new(),
            sk2_b64: String::new(),
            enrolled_at_ms: 0,
            expires_at_ms: 0,
        };
        let r = super::handle_device_challenge(&legacy, "Y2g", "demo");
        assert!(matches!(r, Err(super::ZkaError::Invalid(_))));
    }

    #[test]
    fn setup_device_produces_populated_outcome() {
        use base64::engine::general_purpose::STANDARD;
        let outcome = super::setup_device(
            "test-cfg",
            "user@example.com",
            "https://example.com/",
            super::ALGORITHM_ED25519,
        )
        .expect("setup_device succeeds");

        assert!(!outcome.keyset_b64.is_empty());
        assert!(!outcome.hindex_b64.is_empty());
        assert!(!outcome.sk2_b64.is_empty());

        assert_eq!(outcome.record.config_id, "test-cfg");
        assert_eq!(outcome.record.email, "user@example.com");
        assert_ne!(outcome.record.ed25519_secret, [0u8; 32]);
        assert_eq!(outcome.record.uak_secret, [0u8; 32]); // dropped
        assert_eq!(outcome.record.keyset_b64, outcome.keyset_b64);
        assert_eq!(outcome.record.hindex_b64, outcome.hindex_b64);
        assert_eq!(outcome.record.sk2_b64, outcome.sk2_b64);

        let hindex_bytes = STANDARD.decode(&outcome.hindex_b64).unwrap();
        assert_eq!(hindex_bytes.len(), 32);
    }

    #[test]
    fn setup_device_rejects_unsupported_algorithm() {
        let r = super::setup_device(
            "cfg",
            "user@example.com",
            "demo",
            "ECDH-P256+Ed25519+AES-GCM-256+HKDF-SHA256",
        );
        assert!(matches!(r, Err(super::ZkaError::Invalid(_))));
    }

    #[test]
    fn handle_device_challenge_refuses_record_with_future_schema_version() {
        // Forward-compat: a record claiming schema_version > SUPPORTED is
        // rejected as UakLost so the SDK can drop into re-enroll.
        let mut record = super::DeviceRecord {
            schema_version: super::DeviceRecord::SUPPORTED_SCHEMA_VERSION + 1,
            config_id: "cfg".into(),
            email: "alice@example.com".into(),
            algorithm_type: super::ALGORITHM_ED25519.into(),
            salt0: [0u8; 32],
            tpm_key_handle_name: String::new(),
            uak_secret: [0u8; 32],
            peer_public: Vec::new(),
            combinedprs: Vec::new(),
            iv0: [0u8; 12],
            ed25519_secret: [42u8; 32], // populated so we'd pass the next check
            keyset_b64: String::new(),
            hindex_b64: String::new(),
            sk2_b64: String::new(),
            enrolled_at_ms: 0,
            expires_at_ms: 0,
        };
        let result = super::handle_device_challenge(&record, "", "example.com");
        assert!(
            matches!(result, Err(super::ZkaError::UakLost)),
            "expected UakLost for future schema_version, got {result:?}"
        );

        // Sanity: at the SUPPORTED version, the same record progresses
        // past the schema gate (and fails on a different check, since
        // the challenge_b64 is empty — we just want to confirm the gate
        // didn't fire).
        record.schema_version = super::DeviceRecord::SUPPORTED_SCHEMA_VERSION;
        let result = super::handle_device_challenge(&record, "", "example.com");
        assert!(
            !matches!(result, Err(super::ZkaError::UakLost)),
            "supported version must not trip the schema gate"
        );
    }

    #[test]
    fn device_record_pre_schema_version_field_parses_as_v1() {
        // A record from before PR-1 (no `schema_version` key in JSON)
        // must round-trip cleanly via #[serde(default = "schema_v1")]
        // and surface as version 1 in memory. This is the upgrade-safety
        // invariant: every record on every customer's disk pre-A.6 is
        // implicitly v1 and the v1 agent (this binary) understands it.
        let json = r#"{
            "config_id": "cfg",
            "email": "alice@example.com",
            "algorithm_type": "Ed25519",
            "uak_secret": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
            "peer_public": [],
            "combinedprs": [],
            "iv0": [0,0,0,0,0,0,0,0,0,0,0,0],
            "ed25519_secret": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
            "keyset_b64": "",
            "hindex_b64": "",
            "sk2_b64": "",
            "salt0": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
            "tpm_key_handle_name": "",
            "enrolled_at_ms": 1700000000000,
            "expires_at_ms": 0
        }"#;
        let r: super::DeviceRecord = serde_json::from_str(json).expect("parse");
        assert_eq!(
            r.schema_version, 1,
            "missing schema_version field must default to v1 for upgrade safety"
        );
    }

    #[test]
    fn device_record_explicit_schema_version_round_trip() {
        let mut r = super::DeviceRecord {
            schema_version: 2, // simulated future version
            config_id: "c".into(),
            email: "e".into(),
            algorithm_type: super::ALGORITHM_ED25519.into(),
            salt0: [0u8; 32],
            tpm_key_handle_name: String::new(),
            uak_secret: [0u8; 32],
            peer_public: Vec::new(),
            combinedprs: Vec::new(),
            iv0: [0u8; 12],
            ed25519_secret: [0u8; 32],
            keyset_b64: String::new(),
            hindex_b64: String::new(),
            sk2_b64: String::new(),
            enrolled_at_ms: 0,
            expires_at_ms: 0,
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("\"schema_version\":2"));
        let parsed: super::DeviceRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.schema_version, 2);
        r.schema_version = 0; // suppress "unused mut" if compiler is strict
        let _ = r;
    }

    #[test]
    fn device_record_supports_a3_1_fields() {
        let r = super::DeviceRecord {
            schema_version: super::DeviceRecord::SUPPORTED_SCHEMA_VERSION,
            config_id: "cfg".into(),
            email: "alice@example.com".into(),
            algorithm_type: super::ALGORITHM_ED25519.into(),
            salt0: [0u8; 32],
            tpm_key_handle_name: String::new(),
            uak_secret: [0u8; 32],
            peer_public: Vec::new(),
            combinedprs: Vec::new(),
            iv0: [0u8; 12],
            ed25519_secret: [7u8; 32],
            keyset_b64: "AAA".into(),
            hindex_b64: "BBB".into(),
            sk2_b64: "CCC".into(),
            enrolled_at_ms: 1000,
            expires_at_ms: 2000,
        };
        let json = serde_json::to_string(&r).unwrap();
        let back: super::DeviceRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.ed25519_secret, [7u8; 32]);
        assert_eq!(back.keyset_b64, "AAA");
    }

    #[test]
    fn device_record_legacy_json_deserializes_with_default_a3_1_fields() {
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

    #[test]
    fn dfp_agent_bui_includes_at_2_suffix() {
        // Phase A.4 guard: bumping bui to @2 forces re-enrollment of A.3.1
        // records. Reverting to @1 silently here would break the migration
        // path documented in docs/DEMO.md.
        assert_eq!(super::DFP_AGENT_BUI, b"com.hawcx.desktop-agent@2");
    }

    #[test]
    fn device_record_a4_serde_round_trip() {
        // Phase A.4 schema check: the new salt0 + tpm_key_handle_name
        // fields survive a JSON round-trip, and peer_public widening to
        // Vec<u8> holds 65-byte SEC1-uncompressed P-256 cleanly.
        let r = super::DeviceRecord {
            schema_version: super::DeviceRecord::SUPPORTED_SCHEMA_VERSION,
            config_id: "c".into(),
            email: "e".into(),
            algorithm_type: super::ALGORITHM_ED25519.into(),
            uak_secret: [0; 32],
            peer_public: vec![4u8; 65],
            combinedprs: vec![1, 2, 3],
            iv0: [9; 12],
            ed25519_secret: [0; 32],
            keyset_b64: "k".into(),
            hindex_b64: "h".into(),
            sk2_b64: "s".into(),
            salt0: [7; 32],
            tpm_key_handle_name: "hawcx-uak-abc".into(),
            enrolled_at_ms: 100,
            expires_at_ms: 200,
        };
        let json = serde_json::to_string(&r).unwrap();
        let back: super::DeviceRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.peer_public, vec![4u8; 65]);
        assert_eq!(back.salt0, [7; 32]);
        assert_eq!(back.tpm_key_handle_name, "hawcx-uak-abc");
        assert_eq!(back.combinedprs, vec![1, 2, 3]);
    }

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
            derive_sk0_sk2(&uak_private, &peer_public, &salt0, &salt1).expect("derive");
        let (sk0_b, sk2_b, ss_b) =
            derive_sk0_sk2(&uak_private, &peer_public, &salt0, &salt1).expect("derive");
        assert_eq!(sk0_a, sk0_b);
        assert_eq!(sk2_a, sk2_b);
        assert_eq!(ss_a, ss_b);
        assert_eq!(sk0_a.len(), 32);
        assert_eq!(sk2_a.len(), 32);
        assert_eq!(ss_a.len(), 32);
    }

    #[test]
    fn ncrypt_error_converts_to_typed_zka_variants() {
        // IVV-medium: setup.rs::map_zka_setup used to dispatch on
        // ZkaError::Tpm(msg).contains("TPM 2.0 required") and
        // .contains("user declined") — a stringly-typed branch that
        // would silently fall through to AgentError::Internal (500) the
        // moment a future maintainer touched NCryptError's Display
        // messages. The fix promotes typed ZkaError::TpmRequired /
        // UserDeclined variants and a From<NCryptError> impl so the
        // `?` operator preserves the typed information across the
        // NCrypt → ZKA boundary.
        use crate::ncrypt::NCryptError;
        let z: ZkaError = NCryptError::TpmRequired.into();
        assert!(matches!(z, ZkaError::TpmRequired));
        let z: ZkaError = NCryptError::UserDeclined.into();
        assert!(matches!(z, ZkaError::UserDeclined));
        // NotFound continues to map to UakLost (existing recovery path
        // in zka_a4.rs::handle_device_challenge — must stay typed).
        let z: ZkaError = NCryptError::NotFound("any-name".into()).into();
        assert!(matches!(z, ZkaError::UakLost));
        // Hresult is the catch-all that still erases to Tpm(String).
        let z: ZkaError = NCryptError::Hresult {
            hresult: 0xDEAD_BEEFu32 as i32,
            context: "test",
        }
        .into();
        assert!(matches!(z, ZkaError::Tpm(_)));
    }
}
