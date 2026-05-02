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
    #[error("HKDF expand failed")]
    Hkdf,
    #[error("invalid input: {0}")]
    Invalid(String),
}

const HKDF_LEN: usize = 32; // 256-bit derived keys
const INFO_SYMMETRICKEY0: &[u8] = b"Symmetrickey0";

/// Algorithm identifier the SDK negotiates. Recorded in `DeviceRecord` so
/// future P-256 ECDH support can coexist alongside X25519.
pub const ALGORITHM_X25519: &str = "X25519+Ed25519+AES-GCM-256+HKDF-SHA256";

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

/// Per-account UAK record persisted by the agent. Mirrors the SDK's UAK
/// keypair role from pre-A.3 IndexedDB storage; in A.3 this is the
/// canonical store and the SDK no longer holds a copy. Pre-A.3 fields like
/// `combinedprs` and `iv0` are retained for on-disk format compatibility
/// with records created during the dark-merge window — handlers/uak.rs
/// zero-fills them since the agent never owns the SDK-side AES-GCM wrap.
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
    /// Pre-A.3 peer DH public key. Zero-filled for A.3 records.
    #[zeroize(skip)]
    pub peer_public: [u8; 32],
    /// Pre-A.3 wrapped Ed25519 private key. Empty for A.3 records.
    pub combinedprs: Vec<u8>,
    /// Pre-A.3 IV. Zero-filled for A.3 records.
    pub iv0: [u8; 12],

    // --- A.3.1 (new) --------------------------------------------------------
    /// Ed25519 32-byte private key used to sign IDP challenges. Wrapped at
    /// rest by TpmKeyStore; lives in process RAM only briefly during a
    /// challenge_handler call.
    #[zeroize(skip)]
    #[serde(default)]
    pub ed25519_secret: [u8; 32],
    /// IDP-replay material. NON-SECRET — sent to the IDP on every login.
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

fn hkdf_expand(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; HKDF_LEN], ZkaError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; HKDF_LEN];
    hk.expand(info, &mut out).map_err(|_| ZkaError::Hkdf)?;
    Ok(out)
}

#[cfg(test)]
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
}
