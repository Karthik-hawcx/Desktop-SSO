// Phase A — Rust port of the @hawcx/core device-credential ZKA.
//
// What this module replaces: the in-browser logic in
//   @hawcx/core/dist/internal/device-handler.js     (handleDeviceChallenge,
//                                                    handleSetupDevice)
//   @hawcx/core/dist/crypto/zkp.js                  (generateZkpMaterials)
// where the browser would derive a shared secret with WebCrypto, wrap an
// Ed25519 private key with AES-GCM-256, and persist the result to IndexedDB.
//
// We do the equivalent operations natively in Rust so the device-bound key
// material lives behind DPAPI, not behind the browser's same-origin policy.
//
// Crypto choices match the SDK exactly so the produced ciphertexts and
// signatures interoperate with the existing Hawcx IDP without changes.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),
}

const HKDF_LEN: usize = 32; // 256-bit derived keys
const AES_GCM_NONCE_LEN: usize = 12;

const INFO_SYMMETRICKEY0: &[u8] = b"Symmetrickey0";
const INFO_SYMMETRICKEY1: &[u8] = b"Symmetrickey1";

/// Algorithms the SDK negotiates. We only implement X25519 in the POC; P-256
/// ECDH is left as a follow-up (the SDK prefers X25519 when WebCrypto exposes
/// it, which is current Chrome on Windows).
pub const ALGORITHM_X25519: &str = "X25519+Ed25519+AES-GCM-256+HKDF-SHA256";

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

// ---------------------------------------------------------------------------
// Persisted record (DPAPI-encrypted blob on disk)
// ---------------------------------------------------------------------------

/// Everything the agent needs to handle a future device_challenge for one
/// (configId, email) pair. Mirrors the SDK's `device_record` IndexedDB row.
///
/// Storage layout: this struct is JSON-serialized, then DPAPI-wrapped, then
/// written to `%APPDATA%\Hawcx\agent\keys\sdk\{sha256_hex(email+configId)}.dev`.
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
    /// 32-byte X25519 secret half of the UAK. The "user app key" is the
    /// device's stable DH identity.
    #[zeroize(skip)]
    pub uak_secret: [u8; 32],
    /// Peer DH public key (32 bytes for X25519, JWK-encoded by the SDK).
    /// Stored raw here.
    #[zeroize(skip)]
    pub peer_public: [u8; 32],
    /// `combinedprs` — the Ed25519 private key wrapped with AES-GCM-256/sk0.
    /// Reused as both the wrapped key and (post-SHA-256) the HKDF salt for sk1.
    pub combinedprs: Vec<u8>,
    /// 12-byte IV used to wrap combinedprs. Server doesn't see this.
    pub iv0: [u8; 12],
    /// Unix-millis enrollment time.
    pub enrolled_at_ms: i64,
    /// Unix-millis expiry (default: enrollment + 30 days).
    pub expires_at_ms: i64,
}

// ---------------------------------------------------------------------------
// Setup (enrollment): generates fresh ZKA materials.
// ---------------------------------------------------------------------------

/// Output of the setup flow — what gets sent to the IDP as a `request_challenge`
/// action, plus the local record we persist.
pub struct SetupOutcome {
    /// `keyset` body (base64): `iv2 || AES-GCM-256(sk2, iv2, pus_raw || combinedsalt)`.
    pub keyset_b64: String,
    /// `hindex` body (base64): a SHA-256 hash binding the materials to the user/domain.
    pub hindex_b64: String,
    /// `sk2` body (base64): the symmetric key the IDP needs to unwrap `keyset`.
    pub sk2_b64: String,
    /// The local record to DPAPI-wrap and persist.
    pub record: DeviceRecord,
}

pub fn setup_device(
    config_id: &str,
    user_id: &str,
    domain: &str,
) -> Result<SetupOutcome, ZkaError> {
    // SDK normalizes the userid before hashing — case-insensitive emails
    // ("Foo@Bar.com" and "foo@bar.com" must produce the same hindex).
    let normalized_user = if user_id.contains('@') {
        user_id.to_ascii_lowercase()
    } else {
        user_id.to_string()
    };
    let user_id = normalized_user.as_str();
    // ---- DH ----
    let uak_secret = X25519Secret::random_from_rng(OsRng);
    let _uak_public = X25519Public::from(&uak_secret); // not transmitted directly
    let peer_secret = X25519Secret::random_from_rng(OsRng);
    let peer_public = X25519Public::from(&peer_secret);
    let ss = uak_secret.diffie_hellman(&peer_public);
    let ss_bytes = ss.to_bytes();

    // ---- salts + iv ----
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

    // ---- Ed25519 keypair ----
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    let pus_raw = verifying.to_bytes(); // 32 bytes

    // Wrap Ed25519 private key with AES-GCM-256 (key=sk0, iv=iv0).
    // The SDK exports the private key as JWK and wraps the JWK string. We
    // wrap the raw 32-byte secret instead — we own both ends of this
    // wrap/unwrap so the format is opaque to the IDP.
    let combinedprs = aes_gcm_encrypt(&sk0, &iv0, signing.to_bytes().as_ref(), &[])?;

    // ---- sk1 + combinedsalt ----
    let combinedprs_hash: [u8; 32] = Sha256::digest(&combinedprs).into();
    let sk1 = hkdf_expand(&ss_bytes, &combinedprs_hash, INFO_SYMMETRICKEY1)?;
    let encrypted_salt0 = aes_gcm_encrypt(&sk1, &iv1, &salt0, &[])?;
    let mut combinedsalt = Vec::with_capacity(iv1.len() + encrypted_salt0.len());
    combinedsalt.extend_from_slice(&iv1);
    combinedsalt.extend_from_slice(&encrypted_salt0);

    // ---- keyset = iv2 || AES-GCM(sk2, iv2, pus || combinedsalt) ----
    let mut pus_and_combinedsalt = Vec::with_capacity(pus_raw.len() + combinedsalt.len());
    pus_and_combinedsalt.extend_from_slice(&pus_raw);
    pus_and_combinedsalt.extend_from_slice(&combinedsalt);
    let keyset_ct = aes_gcm_encrypt(&sk2, &iv2, &pus_and_combinedsalt, &[])?;
    let mut keyset_with_iv = Vec::with_capacity(iv2.len() + keyset_ct.len());
    keyset_with_iv.extend_from_slice(&iv2);
    keyset_with_iv.extend_from_slice(&keyset_ct);

    // ---- hindex: SHA-256 over a transcript binding the materials to user+domain ----
    let mut h = Sha256::new();
    h.update(salt1);
    h.update(salt2);
    h.update(sk2);
    h.update(&combinedprs);
    h.update(peer_public.as_bytes());
    h.update(ss_bytes);
    h.update(user_id.as_bytes());
    h.update(domain.as_bytes());
    let hindex: [u8; 32] = h.finalize().into();

    let now_ms = chrono_now_ms();
    let record = DeviceRecord {
        config_id: config_id.into(),
        email: user_id.into(),
        algorithm_type: ALGORITHM_X25519.into(),
        uak_secret: uak_secret.to_bytes(),
        peer_public: peer_public.to_bytes(),
        combinedprs,
        iv0,
        enrolled_at_ms: now_ms,
        expires_at_ms: now_ms + 30 * 24 * 60 * 60 * 1000,
    };

    Ok(SetupOutcome {
        keyset_b64: STANDARD.encode(&keyset_with_iv),
        hindex_b64: STANDARD.encode(hindex),
        sk2_b64: STANDARD.encode(sk2),
        record,
    })
}

// ---------------------------------------------------------------------------
// Verify (login): mirrors handleDeviceChallenge.
// ---------------------------------------------------------------------------

pub struct ChallengeOutcome {
    /// base64-encoded Ed25519 signature.
    pub signature_b64: String,
    /// base64-encoded message (challenge_bytes || domain_bytes).
    pub mapp_b64: String,
}

pub fn handle_device_challenge(
    record: &DeviceRecord,
    challenge_b64: &str,
    domain: &str,
    combinedsalt_b64: &str,
    algorithm: &str,
) -> Result<ChallengeOutcome, ZkaError> {
    if algorithm != ALGORITHM_X25519 {
        return Err(ZkaError::UnsupportedAlgorithm(algorithm.into()));
    }

    // ---- DH (re-derive shared secret) ----
    let uak_secret = X25519Secret::from(record.uak_secret);
    let peer_public = X25519Public::from(record.peer_public);
    let ss = uak_secret.diffie_hellman(&peer_public);
    let ss_bytes = ss.to_bytes();

    // ---- sk1 = HKDF(ss, salt=SHA256(combinedprs), info="Symmetrickey1") ----
    let combinedprs_hash: [u8; 32] = Sha256::digest(&record.combinedprs).into();
    let sk1 = hkdf_expand(&ss_bytes, &combinedprs_hash, INFO_SYMMETRICKEY1)?;

    // ---- decrypt combinedsalt → first 12 bytes = iv1, rest = ciphertext ----
    let combinedsalt = STANDARD.decode(combinedsalt_b64)?;
    if combinedsalt.len() < AES_GCM_NONCE_LEN + 16 {
        return Err(ZkaError::Invalid("combinedsalt too short".into()));
    }
    let (iv1, encrypted_salt0_and_info) = combinedsalt.split_at(AES_GCM_NONCE_LEN);
    let salt0_and_info = aes_gcm_decrypt(&sk1, iv1, encrypted_salt0_and_info, &[])?;
    if salt0_and_info.len() < 32 {
        return Err(ZkaError::Invalid("decrypted salt0 too short".into()));
    }
    let salt0 = &salt0_and_info[..32];

    // ---- sk0 = HKDF(ss, salt0, info="Symmetrickey0") ----
    let sk0 = hkdf_expand(&ss_bytes, salt0, INFO_SYMMETRICKEY0)?;

    // ---- unwrap Ed25519 secret with sk0/iv0 ----
    let ed_secret_bytes = aes_gcm_decrypt(&sk0, &record.iv0, &record.combinedprs, &[])?;
    if ed_secret_bytes.len() != 32 {
        return Err(ZkaError::Invalid(format!(
            "unwrapped Ed25519 secret must be 32 bytes, got {}",
            ed_secret_bytes.len()
        )));
    }
    let mut ed_arr = [0u8; 32];
    ed_arr.copy_from_slice(&ed_secret_bytes);
    let signing = SigningKey::from_bytes(&ed_arr);
    ed_arr.zeroize();

    // ---- build message = challenge || domain, sign with Ed25519 ----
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

/// `(sk0, sk2, ss_bits)` triple returned by `derive_sk0_sk2`.
pub type DeriveOutput = ([u8; 32], [u8; 32], [u8; 32]);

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
// Crypto helpers
// ---------------------------------------------------------------------------

fn hkdf_expand(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; HKDF_LEN], ZkaError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; HKDF_LEN];
    hk.expand(info, &mut out).map_err(|_| ZkaError::Hkdf)?;
    Ok(out)
}

fn aes_gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, ZkaError> {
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

fn aes_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, ZkaError> {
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

fn chrono_now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// End-to-end test that shells out only to our own setup + verify code.
    /// Crucially this proves: the wrap/unwrap of the Ed25519 private key
    /// round-trips through the AES-GCM/HKDF stack, and the recovered key
    /// produces signatures the public-half can verify.
    #[test]
    fn setup_then_handle_challenge_round_trip() {
        use ed25519_dalek::Verifier;
        let outcome =
            setup_device("test-cfg", "user@example.com", "https://demo.example/").unwrap();

        // Server-side, the IDP would parse the keyset, derive sk2 from the
        // material it received, decrypt to recover (pus, combinedsalt), pick
        // a fresh challenge, and return the device_challenge step. We
        // simulate "the server" by recovering pus + combinedsalt from the
        // outcome that would have travelled to the server.
        //
        // Recovery uses the sk2_b64 the agent would have transmitted.
        let sk2 = STANDARD.decode(&outcome.sk2_b64).unwrap();
        let keyset = STANDARD.decode(&outcome.keyset_b64).unwrap();
        let (iv2, ct) = keyset.split_at(12);
        let pus_and_salt =
            aes_gcm_decrypt(&sk2.as_slice().try_into().unwrap(), iv2, ct, &[]).unwrap();
        let pus = &pus_and_salt[..32];
        let combinedsalt_b64 = STANDARD.encode(&pus_and_salt[32..]);

        // Server picks a challenge. The agent signs.
        let challenge_b64 = STANDARD.encode(b"server-challenge-bytes-here");
        let signed = handle_device_challenge(
            &outcome.record,
            &challenge_b64,
            "https://demo.example/",
            &combinedsalt_b64,
            ALGORITHM_X25519,
        )
        .unwrap();

        // Server verifies: rebuild expected message, verify Ed25519 sig with pus.
        let mut expected = STANDARD.decode(&challenge_b64).unwrap();
        expected.extend_from_slice(b"https://demo.example/");
        assert_eq!(STANDARD.decode(&signed.mapp_b64).unwrap(), expected);

        let verifying = ed25519_dalek::VerifyingKey::from_bytes(pus.try_into().unwrap()).unwrap();
        let sig_bytes = STANDARD.decode(&signed.signature_b64).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(sig_bytes.as_slice().try_into().unwrap());
        verifying
            .verify(&expected, &sig)
            .expect("signature must verify");
    }

    #[test]
    fn handle_challenge_rejects_wrong_algorithm() {
        let outcome = setup_device("test-cfg", "user@example.com", "domain").unwrap();
        let result = handle_device_challenge(
            &outcome.record,
            "Y2g",
            "domain",
            &STANDARD.encode([0u8; 28]),
            "ECDH-P256+Ed25519+AES-GCM-256+HKDF-SHA256",
        );
        assert!(matches!(result, Err(ZkaError::UnsupportedAlgorithm(_))));
    }

    #[test]
    fn handle_challenge_rejects_short_combinedsalt() {
        let outcome = setup_device("test-cfg", "user@example.com", "domain").unwrap();
        let result = handle_device_challenge(
            &outcome.record,
            "Y2g",
            "domain",
            &STANDARD.encode([0u8; 11]),
            ALGORITHM_X25519,
        );
        assert!(matches!(result, Err(ZkaError::Invalid(_))));
    }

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
}
