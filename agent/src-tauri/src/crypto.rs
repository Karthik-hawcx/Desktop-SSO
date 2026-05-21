// Ed25519 keygen, signing, and base64url encoding helpers.
// Per spec §4.6: 32-byte raw public keys, 64-byte raw signatures, both
// transported as base64url (no padding).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid base64url: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("malformed key bytes: {0}")]
    BadKey(String),
}

/// Generate a fresh Ed25519 signing key from the OS RNG.
pub fn generate_keypair() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

/// Sign an arbitrary message with the supplied signing key.
pub fn sign(key: &SigningKey, message: &[u8]) -> Signature {
    key.sign(message)
}

/// Encode a public key as base64url-no-pad (32 raw bytes → 43 chars).
pub fn encode_public_key(vk: &VerifyingKey) -> String {
    URL_SAFE_NO_PAD.encode(vk.to_bytes())
}

/// Encode a signature as base64url-no-pad (64 raw bytes → 86 chars).
pub fn encode_signature(sig: &Signature) -> String {
    URL_SAFE_NO_PAD.encode(sig.to_bytes())
}

/// Decode a base64url-encoded challenge into raw bytes.
pub fn decode_challenge(encoded: &str) -> Result<Vec<u8>, CryptoError> {
    Ok(URL_SAFE_NO_PAD.decode(encoded)?)
}

/// Serialize a SigningKey to its 32-byte secret-key representation.
/// The result is the input to the DPAPI store. Treat as sensitive — never log.
pub fn signing_key_to_bytes(key: &SigningKey) -> [u8; 32] {
    key.to_bytes()
}

/// Reconstruct a SigningKey from its 32-byte secret-key representation.
pub fn signing_key_from_bytes(bytes: &[u8]) -> Result<SigningKey, CryptoError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| CryptoError::BadKey(format!("expected 32 bytes, got {}", bytes.len())))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Current Unix wall-clock time as integer milliseconds.
///
/// Replaces the `SystemTime::now().duration_since(UNIX_EPOCH).map(|d|
/// d.as_millis() as i64).unwrap_or(0)` pattern that was duplicated 8+
/// times across `main.rs`, `heartbeat.rs`, `port_json.rs`, `zka.rs`,
/// `zka_a4.rs`, `storage.rs::tests`, and the two HTTP handlers. The
/// `unwrap_or(0)` fallback is consistent across all prior call sites —
/// a monotonic-clock error mid-process is vanishingly rare and the few
/// callers that observe a zero (e.g. `last_used_at_ms`) already handle
/// the `0` sentinel as "no data" per existing semantics. Returning `i64`
/// (rather than `u128` or `u64`) is deliberate: `DeviceRecord::
/// enrolled_at_ms`, `AccountSummary::last_used_at_ms`, the Tauri
/// dashboard's `Date(ms)` JS bridge, and the diagnostics-bundle's
/// `format_relative_time` all already use signed milliseconds.
pub fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;

    #[test]
    fn keygen_sign_verify_roundtrip() {
        let key = generate_keypair();
        let vk = key.verifying_key();

        let msg = b"the quick brown fox jumps over the lazy dog";
        let sig = sign(&key, msg);

        vk.verify(msg, &sig).expect("signature must verify");
    }

    #[test]
    fn signing_key_byte_roundtrip() {
        let original = generate_keypair();
        let bytes = signing_key_to_bytes(&original);
        let reconstructed = signing_key_from_bytes(&bytes).expect("reconstruct");

        let msg = b"deterministic-roundtrip";
        let sig_a = sign(&original, msg);
        let sig_b = sign(&reconstructed, msg);
        assert_eq!(sig_a.to_bytes(), sig_b.to_bytes());
    }

    #[test]
    fn public_key_encoding_is_43_chars() {
        let key = generate_keypair();
        let encoded = encode_public_key(&key.verifying_key());
        assert_eq!(encoded.len(), 43, "32 bytes → 43 b64url chars (no padding)");
        // Round-trip the encoding.
        let decoded = URL_SAFE_NO_PAD
            .decode(&encoded)
            .expect("encoded value must round-trip");
        assert_eq!(decoded, key.verifying_key().to_bytes());
    }

    #[test]
    fn signature_encoding_is_86_chars() {
        let key = generate_keypair();
        let sig = sign(&key, b"sample");
        let encoded = encode_signature(&sig);
        assert_eq!(encoded.len(), 86, "64 bytes → 86 b64url chars (no padding)");
    }

    #[test]
    fn decode_challenge_rejects_garbage() {
        assert!(decode_challenge("===not-base64===").is_err());
    }

    #[test]
    fn now_ms_is_close_to_current_time_and_monotonic() {
        // Sanity: the returned value sits within a sensible Unix-millis
        // band (after 2020-01-01, before 2100-01-01) and a second call
        // never goes backwards. Anything else would indicate a broken
        // monotonic clock or a wraparound bug in the `as i64` cast.
        let a = now_ms();
        let b = now_ms();
        assert!(
            a >= 1_577_836_800_000, // 2020-01-01 UTC in ms
            "now_ms() = {a} is before 2020 — clock or cast broken"
        );
        assert!(
            a < 4_102_444_800_000, // 2100-01-01 UTC in ms
            "now_ms() = {a} is after 2100 — clock or cast broken"
        );
        assert!(b >= a, "now_ms() must not go backwards across calls");
    }
}
