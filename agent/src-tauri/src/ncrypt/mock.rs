// In-memory NCryptBackend used by unit tests. Performs P-256 ECDH using
// the `p256` crate; no OS prompts, no TPM access. Stores keys in a
// process-local Mutex<HashMap<name, secret>>.

use std::collections::HashMap;
use std::sync::Mutex;

use hkdf::Hkdf;
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey, SecretKey};
use rand::rngs::OsRng;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{
    EphemeralSecret, EphemeralSecretInner, NCryptBackend, NCryptError, SecretHandle,
    SecretHandleInner, UakHandle, UakHandleInner,
};

/// Stored mock key wraps a SecretKey. Production-grade impls would zero on
/// drop; for tests this is fine since the backend's lifetime is the test.
pub(crate) struct MockKey {
    pub(crate) secret: SecretKey,
}

/// Mock SS — holds the raw 32 bytes. The real impl never has the bytes;
/// the mock impl needs them to perform HKDF in software. Bytes are
/// inaccessible from outside the module (no public accessor).
pub(crate) struct MockSecret {
    bytes: Zeroizing<[u8; 32]>,
}

#[derive(Default)]
pub struct MockBackend {
    keys: Mutex<HashMap<String, SecretKey>>,
}

impl MockBackend {
    #[allow(dead_code)] // Used by tests in zka_a4 + this module's own tests.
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

    fn secret_agreement(
        &self,
        uak: &UakHandle,
        peer_public_sec1: &[u8],
    ) -> Result<SecretHandle, NCryptError> {
        let secret = match &uak.0 {
            UakHandleInner::Mock(k) => &k.secret,
            #[cfg(windows)]
            UakHandleInner::Real(_) => {
                return Err(NCryptError::Malformed("Real handle passed to MockBackend"))
            }
        };

        let encoded = EncodedPoint::from_bytes(peer_public_sec1)
            .map_err(|_| NCryptError::Malformed("peer pubkey not SEC1"))?;
        let peer_pub: PublicKey = Option::from(PublicKey::from_encoded_point(&encoded))
            .ok_or(NCryptError::Malformed("peer pubkey not on P-256 curve"))?;

        let shared = diffie_hellman(secret.to_nonzero_scalar(), peer_pub.as_affine());
        let mut bytes = Zeroizing::new([0u8; 32]);
        bytes.copy_from_slice(shared.raw_secret_bytes().as_slice());
        Ok(SecretHandle(SecretHandleInner::Mock(MockSecret { bytes })))
    }

    fn derive_hkdf(
        &self,
        secret: &SecretHandle,
        salt: &[u8],
        info: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, NCryptError> {
        let bytes = match &secret.0 {
            SecretHandleInner::Mock(s) => &s.bytes,
            #[cfg(windows)]
            SecretHandleInner::Real(_) => {
                return Err(NCryptError::Malformed("Real handle passed to MockBackend"))
            }
        };
        let hk = Hkdf::<Sha256>::new(Some(salt), bytes.as_ref());
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(info, out.as_mut())
            .map_err(|_| NCryptError::Malformed("HKDF expand failed"))?;
        Ok(out)
    }

    fn export_uak_public(&self, uak: &UakHandle) -> Result<[u8; 65], NCryptError> {
        let secret = match &uak.0 {
            UakHandleInner::Mock(k) => &k.secret,
            #[cfg(windows)]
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
    fn hkdf_derivation_is_deterministic_for_fixed_inputs() {
        // The opaque SecretHandle isn't comparable, but we can check that
        // two derivations against the same (uak, peer, salt, info) tuple
        // produce identical 32-byte outputs.
        let backend = MockBackend::new();
        let uak = backend.create_or_open_uak("uak").unwrap();
        let (_peer_secret, peer_pub) = backend.ephemeral_p256_keypair().unwrap();

        let h1 = backend.secret_agreement(&uak, &peer_pub).unwrap();
        let sk_a = backend.derive_hkdf(&h1, b"salt", b"Symmetrickey0").unwrap();

        let h2 = backend.secret_agreement(&uak, &peer_pub).unwrap();
        let sk_b = backend.derive_hkdf(&h2, b"salt", b"Symmetrickey0").unwrap();

        assert_eq!(sk_a.as_ref(), sk_b.as_ref());
    }

    #[test]
    fn hkdf_different_info_gives_different_keys() {
        let backend = MockBackend::new();
        let uak = backend.create_or_open_uak("uak").unwrap();
        let (_peer_secret, peer_pub) = backend.ephemeral_p256_keypair().unwrap();
        let h = backend.secret_agreement(&uak, &peer_pub).unwrap();

        let sk0 = backend.derive_hkdf(&h, b"s", b"Symmetrickey0").unwrap();
        let sk2 = backend.derive_hkdf(&h, b"s", b"Symmetrickey2").unwrap();

        assert_ne!(sk0.as_ref(), sk2.as_ref());
    }

    #[test]
    fn delete_then_open_returns_not_found() {
        let backend = MockBackend::new();
        backend.create_or_open_uak("k").unwrap();
        backend.delete_uak("k").unwrap();
        match backend.open_uak("k") {
            Ok(_) => panic!("expected NotFound after delete"),
            Err(NCryptError::NotFound(_)) => {}
            Err(other) => panic!("expected NotFound, got {other:?}"),
        }
    }
}
