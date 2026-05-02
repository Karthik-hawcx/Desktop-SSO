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

/// Stored mock key wraps a SecretKey. Production-grade impls would zero on
/// drop; for tests this is fine since the backend's lifetime is the test.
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
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(shared.raw_secret_bytes().as_slice());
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
    fn ecdh_is_symmetric_with_ephemeral_peer() {
        let backend = MockBackend::new();
        let uak = backend.create_or_open_uak("uak").unwrap();
        let uak_pub = backend.export_uak_public(&uak).unwrap();

        let (peer_secret, peer_pub) = backend.ephemeral_p256_keypair().unwrap();

        let ss_uak = backend.ecdh(&uak, &peer_pub).unwrap();

        // Compute the other-side ECDH manually to assert symmetry.
        let peer_secret_inner = match peer_secret.0 {
            EphemeralSecretInner::Mock(s) => s,
            #[cfg(windows)]
            EphemeralSecretInner::Real(_) => unreachable!("mock backend never returns real"),
        };
        let uak_pub_encoded = EncodedPoint::from_bytes(uak_pub).unwrap();
        let uak_pub_key: PublicKey =
            Option::from(PublicKey::from_encoded_point(&uak_pub_encoded)).unwrap();
        let ss_peer = diffie_hellman(
            peer_secret_inner.to_nonzero_scalar(),
            uak_pub_key.as_affine(),
        );

        assert_eq!(&ss_uak[..], ss_peer.raw_secret_bytes().as_slice());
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
