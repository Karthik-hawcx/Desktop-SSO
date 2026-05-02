// Phase A.4 — Real Win32 NCrypt backend.
//
// Calls the "Microsoft Platform Crypto Provider" (TPM 2.0 backed). Each
// public method reopens the provider handle as needed (these are cheap).
// Key handles are released via NCryptFreeObject when they drop.
//
// We deliberately do NOT set NCRYPT_UI_PROTECT_KEY_FLAG / NCRYPT_PCP_REQUIRE_UI_AUTH
// here — the agent's biometric.rs / tpm.rs already gate every challenge with a
// Windows Hello prompt at the wrap-key derivation step, so the user already
// sees Hello once per login. Empirically determining whether the OS-level
// Hello cache would suppress an additional NCrypt prompt is out of scope for
// PR 1 (per spec §15); revisit if we want defense-in-depth.

use windows::core::{PCWSTR, HSTRING};
use windows::Win32::Security::Cryptography::{
    NCryptCreatePersistedKey, NCryptDeleteKey, NCryptDeriveKey, NCryptExportKey,
    NCryptFinalizeKey, NCryptFreeObject, NCryptImportKey, NCryptOpenKey,
    NCryptOpenStorageProvider, NCryptSecretAgreement, BCRYPT_ECCPUBLIC_BLOB,
    BCRYPT_ECDH_P256_ALGORITHM, CERT_KEY_SPEC, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_FLAGS,
    NCRYPT_HANDLE, NCRYPT_KEY_HANDLE, NCRYPT_PROV_HANDLE, NCRYPT_SECRET_HANDLE,
};

use zeroize::Zeroizing;

use super::{
    EphemeralSecret, EphemeralSecretInner, NCryptBackend, NCryptError, UakHandle, UakHandleInner,
};

// HRESULT constants used to map errors to typed variants.
// See https://learn.microsoft.com/en-us/windows/win32/com/com-error-codes-9
const NTE_NOT_SUPPORTED: i32 = 0x80090029u32 as i32;
const NTE_BAD_KEYSET: i32 = 0x80090016u32 as i32;
const NTE_EXISTS: i32 = 0x8009000Fu32 as i32;
const NTE_USER_CANCELLED: i32 = 0x80090036u32 as i32;

const KDF_RAW_SECRET: PCWSTR = windows::core::w!("TRUNCATE");

pub struct RealBackend;

impl RealBackend {
    pub fn new() -> Result<Self, NCryptError> {
        // Open the provider once at startup to verify it exists; close
        // immediately. Each subsequent operation reopens.
        let prov = open_provider()?;
        unsafe {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0 as _));
        }
        Ok(Self)
    }
}

pub(crate) struct RealKey {
    pub(crate) handle: NCRYPT_KEY_HANDLE,
}

impl Drop for RealKey {
    fn drop(&mut self) {
        unsafe {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(self.handle.0 as _));
        }
    }
}

fn open_provider() -> Result<NCRYPT_PROV_HANDLE, NCryptError> {
    let mut prov = NCRYPT_PROV_HANDLE::default();
    let result = unsafe { NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    if let Err(e) = result {
        let code = e.code().0;
        if code == NTE_NOT_SUPPORTED {
            return Err(NCryptError::TpmRequired);
        }
        return Err(NCryptError::Hresult {
            hresult: code,
            context: "NCryptOpenStorageProvider",
        });
    }
    Ok(prov)
}

fn map_err(hresult: i32, context: &'static str) -> NCryptError {
    if hresult == NTE_USER_CANCELLED {
        NCryptError::UserDeclined
    } else if hresult == NTE_BAD_KEYSET {
        NCryptError::NotFound("key handle missing".to_string())
    } else if hresult == NTE_NOT_SUPPORTED {
        NCryptError::TpmRequired
    } else {
        NCryptError::Hresult { hresult, context }
    }
}

impl NCryptBackend for RealBackend {
    fn create_or_open_uak(&self, name: &str) -> Result<UakHandle, NCryptError> {
        let prov = open_provider()?;
        let name_h = HSTRING::from(name);

        let mut key = NCRYPT_KEY_HANDLE::default();
        // NCRYPT_PERSIST_FLAG = 0x80000000 — write to TPM-backed storage.
        let create = unsafe {
            NCryptCreatePersistedKey(
                prov,
                &mut key,
                BCRYPT_ECDH_P256_ALGORITHM,
                PCWSTR(name_h.as_ptr()),
                CERT_KEY_SPEC(0),
                NCRYPT_FLAGS(0x80000000u32),
            )
        };

        match create {
            Ok(()) => unsafe {
                NCryptFinalizeKey(key, NCRYPT_FLAGS(0))
                    .map_err(|e| map_err(e.code().0, "NCryptFinalizeKey"))?;
            },
            Err(e) if e.code().0 == NTE_EXISTS => unsafe {
                NCryptOpenKey(
                    prov,
                    &mut key,
                    PCWSTR(name_h.as_ptr()),
                    CERT_KEY_SPEC(0),
                    NCRYPT_FLAGS(0),
                )
                    .map_err(|e| map_err(e.code().0, "NCryptOpenKey(existing)"))?;
            },
            Err(e) => {
                unsafe {
                    let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0 as _));
                }
                return Err(map_err(e.code().0, "NCryptCreatePersistedKey"));
            }
        }

        unsafe {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0 as _));
        }

        Ok(UakHandle(UakHandleInner::Real(RealKey { handle: key })))
    }

    fn open_uak(&self, name: &str) -> Result<UakHandle, NCryptError> {
        let prov = open_provider()?;
        let name_h = HSTRING::from(name);
        let mut key = NCRYPT_KEY_HANDLE::default();
        let res = unsafe {
            NCryptOpenKey(
                    prov,
                    &mut key,
                    PCWSTR(name_h.as_ptr()),
                    CERT_KEY_SPEC(0),
                    NCRYPT_FLAGS(0),
                )
        };
        unsafe {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0 as _));
        }
        res.map_err(|e| map_err(e.code().0, "NCryptOpenKey"))?;
        Ok(UakHandle(UakHandleInner::Real(RealKey { handle: key })))
    }

    fn ecdh(
        &self,
        uak: &UakHandle,
        peer_public_sec1: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, NCryptError> {
        if peer_public_sec1.len() != 65 || peer_public_sec1[0] != 0x04 {
            return Err(NCryptError::Malformed(
                "peer pubkey must be 65-byte SEC1 uncompressed",
            ));
        }

        let key = match &uak.0 {
            UakHandleInner::Real(k) => k.handle,
            UakHandleInner::Mock(_) => {
                return Err(NCryptError::Malformed("Mock handle passed to RealBackend"))
            }
        };

        // Build a BCRYPT_ECCKEY_BLOB for the peer pubkey.
        // Layout: dwMagic (u32 LE) || cbKey (u32 LE) || X (32) || Y (32)
        // BCRYPT_ECDH_PUBLIC_P256_MAGIC = 0x314B4345 ("ECK1")
        let mut blob = Vec::with_capacity(8 + 64);
        blob.extend_from_slice(&0x314B4345u32.to_le_bytes());
        blob.extend_from_slice(&32u32.to_le_bytes());
        blob.extend_from_slice(&peer_public_sec1[1..]); // X || Y

        let prov = open_provider()?;
        let mut peer_key = NCRYPT_KEY_HANDLE::default();
        let imp = unsafe {
            NCryptImportKey(
                prov,
                NCRYPT_KEY_HANDLE::default(),
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                &mut peer_key,
                &blob,
                NCRYPT_FLAGS(0),
            )
        };
        if let Err(e) = imp {
            unsafe {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0 as _));
            }
            return Err(map_err(e.code().0, "NCryptImportKey(peer)"));
        }

        let mut secret_handle = NCRYPT_SECRET_HANDLE::default();
        let agree =
            unsafe { NCryptSecretAgreement(key, peer_key, &mut secret_handle, NCRYPT_FLAGS(0)) };
        if let Err(e) = agree {
            unsafe {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(peer_key.0 as _));
                let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0 as _));
            }
            return Err(map_err(e.code().0, "NCryptSecretAgreement"));
        }

        // Probe required size, then read.
        let mut required: u32 = 0;
        let probe = unsafe {
            NCryptDeriveKey(
                secret_handle,
                KDF_RAW_SECRET,
                None,
                None,
                &mut required,
                0u32,
            )
        };
        if let Err(e) = probe {
            unsafe {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(secret_handle.0 as _));
                let _ = NCryptFreeObject(NCRYPT_HANDLE(peer_key.0 as _));
                let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0 as _));
            }
            return Err(map_err(e.code().0, "NCryptDeriveKey(size)"));
        }

        let mut buf = vec![0u8; required as usize];
        let mut written: u32 = 0;
        let read = unsafe {
            NCryptDeriveKey(
                secret_handle,
                KDF_RAW_SECRET,
                None,
                Some(&mut buf),
                &mut written,
                0u32,
            )
        };
        unsafe {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(secret_handle.0 as _));
            let _ = NCryptFreeObject(NCRYPT_HANDLE(peer_key.0 as _));
            let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0 as _));
        }
        read.map_err(|e| map_err(e.code().0, "NCryptDeriveKey(read)"))?;

        if written as usize != 32 {
            return Err(NCryptError::Malformed("derived secret not 32 bytes"));
        }

        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&buf);
        Ok(out)
    }

    fn export_uak_public(&self, uak: &UakHandle) -> Result<[u8; 65], NCryptError> {
        let key = match &uak.0 {
            UakHandleInner::Real(k) => k.handle,
            UakHandleInner::Mock(_) => {
                return Err(NCryptError::Malformed("Mock handle passed to RealBackend"))
            }
        };

        let mut required: u32 = 0;
        unsafe {
            NCryptExportKey(
                key,
                NCRYPT_KEY_HANDLE::default(),
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                None,
                &mut required,
                NCRYPT_FLAGS(0),
            )
            .map_err(|e| map_err(e.code().0, "NCryptExportKey(size)"))?;
        }
        let mut blob = vec![0u8; required as usize];
        let mut written: u32 = 0;
        unsafe {
            NCryptExportKey(
                key,
                NCRYPT_KEY_HANDLE::default(),
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                Some(&mut blob),
                &mut written,
                NCRYPT_FLAGS(0),
            )
            .map_err(|e| map_err(e.code().0, "NCryptExportKey(read)"))?;
        }

        // BCRYPT_ECCKEY_BLOB layout: dwMagic (4) + cbKey (4) + X (cbKey) + Y (cbKey)
        if blob.len() < 8 + 64 {
            return Err(NCryptError::Malformed("export blob too short"));
        }
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&blob[8..40]);
        out[33..65].copy_from_slice(&blob[40..72]);
        Ok(out)
    }

    fn delete_uak(&self, name: &str) -> Result<(), NCryptError> {
        let prov = open_provider()?;
        let name_h = HSTRING::from(name);
        let mut key = NCRYPT_KEY_HANDLE::default();
        let opened = unsafe {
            NCryptOpenKey(
                    prov,
                    &mut key,
                    PCWSTR(name_h.as_ptr()),
                    CERT_KEY_SPEC(0),
                    NCRYPT_FLAGS(0),
                )
        };
        match opened {
            Ok(()) => {
                unsafe {
                    NCryptDeleteKey(key, 0u32)
                        .map_err(|e| map_err(e.code().0, "NCryptDeleteKey"))?;
                    let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0 as _));
                }
                Ok(())
            }
            Err(e) if e.code().0 == NTE_BAD_KEYSET => {
                // Key already gone — idempotent success.
                unsafe {
                    let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0 as _));
                }
                Ok(())
            }
            Err(e) => {
                unsafe {
                    let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0 as _));
                }
                Err(map_err(e.code().0, "NCryptOpenKey(for delete)"))
            }
        }
    }

    fn ephemeral_p256_keypair(&self) -> Result<(EphemeralSecret, [u8; 65]), NCryptError> {
        // The recipe's "peer" keypair is used once for ECDH at enrollment
        // and dropped immediately. We don't need to put it in the TPM —
        // generating with the p256 crate is fine.
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let secret = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let public = secret.public_key();
        let encoded = public.to_encoded_point(false);
        let bytes = encoded.as_bytes();
        if bytes.len() != 65 {
            return Err(NCryptError::Malformed("ephemeral pubkey not 65 bytes"));
        }
        let mut pub_out = [0u8; 65];
        pub_out.copy_from_slice(bytes);
        Ok((
            EphemeralSecret(EphemeralSecretInner::Real(secret)),
            pub_out,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "fires Windows Hello + writes to TPM; run manually with `cargo test -- --ignored`"]
    fn ncrypt_p256_full_round_trip() {
        let backend = RealBackend::new().expect("TPM-backed provider");
        let name = format!("hawcx-test-uak-{}", uuid::Uuid::new_v4());

        let uak = backend.create_or_open_uak(&name).expect("create");
        let pub_a = backend.export_uak_public(&uak).expect("export pub");

        let (peer_secret, peer_pub) = backend.ephemeral_p256_keypair().expect("ephemeral");

        let ss_uak = backend.ecdh(&uak, &peer_pub).expect("ecdh");

        // Reverse-direction ECDH using the p256 crate to confirm symmetry.
        use p256::ecdh::diffie_hellman;
        use p256::elliptic_curve::sec1::FromEncodedPoint;
        use p256::{EncodedPoint, PublicKey};
        let pub_a_encoded = EncodedPoint::from_bytes(&pub_a).unwrap();
        let pub_a_key: PublicKey =
            Option::from(PublicKey::from_encoded_point(&pub_a_encoded)).unwrap();
        let peer_secret_inner = match peer_secret.0 {
            EphemeralSecretInner::Real(s) => s,
            EphemeralSecretInner::Mock(_) => unreachable!(),
        };
        let ss_peer = diffie_hellman(peer_secret_inner.to_nonzero_scalar(), pub_a_key.as_affine());
        assert_eq!(&ss_uak[..], ss_peer.raw_secret_bytes().as_slice());

        backend.delete_uak(&name).expect("delete");
        match backend.open_uak(&name) {
            Ok(_) => panic!("expected NotFound after delete"),
            Err(NCryptError::NotFound(_)) => {}
            Err(other) => panic!("expected NotFound, got {other:?}"),
        }
    }
}
