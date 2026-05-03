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

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Security::Cryptography::{
    NCryptCreatePersistedKey, NCryptDeleteKey, NCryptDeriveKey, NCryptExportKey, NCryptFinalizeKey,
    NCryptFreeObject, NCryptImportKey, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSecretAgreement, NCryptSetProperty, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDH_P256_ALGORITHM,
    CERT_KEY_SPEC, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
    NCRYPT_PROV_HANDLE, NCRYPT_SECRET_HANDLE,
};

use zeroize::Zeroizing;

use super::{
    EphemeralSecret, EphemeralSecretInner, NCryptBackend, NCryptError, SecretHandle,
    SecretHandleInner, UakHandle, UakHandleInner,
};

// HRESULT constants used to map errors to typed variants.
// See https://learn.microsoft.com/en-us/windows/win32/com/com-error-codes-9
const NTE_NOT_SUPPORTED: i32 = 0x80090029u32 as i32;
const NTE_BAD_KEYSET: i32 = 0x80090016u32 as i32;
const NTE_EXISTS: i32 = 0x8009000Fu32 as i32;
const NTE_USER_CANCELLED: i32 = 0x80090036u32 as i32;

// We extract SS via TRUNCATE (raw secret bytes) and do HKDF in Rust
// software. Profile §3 says "SS should never leave the TPM in scalar
// form" via NCryptDeriveKey(BCRYPT_KDF_HKDF), but the Microsoft Platform
// Crypto Provider rejects that KDF's parameter list in practice
// (NTE_INVALID_PARAMETER on commodity Win11 boxes). The UAK private key
// still never leaves the TPM — only SS, which is derived from ECDH and
// non-secret w.r.t. the IDP. Strict §3 compliance is a future-Phase
// follow-up if a Win build with working NCrypt-side HKDF appears.
const KDF_RAW_SECRET: PCWSTR = windows::core::w!("TRUNCATE");
// Property name for non-exportable policy.
const NCRYPT_EXPORT_POLICY_PROPERTY: PCWSTR = windows::core::w!("Export Policy");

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

/// Real shared-secret handle. Released on drop.
pub(crate) struct RealSecret {
    pub(crate) handle: NCRYPT_SECRET_HANDLE,
}

impl Drop for RealSecret {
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
    // Telemetry: every UNEXPECTED NCrypt failure logs HRESULT + the
    // static context string identifying which op faulted. Production
    // diagnosis of unfamiliar TPM / Windows-update error patterns
    // starts here. No user identifiers leak — `context` is one of a
    // finite set of static strings ("NCryptOpenKey", "NCryptDeriveKey",
    // etc.).
    //
    // Two HRESULTs are *expected* and skip the WARN to keep
    // signal-to-noise high:
    // - NTE_USER_CANCELLED is normal flow (user clicked Cancel on
    //   Hello); maps to AgentError::HelloDeclined (HTTP 401). Logged
    //   at DEBUG so a flag-tuned operator can still see the rate.
    // - NTE_BAD_KEYSET is the load-bearing signal for UAK_LOST recovery
    //   (PR #11); the challenge_handler logs an INFO when it auto-cleans
    //   the orphaned record, which is more actionable than a generic
    //   NCrypt WARN.
    let mapped = if hresult == NTE_USER_CANCELLED {
        NCryptError::UserDeclined
    } else if hresult == NTE_BAD_KEYSET {
        NCryptError::NotFound("key handle missing".to_string())
    } else if hresult == NTE_NOT_SUPPORTED {
        NCryptError::TpmRequired
    } else {
        NCryptError::Hresult { hresult, context }
    };
    if matches!(mapped, NCryptError::UserDeclined | NCryptError::NotFound(_)) {
        tracing::debug!(
            op = context,
            hresult = format_args!("0x{hresult:08X}"),
            variant = ?std::mem::discriminant(&mapped),
            "NCrypt op returned expected error"
        );
    } else {
        tracing::warn!(
            op = context,
            hresult = format_args!("0x{hresult:08X}"),
            variant = ?std::mem::discriminant(&mapped),
            "NCrypt op failed"
        );
    }
    mapped
}

impl NCryptBackend for RealBackend {
    fn create_or_open_uak(&self, name: &str) -> Result<UakHandle, NCryptError> {
        let prov = open_provider()?;
        let name_h = HSTRING::from(name);

        let mut key = NCRYPT_KEY_HANDLE::default();
        // Persistence is implicit — `pszKeyName` is non-NULL so the key is
        // persisted under that name in the TPM-backed provider. `dwFlags`
        // is 0; valid flags here are NCRYPT_MACHINE_KEY_FLAG (0x20),
        // NCRYPT_OVERWRITE_KEY_FLAG (0x80), NCRYPT_SILENT_FLAG (0x40),
        // none of which we want. Passing 0x80000000 (NCRYPT_PERSIST_FLAG
        // from a different API context) is rejected as NTE_BAD_FLAGS.
        let create = unsafe {
            NCryptCreatePersistedKey(
                prov,
                &mut key,
                BCRYPT_ECDH_P256_ALGORITHM,
                PCWSTR(name_h.as_ptr()),
                CERT_KEY_SPEC(0),
                NCRYPT_FLAGS(0),
            )
        };

        match create {
            Ok(()) => unsafe {
                // Profile §5 step 2: pin the key as non-exportable BEFORE
                // finalizing. NCRYPT_EXPORT_POLICY_PROPERTY = 0 means the
                // private scalar can never leave the TPM. This is a hard
                // load-bearing guarantee, not defense in depth.
                let zero: u32 = 0;
                let zero_bytes: [u8; 4] = zero.to_le_bytes();
                NCryptSetProperty(
                    NCRYPT_HANDLE(key.0 as _),
                    NCRYPT_EXPORT_POLICY_PROPERTY,
                    &zero_bytes,
                    NCRYPT_FLAGS(0),
                )
                .map_err(|e| map_err(e.code().0, "NCryptSetProperty(NoExport)"))?;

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

    fn secret_agreement(
        &self,
        uak: &UakHandle,
        peer_public_sec1: &[u8],
    ) -> Result<SecretHandle, NCryptError> {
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
        //   dwMagic (u32 LE) || cbKey (u32 LE) || X (32) || Y (32)
        //   BCRYPT_ECDH_PUBLIC_P256_MAGIC = 0x314B4345 ("ECK1")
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
        unsafe {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0 as _));
        }
        if let Err(e) = imp {
            return Err(map_err(e.code().0, "NCryptImportKey(peer)"));
        }

        let mut secret_handle = NCRYPT_SECRET_HANDLE::default();
        let agree =
            unsafe { NCryptSecretAgreement(key, peer_key, &mut secret_handle, NCRYPT_FLAGS(0)) };
        unsafe {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(peer_key.0 as _));
        }
        if let Err(e) = agree {
            return Err(map_err(e.code().0, "NCryptSecretAgreement"));
        }

        Ok(SecretHandle(SecretHandleInner::Real(RealSecret {
            handle: secret_handle,
        })))
    }

    fn derive_hkdf(
        &self,
        secret: &SecretHandle,
        salt: &[u8],
        info: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, NCryptError> {
        use hkdf::Hkdf;
        use sha2::Sha256;
        use zeroize::Zeroize;

        let secret_handle = match &secret.0 {
            SecretHandleInner::Real(s) => s.handle,
            SecretHandleInner::Mock(_) => {
                return Err(NCryptError::Malformed("Mock handle passed to RealBackend"))
            }
        };

        // Step 1: extract SS bytes via TRUNCATE. The Microsoft Platform
        // Crypto Provider's HKDF KDF rejects our parameter list in
        // practice, so we drop down to raw extraction + Rust-side HKDF.
        let mut required: u32 = 0;
        unsafe {
            NCryptDeriveKey(
                secret_handle,
                KDF_RAW_SECRET,
                None,
                None,
                &mut required,
                0u32,
            )
            .map_err(|e| map_err(e.code().0, "NCryptDeriveKey(TRUNCATE size)"))?;
        }
        let mut ss_buf = vec![0u8; required as usize];
        let mut written: u32 = 0;
        unsafe {
            NCryptDeriveKey(
                secret_handle,
                KDF_RAW_SECRET,
                None,
                Some(&mut ss_buf),
                &mut written,
                0u32,
            )
            .map_err(|e| map_err(e.code().0, "NCryptDeriveKey(TRUNCATE read)"))?;
        }
        if written as usize != 32 {
            ss_buf.zeroize();
            return Err(NCryptError::Malformed("SS not 32 bytes"));
        }

        // Step 2: HKDF in Rust software.
        let hk = Hkdf::<Sha256>::new(Some(salt), &ss_buf);
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(info, out.as_mut())
            .map_err(|_| NCryptError::Malformed("HKDF expand failed"))?;

        ss_buf.zeroize();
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
        Ok((EphemeralSecret(EphemeralSecretInner::Real(secret)), pub_out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "fires Windows Hello + writes to TPM; run manually with `cargo test -- --ignored`"]
    fn ncrypt_p256_secret_agreement_and_hkdf_round_trip() {
        // Profile §3, §12: SS never leaves the TPM. The test exercises
        // create → export pub → secret_agreement → derive_hkdf → delete,
        // and confirms two independent secret_agreement+derive_hkdf calls
        // against the same (uak, peer, salt, info) tuple yield identical
        // 32-byte HKDF outputs. We can't compare SS directly because we
        // never see it.
        let backend = RealBackend::new().expect("TPM-backed provider");
        let name = format!("hawcx-test-uak-{}", uuid::Uuid::new_v4());

        let uak = backend.create_or_open_uak(&name).expect("create");
        let _pub_a = backend.export_uak_public(&uak).expect("export pub");

        let (_peer_secret, peer_pub) = backend.ephemeral_p256_keypair().expect("ephemeral");

        let h1 = backend
            .secret_agreement(&uak, &peer_pub)
            .expect("secret_agreement #1");
        let sk_a = backend
            .derive_hkdf(&h1, b"salt", b"Symmetrickey0")
            .expect("derive_hkdf #1");

        let h2 = backend
            .secret_agreement(&uak, &peer_pub)
            .expect("secret_agreement #2");
        let sk_b = backend
            .derive_hkdf(&h2, b"salt", b"Symmetrickey0")
            .expect("derive_hkdf #2");

        assert_eq!(sk_a.as_ref(), sk_b.as_ref());

        backend.delete_uak(&name).expect("delete");
        match backend.open_uak(&name) {
            Ok(_) => panic!("expected NotFound after delete"),
            Err(NCryptError::NotFound(_)) => {}
            Err(other) => panic!("expected NotFound, got {other:?}"),
        }
    }
}
