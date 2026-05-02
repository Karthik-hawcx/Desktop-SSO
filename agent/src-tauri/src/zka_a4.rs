// Phase A.4 — recipe-faithful enrollment + challenge with TPM-resident UAK.
//
// Mirrors the data flow in zka.rs::setup_device but routes the UAK through
// NCrypt instead of holding the X25519 secret in agent memory. The Ed25519
// signing key stays in agent memory at challenge time only — wrapped at
// rest under SK0 (HKDF-derived from the TPM-mediated SS), per the recipe
// in docs/NativeWebCrypto-Final.md.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::ncrypt::NCryptBackend;
use crate::zka::{
    aes_gcm_decrypt, aes_gcm_encrypt, compute_dfp, hkdf_expand, ChallengeOutcome, DeviceRecord,
    SetupOutcome, ZkaError, ALGORITHM_ED25519, INFO_SYMMETRICKEY0, INFO_SYMMETRICKEY1,
};

/// Deterministic NCrypt key name for a (config_id, email) pair. Stable
/// across reboots / agent reinstalls.
pub fn compute_uak_name(config_id: &str, email: &str) -> String {
    let normalized = if email.contains('@') {
        email.to_ascii_lowercase()
    } else {
        email.to_string()
    };
    let mut h = Sha256::new();
    h.update(config_id.as_bytes());
    h.update(b":");
    h.update(normalized.as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    let mut out = String::with_capacity(10 + 64);
    out.push_str("hawcx-uak-");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn setup_device(
    backend: Arc<dyn NCryptBackend>,
    config_id: &str,
    user_id: &str,
    domain: &str,
    algorithm: &str,
) -> Result<SetupOutcome, ZkaError> {
    if algorithm != ALGORITHM_ED25519 {
        return Err(ZkaError::Invalid(format!(
            "unsupported algorithm: {algorithm}"
        )));
    }

    let normalized_user = if user_id.contains('@') {
        user_id.to_ascii_lowercase()
    } else {
        user_id.to_string()
    };

    // 1. Create or open the TPM-resident UAK (P-256). NCryptCreatePersistedKey
    //    is idempotent via the NTE_EXISTS path — returns the existing key if
    //    one already exists with this name.
    let key_name = compute_uak_name(config_id, user_id);
    let uak = backend
        .create_or_open_uak(&key_name)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;

    // 2. Generate ephemeral peer P-256 keypair (in-memory, dropped after
    //    one ECDH). The peer secret is never persisted; only its public
    //    key feeds the recipe's hindex transcript and gets stored on disk
    //    so we can re-derive SS at challenge time.
    let (peer_secret, peer_public_sec1) = backend
        .ephemeral_p256_keypair()
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;
    drop(peer_secret);

    // 3. ECDH inside the TPM. SS comes back as 32 raw bytes (Zeroizing).
    let ss_zeroizing = backend
        .ecdh(&uak, &peer_public_sec1)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;
    let ss_bytes: [u8; 32] = *ss_zeroizing;

    // 4. Salts + IVs.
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

    // 5. HKDF chain.
    let sk0 = hkdf_expand(&ss_bytes, &salt0, INFO_SYMMETRICKEY0)?;
    let sk2 = hkdf_expand(&ss_bytes, &salt1, b"Symmetrickey2")?;
    let hds = hkdf_expand(&ss_bytes, &salt2, b"HDS")?;

    // 6. Ed25519 keypair (extractable per recipe). The secret is wrapped
    //    under SK0 → combinedprs and dropped from memory immediately.
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    let pus_raw = verifying.to_bytes(); // 32 bytes
    let mut ed25519_secret_bytes: [u8; 32] = signing.to_bytes();
    let combinedprs = aes_gcm_encrypt(&sk0, &iv0, &ed25519_secret_bytes, &[])?;
    ed25519_secret_bytes.zeroize();

    // 7. SK1 + combinedsalt.
    let combinedprs_hash: [u8; 32] = Sha256::digest(&combinedprs).into();
    let sk1 = hkdf_expand(&ss_bytes, &combinedprs_hash, INFO_SYMMETRICKEY1)?;
    let encrypted_salt0 = aes_gcm_encrypt(&sk1, &iv1, &salt0, &[])?;
    let mut combinedsalt = Vec::with_capacity(iv1.len() + encrypted_salt0.len());
    combinedsalt.extend_from_slice(&iv1);
    combinedsalt.extend_from_slice(&encrypted_salt0);

    // 8. Keyset = iv2 || AES-GCM(sk2, iv2, pus_raw || combinedsalt).
    let mut pus_and_combinedsalt = Vec::with_capacity(pus_raw.len() + combinedsalt.len());
    pus_and_combinedsalt.extend_from_slice(&pus_raw);
    pus_and_combinedsalt.extend_from_slice(&combinedsalt);
    let keyset_ct = aes_gcm_encrypt(&sk2, &iv2, &pus_and_combinedsalt, &[])?;
    let mut keyset_with_iv = Vec::with_capacity(iv2.len() + keyset_ct.len());
    keyset_with_iv.extend_from_slice(&iv2);
    keyset_with_iv.extend_from_slice(&keyset_ct);

    // 9. Hindex.
    let dfp = compute_dfp(&hds);
    let mut h = Sha256::new();
    h.update(salt1);
    h.update(salt2);
    h.update(sk2);
    h.update(&combinedprs);
    h.update(peer_public_sec1); // 65 bytes (P-256 SEC1)
    h.update(ss_bytes);
    h.update(normalized_user.as_bytes());
    h.update(domain.as_bytes());
    h.update(dfp);
    let hindex: [u8; 32] = h.finalize().into();

    let keyset_b64 = STANDARD.encode(&keyset_with_iv);
    let hindex_b64 = STANDARD.encode(hindex);
    let sk2_b64 = STANDARD.encode(sk2);

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    // 10. DeviceRecord persists peer_public + salt0 + iv0 + combinedprs +
    //     tpm_key_handle_name. ed25519_secret/uak_secret stay zeroed —
    //     A.4 records derive the Ed25519 secret on demand at challenge
    //     time by unwrapping combinedprs with SK0.
    let record = DeviceRecord {
        config_id: config_id.into(),
        email: user_id.into(),
        algorithm_type: ALGORITHM_ED25519.into(),
        salt0: [0u8; 32],                   // overwritten below
        tpm_key_handle_name: String::new(), // overwritten below
        uak_secret: [0u8; 32],
        peer_public: peer_public_sec1.to_vec(),
        combinedprs,
        iv0,
        ed25519_secret: [0u8; 32], // A.4 keeps it wrapped in combinedprs
        keyset_b64: keyset_b64.clone(),
        hindex_b64: hindex_b64.clone(),
        sk2_b64: sk2_b64.clone(),
        enrolled_at_ms: now_ms,
        expires_at_ms: now_ms + 30 * 24 * 60 * 60 * 1000,
    };
    // The compile-time field defaults on `salt0` and `tpm_key_handle_name`
    // above (`[0u8; 32]` and `String::new()`) get overwritten with real
    // values via field-init shorthand here.
    let record = DeviceRecord {
        salt0,
        tpm_key_handle_name: key_name,
        ..record
    };

    Ok(SetupOutcome {
        keyset_b64,
        hindex_b64,
        sk2_b64,
        record,
    })
}

pub fn handle_device_challenge(
    backend: Arc<dyn NCryptBackend>,
    record: &DeviceRecord,
    challenge_b64: &str,
    domain: &str,
) -> Result<ChallengeOutcome, ZkaError> {
    if record.tpm_key_handle_name.is_empty() {
        return Err(ZkaError::Invalid(
            "DeviceRecord has no tpm_key_handle_name — not an A.4 record".into(),
        ));
    }
    if record.peer_public.len() != 65 {
        return Err(ZkaError::Invalid(format!(
            "peer_public must be 65 bytes (SEC1 uncompressed P-256), got {}",
            record.peer_public.len()
        )));
    }

    // Open the TPM UAK by stable name (Hello may fire — see spec §15).
    let uak = backend
        .open_uak(&record.tpm_key_handle_name)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;

    // Re-derive SS via NCryptSecretAgreement against the stored peer pubkey.
    let ss_zeroizing = backend
        .ecdh(&uak, &record.peer_public)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;
    let ss_bytes: [u8; 32] = *ss_zeroizing;

    // SK0 = HKDF(SS, salt0, "Symmetrickey0").
    let sk0 = hkdf_expand(&ss_bytes, &record.salt0, INFO_SYMMETRICKEY0)?;

    // Unwrap combinedprs → Ed25519 secret bytes.
    let plaintext = aes_gcm_decrypt(&sk0, &record.iv0, &record.combinedprs, &[])?;
    if plaintext.len() != 32 {
        return Err(ZkaError::Invalid(
            "combinedprs payload not 32 bytes after decrypt".into(),
        ));
    }
    let mut ed25519_secret_bytes: [u8; 32] = plaintext.try_into().expect("checked above");

    // Sign challenge_bytes || domain.as_bytes().
    let signing = SigningKey::from_bytes(&ed25519_secret_bytes);
    let challenge_bytes = STANDARD.decode(challenge_b64).map_err(ZkaError::Base64)?;
    let mut mapp = challenge_bytes.clone();
    mapp.extend_from_slice(domain.as_bytes());
    let signature = signing.sign(&mapp);

    ed25519_secret_bytes.zeroize();

    Ok(ChallengeOutcome {
        signature_b64: STANDARD.encode(signature.to_bytes()),
        mapp_b64: STANDARD.encode(&mapp),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_uak_name_is_deterministic() {
        let a = compute_uak_name("cfg", "alice@example.com");
        let b = compute_uak_name("cfg", "alice@example.com");
        assert_eq!(a, b);
    }

    #[test]
    fn compute_uak_name_lowercases_email() {
        let a = compute_uak_name("cfg", "Alice@Example.com");
        let b = compute_uak_name("cfg", "alice@example.com");
        assert_eq!(a, b);
    }

    #[test]
    fn compute_uak_name_starts_with_prefix_and_has_64_hex() {
        let n = compute_uak_name("cfg", "alice@example.com");
        assert!(n.starts_with("hawcx-uak-"));
        assert_eq!(n.len(), 10 + 64);
    }

    #[test]
    fn setup_then_challenge_round_trip_a4() {
        use ed25519_dalek::Verifier;

        let backend: Arc<dyn NCryptBackend> = Arc::new(crate::ncrypt::mock::MockBackend::new());

        let setup = setup_device(
            Arc::clone(&backend),
            "tenant-A",
            "alice@example.com",
            "example.com",
            ALGORITHM_ED25519,
        )
        .expect("setup");

        // The record must carry a non-empty tpm_key_handle_name and 65-byte
        // peer_public so challenge dispatch picks the A.4 path.
        assert!(!setup.record.tpm_key_handle_name.is_empty());
        assert_eq!(setup.record.peer_public.len(), 65);
        assert_eq!(setup.record.combinedprs.len(), 32 + 16); // GCM ct + tag
        assert_eq!(setup.record.ed25519_secret, [0u8; 32]); // wrapped, not stored

        let challenge_bytes = b"server-issued-challenge".to_vec();
        let challenge_b64 = STANDARD.encode(&challenge_bytes);

        let signed = handle_device_challenge(
            Arc::clone(&backend),
            &setup.record,
            &challenge_b64,
            "example.com",
        )
        .expect("challenge");

        // Verify the signature against the public key embedded inside the keyset.
        let keyset = STANDARD.decode(&setup.keyset_b64).unwrap();
        let sk2 = STANDARD.decode(&setup.sk2_b64).unwrap();
        let sk2_arr: [u8; 32] = sk2.as_slice().try_into().unwrap();
        let (iv2, ct) = keyset.split_at(12);
        let plaintext = {
            use aes_gcm::aead::{Aead, KeyInit, Payload};
            use aes_gcm::{Aes256Gcm, Nonce};
            let cipher = Aes256Gcm::new(&sk2_arr.into());
            let nonce = Nonce::from_slice(iv2);
            cipher
                .decrypt(nonce, Payload { msg: ct, aad: &[] })
                .unwrap()
        };
        let pus_raw: [u8; 32] = plaintext[..32].try_into().unwrap();
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&pus_raw).unwrap();

        let sig_bytes = STANDARD.decode(&signed.signature_b64).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(sig_bytes.as_slice().try_into().unwrap());
        let mut expected = challenge_bytes.clone();
        expected.extend_from_slice(b"example.com");
        verifying
            .verify(&expected, &sig)
            .expect("signature verifies");
    }

    #[test]
    fn handle_challenge_rejects_a3_1_record_without_tpm_key_handle() {
        let backend: Arc<dyn NCryptBackend> = Arc::new(crate::ncrypt::mock::MockBackend::new());

        let stub = DeviceRecord {
            config_id: "c".into(),
            email: "e".into(),
            algorithm_type: ALGORITHM_ED25519.into(),
            uak_secret: [0; 32],
            peer_public: vec![0u8; 65],
            combinedprs: Vec::new(),
            iv0: [0; 12],
            salt0: [0; 32],
            ed25519_secret: [0; 32],
            keyset_b64: String::new(),
            hindex_b64: String::new(),
            sk2_b64: String::new(),
            tpm_key_handle_name: String::new(), // empty → not A.4
            enrolled_at_ms: 0,
            expires_at_ms: 0,
        };

        let challenge_b64 = STANDARD.encode(b"x");
        let err =
            handle_device_challenge(backend, &stub, &challenge_b64, "example.com").unwrap_err();
        match err {
            ZkaError::Invalid(msg) => assert!(msg.contains("tpm_key_handle_name")),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn handle_challenge_rejects_wrong_peer_public_length() {
        let backend: Arc<dyn NCryptBackend> = Arc::new(crate::ncrypt::mock::MockBackend::new());

        let stub = DeviceRecord {
            config_id: "c".into(),
            email: "e".into(),
            algorithm_type: ALGORITHM_ED25519.into(),
            uak_secret: [0; 32],
            peer_public: vec![0u8; 32], // wrong length for A.4
            combinedprs: Vec::new(),
            iv0: [0; 12],
            salt0: [0; 32],
            ed25519_secret: [0; 32],
            keyset_b64: String::new(),
            hindex_b64: String::new(),
            sk2_b64: String::new(),
            tpm_key_handle_name: "hawcx-uak-x".into(),
            enrolled_at_ms: 0,
            expires_at_ms: 0,
        };

        let challenge_b64 = STANDARD.encode(b"x");
        let err =
            handle_device_challenge(backend, &stub, &challenge_b64, "example.com").unwrap_err();
        match err {
            ZkaError::Invalid(msg) => assert!(msg.contains("peer_public")),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }
}
