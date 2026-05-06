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
    aes_gcm_decrypt, aes_gcm_encrypt, compute_dfp, ChallengeOutcome, DeviceRecord, SetupOutcome,
    ZkaError, ALGORITHM_ED25519, INFO_SYMMETRICKEY0, INFO_SYMMETRICKEY1,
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

    // 3. ECDH inside the TPM. The SS handle stays opaque — we only
    //    derive HKDF outputs from it, never extract the raw bytes
    //    (Profile §3, §12).
    let secret = backend
        .secret_agreement(&uak, &peer_public_sec1)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;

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

    // 5. HKDF chain — derive directly from the SS handle.
    let sk0 = backend
        .derive_hkdf(&secret, &salt0, INFO_SYMMETRICKEY0)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;
    let sk2 = backend
        .derive_hkdf(&secret, &salt1, b"Symmetrickey2")
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;
    let hds = backend
        .derive_hkdf(&secret, &salt2, b"HDS")
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;
    // Profile §5 step 19: SS is unexported, so the v1 spec's "include SS
    // bytes in the registration hash" is replaced by SS_tag = HKDF(SS,
    // "", "H_I_binding"). Distinguished from v1 by AlgoType.
    let ss_tag = backend
        .derive_hkdf(&secret, b"", b"H_I_binding")
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;

    // 6. Ed25519 keypair (Profile §5 step 9-12). Generate the seed,
    //    then 2-of-2 XOR-split with d_server. d_client gets wrapped
    //    under SK0 → combinedprs; d_server rides inside keyset (Profile
    //    §5 step 17) and is returned to the agent at challenge time.
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    let pus_raw = verifying.to_bytes(); // 32 bytes
    let mut seed: [u8; 32] = signing.to_bytes();

    let mut d_server = [0u8; 32];
    OsRng.fill_bytes(&mut d_server);
    let mut d_client = [0u8; 32];
    for i in 0..32 {
        d_client[i] = seed[i] ^ d_server[i];
    }
    seed.zeroize();

    let combinedprs = aes_gcm_encrypt(&sk0, &iv0, &d_client, &[])?;
    d_client.zeroize();

    // 7. SK1 + combinedsalt.
    let combinedprs_hash: [u8; 32] = Sha256::digest(&combinedprs).into();
    let sk1 = backend
        .derive_hkdf(&secret, &combinedprs_hash, INFO_SYMMETRICKEY1)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;
    let encrypted_salt0 = aes_gcm_encrypt(&sk1, &iv1, &salt0, &[])?;
    let mut combinedsalt = Vec::with_capacity(iv1.len() + encrypted_salt0.len());
    combinedsalt.extend_from_slice(&iv1);
    combinedsalt.extend_from_slice(&encrypted_salt0);

    // 8. Keyset = iv2 || AES-GCM(sk2, iv2, pus_raw || combinedsalt || d_server).
    //    The IDP decrypts with sk2, treats everything after the first 32
    //    bytes as "combinedsalt", and returns the whole tail to the agent
    //    at challenge time. The agent splits the trailing 32 bytes back
    //    out as d_server. IDP-transparent.
    let mut keyset_plaintext = Vec::with_capacity(pus_raw.len() + combinedsalt.len() + 32);
    keyset_plaintext.extend_from_slice(&pus_raw);
    keyset_plaintext.extend_from_slice(&combinedsalt);
    keyset_plaintext.extend_from_slice(&d_server);
    let keyset_ct = aes_gcm_encrypt(&sk2, &iv2, &keyset_plaintext, &[])?;
    d_server.zeroize();
    let mut keyset_with_iv = Vec::with_capacity(iv2.len() + keyset_ct.len());
    keyset_with_iv.extend_from_slice(&iv2);
    keyset_with_iv.extend_from_slice(&keyset_ct);

    // 9. Hindex. Profile §5 step 19 substitutes SS_tag for the literal SS
    //    bytes the v1 spec hashes in (because SS never leaves the TPM).
    let dfp = compute_dfp(&hds);
    let mut h = Sha256::new();
    h.update(salt1);
    h.update(salt2);
    h.update(*sk2);
    h.update(&combinedprs);
    h.update(peer_public_sec1); // 65 bytes (P-256 SEC1)
    h.update(*ss_tag); // SS_tag instead of SS bytes
    h.update(normalized_user.as_bytes());
    h.update(domain.as_bytes());
    h.update(dfp);
    let hindex: [u8; 32] = h.finalize().into();

    let keyset_b64 = STANDARD.encode(&keyset_with_iv);
    let hindex_b64 = STANDARD.encode(hindex);
    let sk2_b64 = STANDARD.encode(*sk2);

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    // 10. DeviceRecord persists peer_public + iv0 + combinedprs +
    //     tpm_key_handle_name. Profile §4: only ciphertexts and non-secret
    //     references on disk. salt0 is intentionally NOT stored — it is
    //     destroyed at registration (profile §5 step 16) and recovered
    //     from combinedsalt (returned by IDP at challenge time) via SK1.
    salt0.zeroize();
    let record = DeviceRecord {
        schema_version: DeviceRecord::SUPPORTED_SCHEMA_VERSION,
        config_id: config_id.into(),
        email: user_id.into(),
        algorithm_type: ALGORITHM_ED25519.into(),
        salt0: [0u8; 32], // not stored — see comment above
        tpm_key_handle_name: key_name,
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
    combinedsalt_b64: &str,
    domain: &str,
) -> Result<ChallengeOutcome, ZkaError> {
    // Forward-compat refusal. See `zka::handle_device_challenge` for
    // rationale. Same UakLost surface so the SDK's re-enroll path
    // covers both A.3.1 and A.4 record-shape future-version mismatches.
    if record.schema_version > DeviceRecord::SUPPORTED_SCHEMA_VERSION {
        tracing::warn!(
            record_version = record.schema_version,
            agent_supports = DeviceRecord::SUPPORTED_SCHEMA_VERSION,
            "A.4 record schema_version exceeds agent support; signalling UakLost"
        );
        return Err(ZkaError::UakLost);
    }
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

    // Profile §6, §8 SignChallenge.

    // Open the TPM UAK by stable name. Re-acquire SS via NCryptSecretAgreement.
    // `NCryptError::NotFound` here means the persistent NCrypt key was deleted
    // out from under us (TPM clear, Windows feature update, blob from another
    // machine, etc.). Surface that as the typed `UakLost` so the handler can
    // return 412 UAK_LOST and the SDK can fall through to re-enrollment.
    let uak = backend
        .open_uak(&record.tpm_key_handle_name)
        .map_err(|e| match e {
            crate::ncrypt::NCryptError::NotFound(_) => ZkaError::UakLost,
            other => ZkaError::Tpm(other.to_string()),
        })?;
    let secret = backend
        .secret_agreement(&uak, &record.peer_public)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;

    // The IDP returns the inner ciphertext of `keyset` minus Pus, which
    // for an A.4 enrollment is `combinedsalt || d_server` — see profile
    // §5 step 17. Split trailing 32 bytes as d_server.
    let combinedsalt_full = STANDARD
        .decode(combinedsalt_b64)
        .map_err(ZkaError::Base64)?;
    if combinedsalt_full.len() < 32 + 12 + 16 + 32 {
        // Lower bound: iv1(12) + salt0_ct_with_tag(32+16) + d_server(32) = 92
        return Err(ZkaError::Invalid(format!(
            "combinedsalt too short for A.4 record: got {} bytes",
            combinedsalt_full.len()
        )));
    }
    let split_at = combinedsalt_full.len() - 32;
    let combinedsalt = &combinedsalt_full[..split_at];
    let d_server: [u8; 32] = combinedsalt_full[split_at..]
        .try_into()
        .expect("checked above");

    // Profile §8 step 1: SK1 = HKDF(SS, sha256(combinedprs), "Symmetrickey1").
    let combinedprs_hash: [u8; 32] = Sha256::digest(&record.combinedprs).into();
    let sk1 = backend
        .derive_hkdf(&secret, &combinedprs_hash, INFO_SYMMETRICKEY1)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;

    // Step 2: decrypt combinedsalt → salt0. Format: iv1 || AES-GCM(sk1, iv1, salt0).
    if combinedsalt.len() < 12 {
        return Err(ZkaError::Invalid(
            "combinedsalt too short for IV prefix".into(),
        ));
    }
    let iv1: [u8; 12] = combinedsalt[..12].try_into().expect("split above");
    let salt0_ct = &combinedsalt[12..];
    let salt0_bytes = aes_gcm_decrypt(&sk1, &iv1, salt0_ct, &[])?;
    if salt0_bytes.len() != 32 {
        return Err(ZkaError::Invalid(
            "salt0 plaintext not 32 bytes after decrypt".into(),
        ));
    }
    let salt0: [u8; 32] = salt0_bytes.try_into().expect("checked above");

    // Step 3: SK0 = HKDF(SS, salt0, "Symmetrickey0").
    let sk0 = backend
        .derive_hkdf(&secret, &salt0, INFO_SYMMETRICKEY0)
        .map_err(|e| ZkaError::Tpm(e.to_string()))?;

    // Step 4: decrypt combinedprs → d_client.
    let d_client_bytes = aes_gcm_decrypt(&sk0, &record.iv0, &record.combinedprs, &[])?;
    if d_client_bytes.len() != 32 {
        return Err(ZkaError::Invalid(
            "combinedprs payload not 32 bytes after decrypt".into(),
        ));
    }
    let mut d_client: [u8; 32] = d_client_bytes.try_into().expect("checked above");

    // Step 6: reconstruct seed = d_client XOR d_server.
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = d_client[i] ^ d_server[i];
    }
    d_client.zeroize();

    // Step 7-8: expand to Ed25519 keypair and sign Mapp = m || domain.
    let signing = SigningKey::from_bytes(&seed);
    let challenge_bytes = STANDARD.decode(challenge_b64).map_err(ZkaError::Base64)?;
    let mut mapp = challenge_bytes.clone();
    mapp.extend_from_slice(domain.as_bytes());
    let signature = signing.sign(&mapp);
    seed.zeroize();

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

        // Profile §7: simulate the IDP-side decrypt of keyset with sk2.
        // The IDP returns the trailing bytes after Pus (32 bytes) as
        // "combinedsalt" — which for A.4 carries d_server in its tail.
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
        let combinedsalt_full = &plaintext[32..]; // includes d_server tail
        let combinedsalt_b64 = STANDARD.encode(combinedsalt_full);

        let challenge_bytes = b"server-issued-challenge".to_vec();
        let challenge_b64 = STANDARD.encode(&challenge_bytes);

        let signed = handle_device_challenge(
            Arc::clone(&backend),
            &setup.record,
            &challenge_b64,
            &combinedsalt_b64,
            "example.com",
        )
        .expect("challenge");

        // Verify the signature against the public key embedded inside the keyset.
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
            schema_version: DeviceRecord::SUPPORTED_SCHEMA_VERSION,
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
        let cs_b64 = STANDARD.encode([0u8; 92]);
        let err = handle_device_challenge(backend, &stub, &challenge_b64, &cs_b64, "example.com")
            .unwrap_err();
        match err {
            ZkaError::Invalid(msg) => assert!(msg.contains("tpm_key_handle_name")),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn handle_challenge_rejects_wrong_peer_public_length() {
        let backend: Arc<dyn NCryptBackend> = Arc::new(crate::ncrypt::mock::MockBackend::new());

        let stub = DeviceRecord {
            schema_version: DeviceRecord::SUPPORTED_SCHEMA_VERSION,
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
        let cs_b64 = STANDARD.encode([0u8; 92]);
        let err = handle_device_challenge(backend, &stub, &challenge_b64, &cs_b64, "example.com")
            .unwrap_err();
        match err {
            ZkaError::Invalid(msg) => assert!(msg.contains("peer_public")),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    /// Simulates a TPM clear / `certutil -delkey` between enroll and
    /// sign-in: the persistent NCrypt key is wiped while the agent's
    /// `DeviceRecord` still references it. The challenge path must
    /// surface `ZkaError::UakLost` (which the handler maps to
    /// 412 UAK_LOST) instead of a generic `ZkaError::Tpm`. PR #11
    /// (post-A.4 hardening) added this error class.
    #[test]
    fn handle_challenge_returns_uak_lost_when_persistent_key_wiped() {
        let backend: Arc<dyn NCryptBackend> = Arc::new(crate::ncrypt::mock::MockBackend::new());

        let setup = setup_device(
            Arc::clone(&backend),
            "tenant-A",
            "alice@example.com",
            "example.com",
            ALGORITHM_ED25519,
        )
        .expect("setup");

        // Wipe the persistent NCrypt key while the DeviceRecord still
        // references it — same shape as a TPM clear after enrollment.
        backend
            .delete_uak(&setup.record.tpm_key_handle_name)
            .expect("delete_uak idempotent");

        // We don't actually need a valid combinedsalt here: the open_uak
        // call happens before any combinedsalt parsing. Use the smallest
        // shape that satisfies the length pre-check.
        let challenge_b64 = STANDARD.encode(b"x");
        let cs_b64 = STANDARD.encode([0u8; 92]);
        let err = handle_device_challenge(
            backend,
            &setup.record,
            &challenge_b64,
            &cs_b64,
            "example.com",
        )
        .unwrap_err();
        assert!(
            matches!(err, ZkaError::UakLost),
            "expected ZkaError::UakLost, got {err:?}"
        );
    }
}
