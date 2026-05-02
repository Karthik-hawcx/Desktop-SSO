// Phase A.3.1 — agent runs full setup_device + device_challenge in Rust.
// SDK fork's RemoteCryptoStorage forwards the setup_device prompt and
// device_challenge prompt to these handlers; the SDK's in-browser crypto
// path is bypassed entirely.

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use tauri::Emitter;

use crate::biometric::{self, BiometricError};
use crate::error::AgentError;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct SetupRequest {
    pub config_id: String,
    pub email: String,
    pub domain: String,
    pub algorithm: String,
}

#[derive(Debug, Serialize)]
pub struct SetupResponse {
    pub keyset: String,
    pub hindex: String,
    pub sk2: String,
}

#[derive(Debug, Deserialize)]
pub struct ChallengeRequest {
    pub config_id: String,
    pub email: String,
    pub challenge: String,
    pub domain: String,
    /// Phase A.4 — IDP-returned combinedsalt (carries d_server in the
    /// trailing 32 bytes for A.4 records). Required for A.4 path; A.3.1
    /// records ignore it.
    #[serde(default)]
    pub combinedsalt: String,
}

#[derive(Debug, Serialize)]
pub struct ChallengeResponse {
    pub signature: String,
    pub mapp: String,
}

pub async fn setup_handler(
    State(state): State<AppState>,
    Json(req): Json<SetupRequest>,
) -> Result<Json<SetupResponse>, AgentError> {
    if req.email.trim().is_empty() {
        return Err(AgentError::BadRequest("email is required".into()));
    }
    if req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest("config_id is required".into()));
    }

    // Operator wants A.4 but no TPM is available → return 502 TPM_REQUIRED
    // immediately. The agent never persists a half-formed A.4 record.
    if state.config.tpm_resident_uak && !crate::ncrypt::is_available() {
        tracing::warn!(
            email = %req.email,
            config_id = %req.config_id,
            "HAWCX_TPM_RESIDENT_UAK set but no TPM available — returning TpmRequired"
        );
        return Err(AgentError::TpmRequired);
    }

    let path_label = if state.config.tpm_resident_uak {
        "A.4 (TPM-resident UAK via NCrypt P-256)"
    } else {
        "A.3.1 (in-memory X25519 UAK)"
    };
    tracing::info!(
        email = %req.email,
        config_id = %req.config_id,
        path = %path_label,
        "Running setup_device"
    );

    // Spec §4.4: enrollment must be presence-gated. TpmKeyStore fires Hello
    // implicitly during wrap-key derivation; on the DPAPI fallback no Hello
    // would otherwise fire, so we gate explicitly here. The 60s presence
    // cache means the immediately-following challenge_handler call doesn't
    // double-prompt on the same (config_id, email).
    if !state.key_store.is_hello_gated() {
        let reason = format!("Enroll this device with Hawcx for {}", req.email);
        biometric::verify_user_presence_for(&req.config_id, &req.email, &reason)
            .await
            .map_err(map_hello)?;
    }

    let outcome = if state.config.tpm_resident_uak {
        crate::zka_a4::setup_device(
            crate::ncrypt::default_backend(),
            &req.config_id,
            &req.email,
            &req.domain,
            &req.algorithm,
        )
        .map_err(map_zka_setup)?
    } else {
        crate::zka::setup_device(&req.config_id, &req.email, &req.domain, &req.algorithm)
            .map_err(|e| AgentError::Internal(format!("zka setup_device failed: {e}")))?
    };

    state
        .key_store
        .save_device_record(&req.config_id, &req.email, &outcome.record)
        .map_err(|e| AgentError::Internal(format!("uak persist failed: {e}")))?;

    if let Some(handle) = state.app_handle.get() {
        if let Err(e) = handle.emit("device-enrolled", ()) {
            tracing::warn!(error = %e, "Failed to emit device-enrolled event");
        }
    }

    Ok(Json(SetupResponse {
        keyset: outcome.keyset_b64,
        hindex: outcome.hindex_b64,
        sk2: outcome.sk2_b64,
    }))
}

pub async fn challenge_handler(
    State(state): State<AppState>,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, AgentError> {
    if req.email.trim().is_empty() || req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest(
            "email and config_id required".into(),
        ));
    }

    // Hello gate (DPAPI fallback path; TpmKeyStore fires Hello during load).
    if !state.key_store.is_hello_gated() {
        let reason = format!("Sign in to Hawcx as {}", req.email);
        biometric::verify_user_presence_for(&req.config_id, &req.email, &reason)
            .await
            .map_err(map_hello)?;
    }

    let record = state
        .key_store
        .load_device_record(&req.config_id, &req.email)
        .map_err(|e| AgentError::Internal(format!("record load failed: {e}")))?;

    // Dispatch on record shape. A.4 records carry tpm_key_handle_name;
    // A.3.1 records have it empty. This makes the choice independent of
    // the current toggle, so flipping HAWCX_TPM_RESIDENT_UAK back to off
    // doesn't break already-enrolled A.4 accounts.
    let outcome = if !record.tpm_key_handle_name.is_empty() {
        // A.4 record. Guard: if NCrypt isn't available on this host (e.g.
        // record was migrated from another machine, or the TPM stack
        // disappeared), surface the typed error instead of panicking
        // inside `default_backend()`.
        if !crate::ncrypt::is_available() {
            return Err(AgentError::TpmRequired);
        }
        if req.combinedsalt.trim().is_empty() {
            return Err(AgentError::BadRequest(
                "combinedsalt required for A.4 records".into(),
            ));
        }
        crate::zka_a4::handle_device_challenge(
            crate::ncrypt::default_backend(),
            &record,
            &req.challenge,
            &req.combinedsalt,
            &req.domain,
        )
        .map_err(map_zka_setup)?
    } else {
        crate::zka::handle_device_challenge(&record, &req.challenge, &req.domain)
            .map_err(|e| AgentError::Internal(format!("zka sign failed: {e}")))?
    };

    Ok(Json(ChallengeResponse {
        signature: outcome.signature_b64,
        mapp: outcome.mapp_b64,
    }))
}

fn map_hello(e: BiometricError) -> AgentError {
    match e {
        BiometricError::Canceled => AgentError::HelloDeclined,
        other => AgentError::HelloUnavailable(other.to_string()),
    }
}

/// Maps `ZkaError` from the A.4 path to the agent's HTTP error vocabulary.
///
/// `ZkaError::Tpm` is `NCryptError::*` stringified. Two important cases:
/// - `"TPM 2.0 required"` → `AgentError::TpmRequired` (HTTP 502).
/// - `"user declined the Windows Hello prompt"` → `AgentError::HelloDeclined`
///   (HTTP 401), matching the existing biometric-gate behavior in
///   `map_hello`.
///
/// Anything else falls through to 500. The SDK fork does NOT have an
/// automatic 502→A.3 hybrid fallback today; on a TPM-less Windows box the
/// operator must keep `HAWCX_TPM_RESIDENT_UAK` unset (the default) so the
/// A.3.1 path is taken. The startup check in `main.rs` warns when the
/// flag is set without TPM availability.
fn map_zka_setup(e: crate::zka::ZkaError) -> AgentError {
    match &e {
        crate::zka::ZkaError::Tpm(msg) if msg.contains("TPM 2.0 required") => {
            AgentError::TpmRequired
        }
        crate::zka::ZkaError::Tpm(msg) if msg.contains("user declined") => {
            AgentError::HelloDeclined
        }
        _ => AgentError::Internal(format!("zka_a4 op failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::idp_client::testing::MockIdpClient;
    use crate::storage::DpapiKeyStore;
    use std::sync::Arc;

    fn test_state() -> (AppState, tempfile::TempDir) {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let key_store: Arc<dyn crate::storage::KeyStore> =
            Arc::new(DpapiKeyStore::at_dir(tmp.path().to_path_buf()).expect("store"));
        let mock = Arc::new(MockIdpClient::ok("auth-code", "device-1"));
        let cfg = Arc::new(Config {
            base_url: url::Url::parse("https://test.example/").unwrap(),
            config_id: "test-config-id".into(),
            agent_port: 4443,
            tpm_resident_uak: false,
        });
        (
            AppState {
                config: cfg,
                idp: mock,
                key_store,
                app_handle: Arc::new(std::sync::OnceLock::new()),
            },
            tmp,
        )
    }

    #[tokio::test]
    #[ignore = "fires Windows Hello via UserConsentVerifier; run manually with `cargo test -- --ignored`"]
    async fn challenge_handler_signs_with_stored_ed25519() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        use ed25519_dalek::Verifier;

        let (state, _tmp) = test_state();
        let setup_resp = setup_handler(
            State(state.clone()),
            Json(SetupRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
                domain: "example.com".into(),
                algorithm: crate::zka::ALGORITHM_ED25519.into(),
            }),
        )
        .await
        .unwrap();

        let challenge_b64 = STANDARD.encode(b"server-issued-challenge");
        let resp = challenge_handler(
            State(state.clone()),
            Json(ChallengeRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
                challenge: challenge_b64.clone(),
                domain: "example.com".into(),
                combinedsalt: String::new(), // A.3.1 record path doesn't use it
            }),
        )
        .await
        .expect("sign succeeds");

        // Verify signature against pus extracted from keyset.
        let keyset = STANDARD.decode(&setup_resp.0.keyset).unwrap();
        let sk2 = STANDARD.decode(&setup_resp.0.sk2).unwrap();
        let (iv2, ct) = keyset.split_at(12);
        let plaintext = {
            use aes_gcm::aead::{Aead, KeyInit, Payload};
            use aes_gcm::{Aes256Gcm, Nonce};
            let key: [u8; 32] = sk2.try_into().unwrap();
            let cipher = Aes256Gcm::new(&key.into());
            let nonce = Nonce::from_slice(iv2);
            cipher
                .decrypt(nonce, Payload { msg: ct, aad: &[] })
                .unwrap()
        };
        let pus_raw: [u8; 32] = plaintext[..32].try_into().unwrap();
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&pus_raw).unwrap();

        let sig_bytes = STANDARD.decode(&resp.0.signature).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(sig_bytes.as_slice().try_into().unwrap());
        let mut expected = STANDARD.decode(&challenge_b64).unwrap();
        expected.extend_from_slice(b"example.com");
        verifying
            .verify(&expected, &sig)
            .expect("signature must verify");
    }

    #[tokio::test]
    #[ignore = "fires Windows Hello via UserConsentVerifier on DPAPI fallback path; run manually with `cargo test -- --ignored`"]
    async fn setup_handler_persists_record_and_returns_replay_tuple() {
        let (state, _tmp) = test_state();
        let req = SetupRequest {
            config_id: "tenant-A".into(),
            email: "alice@example.com".into(),
            domain: "example.com".into(),
            algorithm: crate::zka::ALGORITHM_ED25519.into(),
        };
        let resp = setup_handler(State(state.clone()), Json(req))
            .await
            .expect("setup succeeds");

        assert!(!resp.0.keyset.is_empty());
        assert!(!resp.0.hindex.is_empty());
        assert!(!resp.0.sk2.is_empty());

        // Record persisted with the same tuple + a populated Ed25519 secret.
        let record = state
            .key_store
            .load_device_record("tenant-A", "alice@example.com")
            .expect("record persisted");
        assert_eq!(record.keyset_b64, resp.0.keyset);
        assert_eq!(record.hindex_b64, resp.0.hindex);
        assert_eq!(record.sk2_b64, resp.0.sk2);
        assert_ne!(record.ed25519_secret, [0u8; 32]);
        // UAK private bytes dropped.
        assert_eq!(record.uak_secret, [0u8; 32]);

        // read_replay_tuple returns the same triple without touching the
        // wrapped record.
        let tuple = state
            .key_store
            .read_replay_tuple("tenant-A", "alice@example.com");
        assert_eq!(tuple, Some((resp.0.keyset, resp.0.hindex, resp.0.sk2)));
    }
}
